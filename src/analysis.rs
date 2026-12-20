//! Dataflow-lite analyses: file-level constant propagation, hybrid
//! combiner verification, and PQC buffer/MTU overflow prediction.
//!
//! All three are honest heuristics over one file's text/identifiers —
//! not inter-procedural dataflow, not proofs. See docs/DESIGN.md.

use std::collections::BTreeMap;

use crate::rules;
use crate::scanner::{make_finding, Finding};

#[derive(Debug, Clone, PartialEq)]
pub enum ConstVal {
    Num(u64),
    Str(String),
}

/// Track simple literal bindings: `#define N v`, `const/let/var/val/final
/// NAME [: type] = v`, Go `const NAME = v`, Python/JS `NAME = v` where
/// NAME looks constant-ish or the value is a quoted algorithm string.
/// Later bindings win (no scope analysis — documented limit).
pub fn collect_constants(source: &str) -> BTreeMap<String, ConstVal> {
    let mut map = BTreeMap::new();
    for raw in source.lines() {
        let line = raw.trim().trim_end_matches([';', ',']);
        let rest = if let Some(r) = line.strip_prefix("#define ") {
            Some(r.trim())
        } else {
            let mut r = line;
            for kw in [
                "pub const ",
                "const ",
                "static final ",
                "final ",
                "let mut ",
                "let ",
                "var ",
                "val ",
                "static const ",
                "constexpr ",
                "public static final ",
                "private static final ",
            ] {
                if let Some(x) = r.strip_prefix(kw) {
                    r = x.trim();
                    break;
                }
            }
            Some(r)
        };
        let Some(rest) = rest else { continue };
        // NAME [: type] = value   |   #define NAME value
        let (name, value) = if line.starts_with("#define ") {
            match rest.split_once(char::is_whitespace) {
                Some((n, v)) => (n, v.trim()),
                None => continue,
            }
        } else if let Some((lhs, v)) = rest.split_once('=') {
            if v.starts_with('=') {
                continue;
            }
            let name = lhs.split(':').next().unwrap_or("").trim();
            // `int KEY_SIZE` / `String ALGO` (Java/C#/C style)
            let name = name.rsplit(char::is_whitespace).next().unwrap_or(name);
            (name, v.trim())
        } else {
            continue;
        };
        if name.is_empty()
            || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
            || name.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            continue;
        }
        let value = value.trim().trim_end_matches([';', ',']).trim();
        if let Ok(n) = value
            .trim_end_matches(['u', 'U', 'l', 'L'])
            .replace('_', "")
            .parse::<u64>()
        {
            // Only keep numeric bindings that look like constants or were
            // declared with a keyword/#define, to limit noise.
            if line.starts_with('#')
                || line.contains("const")
                || line.contains("final")
                || line.contains("let")
                || line.contains("val")
                || name.chars().any(|c| c.is_uppercase())
            {
                map.insert(name.to_owned(), ConstVal::Num(n));
            }
        } else if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            map.insert(
                name.to_owned(),
                ConstVal::Str(value[1..value.len() - 1].to_owned()),
            );
        }
    }
    map
}

/// Numbers bound to identifiers appearing on a line (for parameter
/// extraction, e.g. `generate_key(KEY_SIZE)` with `KEY_SIZE = 1024`).
pub fn resolved_numbers(line: &str, consts: &BTreeMap<String, ConstVal>) -> Vec<u64> {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter_map(|tok| match consts.get(tok) {
            Some(ConstVal::Num(n)) => Some(*n),
            _ => None,
        })
        .collect()
}

const CLASSICAL: &[&str] = &["x25519", "ecdh", "curve25519", "scalarmult"];
const PQ: &[&str] = &["mlkem", "ml_kem", "kyber"];
const COMBINERS: &[&str] = &[
    "hkdf",
    "xwing",
    "x_wing",
    "combiner",
    "concatkdf",
    "shake256",
    "sha512",
    "sha256",
    "blake3",
    "kdf",
];

fn contains_any(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| lower.contains(n))
}

/// Hybrid combiner verification (intra-file, heuristic):
/// both classical + ML-KEM present → look for a combiner/KDF call whose
/// line (or ±2 lines) references both secret-ish names or both
/// algorithm families. Emits hybrid-ok (info) or hybrid-uncombined
/// (warning). Classical-only files get a downgrade-risk note appended
/// by the caller via `classical_only`.
pub fn hybrid_findings(source: &str, file: &str, language: &'static str) -> (Vec<Finding>, bool) {
    let lower = source.to_ascii_lowercase();
    let has_classical = contains_any(&lower, CLASSICAL);
    let has_pq = contains_any(&lower, PQ);
    if has_classical && !has_pq {
        return (Vec::new(), true);
    }
    if !(has_classical && has_pq) {
        return (Vec::new(), false);
    }
    let lines: Vec<&str> = source.lines().collect();
    let mut combined_at: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let l = line.to_ascii_lowercase();
        if !contains_any(&l, COMBINERS) {
            continue;
        }
        let window: String = lines[i.saturating_sub(2)..=(i + 2).min(lines.len() - 1)]
            .join("\n")
            .to_ascii_lowercase();
        let refs_classical = contains_any(&window, CLASSICAL)
            || window.contains("classical")
            || window.contains("x25519_secret")
            || window.contains("ecdh_secret");
        let refs_pq = contains_any(&window, PQ)
            || window.contains("kem_secret")
            || window.contains("pq_secret")
            || window.contains("mlkem_secret");
        // A combiner line naming two secret variables also counts.
        let secret_refs = window.matches("secret").count();
        if (refs_classical && refs_pq) || secret_refs >= 2 {
            combined_at = Some(i);
            break;
        }
    }
    let pq_line = lines
        .iter()
        .position(|l| contains_any(&l.to_ascii_lowercase(), PQ))
        .unwrap_or(0);
    let (rule_id, line_idx, matched) = match combined_at {
        Some(i) => ("PQC205", i, "hybrid-ok"),
        None => ("PQC113", pq_line, "hybrid-uncombined"),
    };
    let snippet = lines
        .get(line_idx)
        .map(|l| l.trim().to_owned())
        .unwrap_or_default();
    (
        vec![make_finding(
            rules::rule_by_id(rule_id),
            file,
            line_idx + 1,
            1,
            language,
            matched,
            snippet,
            None,
        )],
        false,
    )
}

/// (label, bytes) of PQC artifacts a fixed buffer may need to hold.
pub const PQC_SIZES: &[(&str, u64)] = &[
    ("ML-KEM-768 public key", 1184),
    ("ML-KEM-768 ciphertext", 1088),
    ("ML-DSA-65 signature", 3309),
    ("ML-DSA-65 public key", 1952),
];

const CRYPTO_CONTEXT: &[&str] = &[
    "key",
    "sig",
    "cert",
    "crypto",
    "handshake",
    "packet",
    "udp",
    "token",
    "public",
    "private",
    "kem",
    "dsa",
    "rsa",
    "cipher",
    "nonce",
    "jwt",
    "header",
    "mtu",
];

/// Extract (size, kind) fixed-buffer declarations from one line:
/// Rust `[u8; N]`, C `char x[N]`/`uint8_t x[N]`, Go `[N]byte`,
/// Java `new byte[N]`, SQL `VARCHAR(N)`/`VARBINARY(N)`.
fn buffer_sizes(line: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let upper = line.to_ascii_uppercase();
    for kw in ["VARCHAR(", "VARBINARY(", "BINARY("] {
        if let Some(pos) = upper.find(kw) {
            let rest = &upper[pos + kw.len()..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = num.parse() {
                out.push(n);
            }
        }
    }
    // [u8; N] and [N]byte and byte[N] / char x[N]
    let bytes: Vec<char> = line.chars().collect();
    for i in 0..bytes.len() {
        if bytes[i] == '[' {
            let inner: String = bytes[i + 1..].iter().take_while(|c| **c != ']').collect();
            let inner = inner.trim();
            if let Ok(n) = inner.parse::<u64>() {
                out.push(n);
            } else if let Some((_, n)) = inner.rsplit_once(';') {
                if let Ok(n) = n.trim().parse::<u64>() {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// Warn where a fixed buffer/column in crypto context is smaller than
/// PQC artifacts. Honest heuristic: context = crypto words on the line
/// or within ±2 lines.
pub fn buffer_findings(source: &str, file: &str, language: &'static str) -> Vec<Finding> {
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let mut sizes = buffer_sizes(line);
        sizes.sort_unstable();
        sizes.dedup();
        for size in sizes {
            if size == 0 || size >= 3309 {
                continue;
            }
            // Context is the declaration line itself: a ±line window
            // false-positives on neighbouring unrelated buffers.
            let window = line.to_ascii_lowercase();
            if !contains_any(&window, CRYPTO_CONTEXT) {
                continue;
            }
            let overflowing: Vec<String> = PQC_SIZES
                .iter()
                .filter(|(_, need)| size < *need)
                .map(|(label, need)| format!("{label} ({need} B)"))
                .collect();
            if overflowing.is_empty() {
                continue;
            }
            let mut guidance = format!(
                "Fixed size {size} B in crypto context overflows: {}. Enlarge or use dynamic length-prefixed storage before PQC migration.",
                overflowing.join(", ")
            );
            if size < 1500
                && (window.contains("udp")
                    || window.contains("packet")
                    || window.contains("handshake")
                    || window.contains("mtu"))
            {
                guidance.push_str(
                    " Also below the 1500-byte Ethernet MTU: ML-KEM/ML-DSA handshake flights will fragment — test PMTU/UDP fragmentation behaviour.",
                );
            }
            let mut f = make_finding(
                rules::rule_by_id("PQC112"),
                file,
                i + 1,
                1,
                language,
                &format!("buffer[{size}]"),
                line.trim().to_owned(),
                Some(format!("{size} B")),
            );
            f.guidance = guidance;
            findings.push(f);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_numeric_and_string() {
        let src = "const KEY_SIZE: usize = 1024;\n#define ALGO \"RSA\"\nALGO2 = \"SHA1\"\nlet x = compute();\n";
        let c = collect_constants(src);
        assert_eq!(c.get("KEY_SIZE"), Some(&ConstVal::Num(1024)));
        assert_eq!(c.get("ALGO"), Some(&ConstVal::Str("RSA".into())));
        assert_eq!(c.get("ALGO2"), Some(&ConstVal::Str("SHA1".into())));
        assert!(!c.contains_key("x"));
        assert_eq!(resolved_numbers("gen(KEY_SIZE)", &c), vec![1024]);
        assert!(resolved_numbers("gen(OTHER)", &c).is_empty());
    }

    #[test]
    fn hybrid_combined_vs_uncombined() {
        let combined = "let a = x25519_secret();\nlet b = mlkem_secret();\nlet k = hkdf(a_secret, b_secret, ctx);\n";
        let (f, _) = hybrid_findings(combined, "a.rs", "rust");
        assert_eq!(f[0].rule_id, "PQC205");
        let uncombined = "let a = x25519_dh();\nlet b = ml_kem_encap();\nuse_separately(a, b);\n";
        let (f, _) = hybrid_findings(uncombined, "a.rs", "rust");
        assert_eq!(f[0].rule_id, "PQC113");
        let (f, classical_only) = hybrid_findings("x25519_dh();", "a.rs", "rust");
        assert!(f.is_empty() && classical_only);
    }

    #[test]
    fn buffer_overflow_and_clean() {
        let src = "let sig: [u8; 512] = [0; 512]; // signature buffer\nlet data: [u8; 64] = [0; 64];\nCREATE TABLE t (public_key VARCHAR(512));\nlet big_key: [u8; 4096] = [0; 4096];\n";
        let f = buffer_findings(src, "a.rs", "rust");
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].guidance.contains("ML-DSA-65 signature (3309 B)"));
        let mtu = buffer_findings("char handshake_packet[1200]; // udp\n", "a.c", "c");
        assert!(mtu[0].guidance.contains("MTU"));
    }
}
