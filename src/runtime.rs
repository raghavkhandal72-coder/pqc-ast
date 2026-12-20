//! Runtime correlation: static findings vs algorithms actually
//! observed at runtime (TLS handshake logs, OpenSSL traces, or JSON
//! lines from the eBPF uprobe program in `ebpf/`).
//!
//! Three buckets:
//! * confirmed-at-runtime — in source and seen live;
//! * static-only — in source, not observed (dead code? untested path?);
//! * runtime-only — observed live but absent from source. This is
//!   the dangerous gap: transitive dependencies, reflection, or
//!   config-driven crypto the AST scan cannot see.

use std::collections::BTreeSet;

use crate::scanner::Finding;

/// Map a runtime token (cipher suite, EVP name, JSON field) to the
/// canonical algorithm names used by the rule table.
fn algorithms_in_line(line: &str) -> Vec<&'static str> {
    let upper = line.to_ascii_uppercase();
    let mut out: Vec<&'static str> = Vec::new();
    let mut push = |name: &'static str| {
        if !out.contains(&name) {
            out.push(name);
        }
    };
    // TLS cipher suites / key-exchange groups.
    if upper.contains("X25519MLKEM768") || upper.contains("MLKEM") || upper.contains("KYBER") {
        push("ML-KEM");
    }
    if upper.contains("X25519") && !upper.contains("X25519MLKEM768") {
        push("X25519");
    }
    if upper.contains("ECDHE") || upper.contains("ECDH") {
        push("ECDH");
    }
    if upper.contains("ECDSA") {
        push("ECDSA");
    }
    if upper.contains("TLS_RSA_WITH") || upper.contains("RSA_PSS") || upper.contains("RSA-PSS") {
        push("RSA");
    }
    if upper.contains("ED25519") {
        push("Ed25519");
    }
    if upper.contains("SECP256R1") || upper.contains("PRIME256V1") || upper.contains("P-256") {
        push("EC (NIST curve)");
    }
    if upper.contains("SECP384R1") || upper.contains("P-384") {
        push("EC (NIST curve)");
    }
    // Symmetric / hash (EVP names, cipher suites).
    if upper.contains("AES_256_GCM") || upper.contains("AES-256-GCM") || upper.contains("AES256") {
        push("AES-256");
    }
    if upper.contains("AES_128_GCM") || upper.contains("AES-128") || upper.contains("AES128") {
        push("AES-128");
    }
    if upper.contains("CHACHA20") {
        push("ChaCha20-Poly1305");
    }
    if upper.contains("3DES") || upper.contains("DES-EDE") || upper.contains("DES_CBC") {
        push("3DES");
    } else if upper.contains("RC4") {
        push("RC4");
    }
    if upper.contains("SHA384") || upper.contains("SHA-384") {
        push("SHA-384");
    } else if upper.contains("SHA256") || upper.contains("SHA-256") {
        push("SHA-256");
    }
    if upper.contains("SHA1") || upper.contains("SHA-1") {
        push("SHA-1");
    }
    if upper.contains("MD5") {
        push("MD5");
    }
    // JSON lines from the eBPF tracer: {"algorithm":"RSA", ...}
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
        if let Some(alg) = v.get("algorithm").and_then(|a| a.as_str()) {
            if let Some(rule) = crate::rules::match_token(alg) {
                push(rule.algorithm);
            }
        }
    }
    out
}

/// Parse a runtime log into the set of observed algorithms.
pub fn parse_runtime_log(text: &str) -> BTreeSet<&'static str> {
    let mut observed = BTreeSet::new();
    for line in text.lines() {
        for alg in algorithms_in_line(line) {
            observed.insert(alg);
        }
    }
    observed
}

#[derive(Debug, PartialEq, Eq)]
pub struct Correlation {
    pub confirmed: Vec<String>,
    pub static_only: Vec<String>,
    pub runtime_only: Vec<String>,
}

pub fn correlate(findings: &[Finding], observed: &BTreeSet<&'static str>) -> Correlation {
    let static_algs: BTreeSet<&str> = findings.iter().map(|f| f.algorithm).collect();
    let confirmed = static_algs
        .iter()
        .filter(|a| observed.contains(*a))
        .map(|a| a.to_string())
        .collect();
    let static_only = static_algs
        .iter()
        .filter(|a| !observed.contains(*a))
        .map(|a| a.to_string())
        .collect();
    let runtime_only = observed
        .iter()
        .filter(|a| !static_algs.contains(*a))
        .map(|a| a.to_string())
        .collect();
    Correlation {
        confirmed,
        static_only,
        runtime_only,
    }
}

pub fn render(corr: &Correlation) -> String {
    let mut out = String::from("\n== Runtime correlation (static vs observed) ==\n");
    let fmt = |label: &str, items: &[String]| {
        if items.is_empty() {
            format!("{label}: (none)\n")
        } else {
            format!("{label}: {}\n", items.join(", "))
        }
    };
    out.push_str(&fmt("confirmed-at-runtime", &corr.confirmed));
    out.push_str(&fmt("static-only (not observed)", &corr.static_only));
    out.push_str(&fmt(
        "runtime-only (NOT in source — investigate: transitive dep / reflection / config)",
        &corr.runtime_only,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls_and_evp_and_json_lines() {
        let log = "\
TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server Temp Key: X25519, 253 bits
SSL_connect:SSLv3/TLS write client hello, cipher ECDHE-RSA-AES128-GCM-SHA256
EVP_DigestInit_ex md=SHA1
{\"pid\":123,\"comm\":\"app\",\"algorithm\":\"MD5\"}
negotiated group: X25519MLKEM768
cipher TLS_RSA_WITH_RC4_128_SHA
";
        let observed = parse_runtime_log(log);
        for expected in [
            "AES-256", "SHA-384", "X25519", "ECDH", "AES-128", "SHA-256", "SHA-1", "MD5", "ML-KEM",
            "RSA", "RC4",
        ] {
            assert!(
                observed.contains(expected),
                "missing {expected}: {observed:?}"
            );
        }
    }

    #[test]
    fn correlate_buckets() {
        // Build findings via a real scan of a temp file.
        let dir = std::env::temp_dir().join("pqc-runtime-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.rs"),
            "let k = RsaKeyPair::new(); let h = Sha256::new();\n",
        )
        .unwrap();
        let result = crate::scanner::scan(&dir, Default::default()).unwrap();
        let observed = parse_runtime_log("cipher TLS_RSA_WITH_RC4_128_SHA\nEVP md=SHA256\n");
        let corr = correlate(&result.findings, &observed);
        assert!(corr.confirmed.contains(&"RSA".to_string()), "{corr:?}");
        assert!(corr.confirmed.contains(&"SHA-256".to_string()), "{corr:?}");
        assert!(corr.runtime_only.contains(&"RC4".to_string()), "{corr:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
