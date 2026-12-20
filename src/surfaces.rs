//! Non-code crypto surfaces: PEM certs/keys, TLS/infra configs, and
//! dependency lockfiles. Text/OID heuristics with documented limits —
//! see docs/DESIGN.md. A lockfile hit is inventory, not proof of use.

use crate::rules;
use crate::scanner::{make_finding, Finding};

/// File kinds scanned as non-code surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Pem,
    Config,
    Lockfile,
    Sql,
}

impl Surface {
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "pem" | "crt" | "cer" | "key") {
            return Some(Self::Pem);
        }
        if matches!(
            name.as_str(),
            "cargo.lock" | "go.mod" | "package-lock.json" | "yarn.lock" | "poetry.lock"
        ) {
            return Some(Self::Lockfile);
        }
        if ext == "sql" {
            return Some(Self::Sql);
        }
        if matches!(
            ext.as_str(),
            "conf" | "cfg" | "tf" | "yaml" | "yml" | "toml"
        ) || name.contains("nginx")
            || name.contains("haproxy")
            || name.contains("envoy")
        {
            return Some(Self::Config);
        }
        None
    }

    pub fn language(&self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Config => "config",
            Self::Lockfile => "lockfile",
            Self::Sql => "sql",
        }
    }
}

fn b64_decode(s: &str) -> Vec<u8> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| val(*b).is_some()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c).unwrap_or(0) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    out
}

/// (DER OID TLV bytes, rule id, label). Minimal OID scan: presence of
/// the algorithm OID in the DER, not full ASN.1 parsing — a coincidental
/// byte sequence inside key material could false-positive (documented).
const OID_MARKERS: &[(&[u8], &str, &str)] = &[
    (
        &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ],
        "PQC001",
        "rsaEncryption OID 1.2.840.113549.1.1.1",
    ),
    (
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        "PQC003",
        "ecPublicKey OID 1.2.840.10045.2.1",
    ),
    (
        &[0x06, 0x03, 0x2b, 0x65, 0x70],
        "PQC005",
        "id-Ed25519 OID 1.3.101.112",
    ),
];

pub fn scan_pem(source: &str, file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut block_start = 1usize;
    let mut in_block = false;
    let mut b64 = String::new();
    let mut header = String::new();
    let flush = |findings: &mut Vec<Finding>, header: &str, b64: &str, line: usize| {
        let der = b64_decode(b64);
        for (marker, rule_id, label) in OID_MARKERS {
            if der.windows(marker.len()).any(|w| w == *marker) {
                let mut f = make_finding(
                    rules::rule_by_id(rule_id),
                    file,
                    line,
                    1,
                    "pem",
                    label,
                    format!("-----BEGIN {header}----- ({label})"),
                    None,
                );
                f.guidance = format!(
                    "{} Detected via minimal DER OID scan of the PEM block (not full X.509 parsing; key size/expiry not inspected).",
                    f.guidance
                );
                findings.push(f);
            }
        }
    };
    for (i, line) in source.lines().enumerate() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("-----BEGIN ") {
            in_block = true;
            block_start = i + 1;
            header = rest.trim_end_matches('-').trim().to_owned();
            b64.clear();
        } else if t.starts_with("-----END ") {
            if in_block {
                flush(&mut findings, &header, &b64, block_start);
            }
            in_block = false;
        } else if in_block && !t.contains(':') {
            b64.push_str(t);
        }
    }
    findings
}

const WEAK_CIPHERS: &[(&str, &str)] = &[
    ("rc4", "PQC105"),
    ("3des", "PQC103"),
    ("des-cbc", "PQC104"),
    ("null", "PQC110"),
    ("export", "PQC110"),
    ("md5", "PQC102"),
];

pub fn scan_config(source: &str, file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (i, line) in source.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let trimmed = lower.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let push = |rule_id: &str, matched: &str, findings: &mut Vec<Finding>| {
            if !findings
                .iter()
                .any(|f: &Finding| f.line == i + 1 && f.rule_id == rule_id)
            {
                findings.push(make_finding(
                    rules::rule_by_id(rule_id),
                    file,
                    i + 1,
                    1,
                    "config",
                    matched,
                    line.trim().to_owned(),
                    None,
                ));
            }
        };
        // Legacy TLS versions (but not TLSv1.2/TLSv1.3 / TLS1_2).
        for pat in [
            "tlsv1.1", "tlsv1 ", "tlsv1;", "tls1_0", "tls1_1", "sslv3", "tlsv1.0",
        ] {
            if lower.contains(pat) {
                push("PQC110", pat.trim(), &mut findings);
            }
        }
        if lower.contains("ssl_protocols") || lower.contains("tls") || lower.contains("cipher") {
            for (pat, rule_id) in WEAK_CIPHERS {
                if lower.contains(pat) {
                    push(rule_id, pat, &mut findings);
                }
            }
            // RSA key-exchange suites (no forward secrecy, quantum-vuln):
            // TLS_RSA_WITH_*, ECDHE-RSA is auth-only so excluded.
            if lower.contains("tls_rsa_with") || lower.contains("rsa_with") {
                push("PQC001", "TLS_RSA_WITH", &mut findings);
            }
        }
    }
    findings
}

/// Legacy crypto packages: (name, note). Inventory wording only.
const LEGACY_PACKAGES: &[&str] = &[
    "rust-crypto",
    "pycrypto",
    "node-forge",
    "crypto-js",
    "sha1",
    "md5",
    "des",
    "rc4",
    "tripledes",
];

pub fn scan_lockfile(source: &str, file: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (i, line) in source.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for pkg in LEGACY_PACKAGES {
            // Quoted name (Cargo.lock/package-lock) or module path (go.mod).
            let quoted = format!("\"{pkg}\"");
            if lower.contains(&quoted) || lower.contains(&format!("/{pkg} ")) {
                let mut f = make_finding(
                    rules::rule_by_id("PQC111"),
                    file,
                    i + 1,
                    1,
                    "lockfile",
                    pkg,
                    line.trim().to_owned(),
                    None,
                );
                f.guidance = format!(
                    "Legacy crypto package '{pkg}' present in lockfile inventory. {}",
                    f.guidance
                );
                if !findings
                    .iter()
                    .any(|x: &Finding| x.line == i + 1 && x.matched_text == *pkg)
                {
                    findings.push(f);
                }
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_oid_scan() {
        // Synthetic DER containing rsaEncryption OID TLV, base64'd.
        let der: Vec<u8> = vec![
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        // base64 of the above, computed by hand via known encoding
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64_encode(&der)
        );
        let f = scan_pem(&pem, "cert.pem");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].algorithm, "RSA");
        assert!(scan_pem(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "x.pem"
        )
        .is_empty());
    }

    fn b64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut acc = 0u32;
            for (i, b) in chunk.iter().enumerate() {
                acc |= (*b as u32) << (16 - 8 * i);
            }
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(T[((acc >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn config_and_lockfile() {
        let cfg = "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers RC4-SHA:TLS_RSA_WITH_AES_128_CBC_SHA;\n# ssl_protocols TLSv1;\n";
        let f = scan_config(cfg, "nginx.conf");
        assert!(f.iter().any(|x| x.rule_id == "PQC110"));
        assert!(f.iter().any(|x| x.algorithm == "RC4"));
        assert!(f.iter().any(|x| x.algorithm == "RSA"));
        assert_eq!(f.iter().filter(|x| x.line == 3).count(), 0);
        let lock = "name = \"rust-crypto\"\nname = \"serde\"\n\"node-forge\": \"1.0\"\n";
        let f = scan_lockfile(lock, "Cargo.lock");
        assert_eq!(f.len(), 2);
    }
}
