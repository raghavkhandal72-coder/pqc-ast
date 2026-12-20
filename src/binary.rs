//! Binary scan: byte/string indicators of embedded crypto in a
//! compiled artifact, plus source-vs-binary algorithm diff.
//! No disassembly/symbol-table parsing: printable-string and known
//! constant scanning only (documented limit, docs/DESIGN.md).

use std::collections::BTreeSet;

use anyhow::{Context, Result};

use crate::rules;
use crate::scanner::{make_finding, Finding};

/// (needle, rule id) searched in printable strings of the binary.
const STRING_MARKERS: &[(&str, &str)] = &[
    ("RSA_public_encrypt", "PQC001"),
    ("RSA_generate_key", "PQC001"),
    ("EVP_PKEY_RSA", "PQC001"),
    ("ECDSA_do_sign", "PQC002"),
    ("ECDH_compute_key", "PQC003"),
    ("MD5_Init", "PQC102"),
    ("MD5(", "PQC102"),
    ("SHA1_Init", "PQC101"),
    ("SHA1(", "PQC101"),
    ("EVP_des", "PQC104"),
    ("DES_cbc_encrypt", "PQC104"),
    ("RC4_set_key", "PQC105"),
    ("EVP_rc4", "PQC105"),
    ("ML-KEM", "PQC201"),
    ("MLKEM", "PQC201"),
    ("X25519", "PQC004"),
];

/// AES S-box first 16 bytes; SHA-1 IV (big-endian words).
const AES_SBOX_PREFIX: &[u8] = &[
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
];
const SHA1_IV: &[u8] = &[
    0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89, 0x98, 0xba, 0xdc, 0xfe, 0x10, 0x32, 0x54, 0x76,
    0xc3, 0xd2, 0xe1, 0xf0,
];

pub fn scan_binary_bytes(bytes: &[u8], display: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    // Printable ASCII strings (len >= 4), like `strings`.
    let mut current: Vec<u8> = Vec::new();
    let mut strings: Vec<String> = Vec::new();
    for b in bytes.iter().chain(std::iter::once(&0u8)) {
        if (0x20..0x7f).contains(b) {
            current.push(*b);
        } else {
            if current.len() >= 4 {
                strings.push(String::from_utf8_lossy(&current).into_owned());
            }
            current.clear();
        }
    }
    for s in &strings {
        for (needle, rule_id) in STRING_MARKERS {
            if s.contains(needle) && seen.insert(rule_id) {
                let mut f = make_finding(
                    rules::rule_by_id(rule_id),
                    display,
                    1,
                    1,
                    "binary",
                    needle,
                    format!("embedded string: {}", truncate(s)),
                    None,
                );
                f.guidance = format!(
                    "{} Found as embedded string/symbol name in binary (string scan only; reachability not proven).",
                    f.guidance
                );
                findings.push(f);
            }
        }
    }
    if bytes
        .windows(AES_SBOX_PREFIX.len())
        .any(|w| w == AES_SBOX_PREFIX)
    {
        findings.push(make_finding(
            rules::rule_by_id("PQC301"),
            display,
            1,
            1,
            "binary",
            "AES S-box constant",
            "AES S-box table prefix bytes present".into(),
            None,
        ));
    }
    if bytes.windows(SHA1_IV.len()).any(|w| w == SHA1_IV) && seen.insert("PQC101") {
        let mut f = make_finding(
            rules::rule_by_id("PQC101"),
            display,
            1,
            1,
            "binary",
            "SHA-1 IV constant",
            "SHA-1 initial-value constants present".into(),
            None,
        );
        f.guidance = format!("{} Detected via SHA-1 IV byte constant.", f.guidance);
        findings.push(f);
    }
    findings
}

fn truncate(s: &str) -> String {
    if s.chars().count() > 100 {
        format!("{}...", s.chars().take(97).collect::<String>())
    } else {
        s.to_owned()
    }
}

pub fn scan_binary(path: &std::path::Path) -> Result<Vec<Finding>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read binary {}", path.display()))?;
    Ok(scan_binary_bytes(&bytes, &path.display().to_string()))
}

/// Algorithms present in binary findings but absent from source findings.
pub fn binary_only_algorithms(source: &[Finding], binary: &[Finding]) -> Vec<String> {
    let source_algos: BTreeSet<&str> = source.iter().map(|f| f.algorithm).collect();
    let mut out: Vec<String> = binary
        .iter()
        .map(|f| f.algorithm)
        .filter(|a| !source_algos.contains(a))
        .map(str::to_owned)
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_string_and_constant_scan() {
        let mut blob = b"\x7fELF\0\0RSA_public_encrypt\0MD5_Init\0hello".to_vec();
        blob.extend_from_slice(AES_SBOX_PREFIX);
        blob.extend_from_slice(SHA1_IV);
        let f = scan_binary_bytes(&blob, "app.bin");
        let algos: Vec<&str> = f.iter().map(|x| x.algorithm).collect();
        assert!(algos.contains(&"RSA"), "{algos:?}");
        assert!(algos.contains(&"MD5"));
        assert!(algos.contains(&"SHA-1"));
        assert!(algos.contains(&"AES-256"));
        assert!(scan_binary_bytes(b"nothing here", "x").is_empty());
    }

    #[test]
    fn diff_reports_binary_only() {
        let blob = b"RSA_public_encrypt\0MD5_Init\0".to_vec();
        let binary = scan_binary_bytes(&blob, "app.bin");
        let diff = binary_only_algorithms(&[], &binary);
        assert_eq!(diff, vec!["MD5".to_string(), "RSA".to_string()]);
    }
}
