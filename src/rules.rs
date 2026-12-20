//! The crypto rule table and identifier matching.
//!
//! Matching is segment-aware so that `createECDH`, `x25519_dalek`, and
//! `ML_KEM_768` match their algorithms while `description` does not match
//! DES and `shared_secret` does not match SHA. An identifier is split into
//! segments on separators (`_`, `-`, `.`), camelCase boundaries, and
//! digit→letter transitions (`md5sum` → `md5`, `sum`). A pattern matches
//! when it equals the whole normalized token, one segment, or a run of
//! consecutive segments (`ml` + `kem` + `768`). The longest matching
//! pattern wins, so `XChaCha20Poly1305` is not also reported as ChaCha,
//! and `3DES` is not also reported as DES.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Classification {
    /// Broken by a cryptographically relevant quantum computer (Shor).
    QuantumVulnerable,
    /// Classically weak, or quantum-reduced below an acceptable margin.
    Weak,
    /// NIST-standardized post-quantum algorithm.
    PostQuantum,
    /// Classical algorithm with no known quantum break at this size.
    Strong,
}

impl Classification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::Weak => "weak",
            Self::PostQuantum => "post-quantum",
            Self::Strong => "strong",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// SARIF result level for this severity.
    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub algorithm: &'static str,
    pub classification: Classification,
    pub severity: Severity,
    /// Normalized (lowercase, alphanumeric-only) spellings to match.
    pub patterns: &'static [&'static str],
    pub guidance: &'static str,
    /// CycloneDX `algorithmProperties.primitive` value.
    pub primitive: &'static str,
    /// Well-known algorithm OID, where one unambiguously exists.
    pub oid: Option<&'static str>,
}

use Classification::{PostQuantum, QuantumVulnerable, Strong, Weak};
use Severity::{Critical, High, Info, Low, Medium};

pub const RULES: &[Rule] = &[
    // ---- Quantum-vulnerable (Shor) -------------------------------------
    Rule {
        id: "PQC001",
        algorithm: "RSA",
        classification: QuantumVulnerable,
        severity: Critical,
        patterns: &["rsa"],
        guidance: "Migrate RSA key establishment to ML-KEM (FIPS 203), ideally hybrid \
                   X25519+ML-KEM-768 during transition; migrate RSA signatures to ML-DSA (FIPS 204).",
        primitive: "pke",
        oid: Some("1.2.840.113549.1.1.1"),
    },
    Rule {
        id: "PQC002",
        algorithm: "ECDSA",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &["ecdsa"],
        guidance: "Migrate ECDSA signatures to ML-DSA (FIPS 204); consider SLH-DSA (FIPS 205) \
                   where hash-based signatures are preferred.",
        primitive: "signature",
        oid: Some("1.2.840.10045.2.1"),
    },
    Rule {
        id: "PQC003",
        algorithm: "ECDH",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &["ecdh", "ecmqv"],
        guidance: "Replace ECDH-only key agreement with hybrid X25519+ML-KEM-768, then ML-KEM \
                   (FIPS 203) as peers allow.",
        primitive: "key-agree",
        oid: None,
    },
    Rule {
        id: "PQC004",
        algorithm: "X25519",
        classification: QuantumVulnerable,
        severity: Medium,
        patterns: &["x25519", "curve25519", "scalarmult"],
        guidance: "X25519 alone is classical-only: combine it with ML-KEM-768 in a hybrid key \
                   exchange (e.g. X25519MLKEM768) so the session stays secure if either holds.",
        primitive: "key-agree",
        oid: Some("1.3.101.110"),
    },
    Rule {
        id: "PQC005",
        algorithm: "Ed25519",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &["ed25519", "eddsa", "ed448"],
        guidance: "Migrate EdDSA signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        primitive: "signature",
        oid: Some("1.3.101.112"),
    },
    Rule {
        id: "PQC006",
        algorithm: "DSA",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &["dsa"],
        guidance: "Migrate DSA signatures to ML-DSA (FIPS 204).",
        primitive: "signature",
        oid: Some("1.2.840.10040.4.1"),
    },
    Rule {
        id: "PQC007",
        algorithm: "Diffie-Hellman",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &["diffiehellman", "dh"],
        guidance: "Replace finite-field DH key agreement with hybrid X25519+ML-KEM-768, then \
                   ML-KEM (FIPS 203) as peers allow.",
        primitive: "key-agree",
        oid: Some("1.2.840.113549.1.3.1"),
    },
    Rule {
        id: "PQC008",
        algorithm: "EC (NIST curve)",
        classification: QuantumVulnerable,
        severity: High,
        patterns: &[
            "secp256r1", "secp384r1", "secp521r1", "secp256k1", "prime256v1", "nistp256",
            "nistp384", "nistp521", "p256", "p384", "p521",
        ],
        guidance: "NIST-curve EC (ECDSA/ECDH) is quantum-vulnerable: migrate signatures to \
                   ML-DSA (FIPS 204) and key agreement to hybrid X25519+ML-KEM-768.",
        primitive: "key-agree",
        oid: None,
    },
    Rule {
        id: "PQC009",
        algorithm: "X448",
        classification: QuantumVulnerable,
        severity: Medium,
        patterns: &["x448", "curve448"],
        guidance: "X448 alone is classical-only: combine key agreement with ML-KEM-768 in a \
                   hybrid exchange during transition.",
        primitive: "key-agree",
        oid: Some("1.3.101.111"),
    },
    // ---- Weak -----------------------------------------------------------
    Rule {
        id: "PQC101",
        algorithm: "SHA-1",
        classification: Weak,
        severity: High,
        patterns: &["sha1"],
        guidance: "Replace SHA-1 with SHA-256 or SHA-384 (SHA-1 collisions are practical).",
        primitive: "hash",
        oid: Some("1.3.14.3.2.26"),
    },
    Rule {
        id: "PQC102",
        algorithm: "MD5",
        classification: Weak,
        severity: High,
        patterns: &["md5"],
        guidance: "Replace MD5 with SHA-256 or SHA-384; for password hashing use Argon2id.",
        primitive: "hash",
        oid: Some("1.2.840.113549.2.5"),
    },
    Rule {
        id: "PQC103",
        algorithm: "3DES",
        classification: Weak,
        severity: Medium,
        patterns: &["3des", "tripledes", "desede", "tdea"],
        guidance: "Replace 3DES with AES-256-GCM or ChaCha20-Poly1305.",
        primitive: "block-cipher",
        oid: Some("1.2.840.113549.3.7"),
    },
    Rule {
        id: "PQC104",
        algorithm: "DES",
        classification: Weak,
        severity: High,
        patterns: &["des"],
        guidance: "Replace DES with AES-256-GCM or ChaCha20-Poly1305.",
        primitive: "block-cipher",
        oid: Some("1.3.14.3.2.7"),
    },
    Rule {
        id: "PQC105",
        algorithm: "RC4",
        classification: Weak,
        severity: High,
        patterns: &["rc4", "arcfour"],
        guidance: "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.",
        primitive: "stream-cipher",
        oid: Some("1.2.840.113549.3.4"),
    },
    Rule {
        id: "PQC106",
        algorithm: "AES-128",
        classification: Weak,
        severity: Medium,
        patterns: &["aes128"],
        guidance: "Prefer AES-256: Grover's algorithm roughly halves symmetric security, \
                   leaving AES-128 with a ~64-bit quantum margin.",
        primitive: "block-cipher",
        oid: None,
    },
    Rule {
        id: "PQC107",
        algorithm: "ECB mode",
        classification: Weak,
        severity: High,
        patterns: &["ecb"],
        guidance: "ECB mode leaks plaintext patterns: use an AEAD mode such as AES-256-GCM or \
                   ChaCha20-Poly1305.",
        primitive: "block-cipher",
        oid: None,
    },
    Rule {
        id: "PQC108",
        algorithm: "MD4",
        classification: Weak,
        severity: High,
        patterns: &["md4"],
        guidance: "Replace MD4 with SHA-256 or SHA-384; for password hashing use Argon2id.",
        primitive: "hash",
        oid: None,
    },
    Rule {
        id: "PQC109",
        algorithm: "Blowfish",
        classification: Weak,
        severity: Medium,
        patterns: &["blowfish"],
        guidance: "Replace Blowfish (64-bit block, Sweet32) with AES-256-GCM or ChaCha20-Poly1305.",
        primitive: "block-cipher",
        oid: None,
    },
    // ---- Post-quantum ---------------------------------------------------
    Rule {
        id: "PQC201",
        algorithm: "ML-KEM",
        classification: PostQuantum,
        severity: Info,
        patterns: &["mlkem", "kyber"],
        guidance: "ML-KEM (FIPS 203) detected. Prefer ML-KEM-768 or higher, deployed hybrid \
                   with X25519 during transition.",
        primitive: "pke",
        oid: None,
    },
    Rule {
        id: "PQC202",
        algorithm: "ML-DSA",
        classification: PostQuantum,
        severity: Info,
        patterns: &["mldsa", "dilithium"],
        guidance: "ML-DSA (FIPS 204) detected. Prefer ML-DSA-65 or higher for long-lived keys.",
        primitive: "signature",
        oid: None,
    },
    Rule {
        id: "PQC203",
        algorithm: "SLH-DSA",
        classification: PostQuantum,
        severity: Info,
        patterns: &["slhdsa", "sphincs"],
        guidance: "SLH-DSA (FIPS 205) detected.",
        primitive: "signature",
        oid: None,
    },
    Rule {
        id: "PQC204",
        algorithm: "FN-DSA",
        classification: PostQuantum,
        severity: Info,
        patterns: &["fndsa", "falcon"],
        guidance: "FN-DSA/Falcon detected; track the final FIPS 206 standard.",
        primitive: "signature",
        oid: None,
    },
    // ---- Strong classical ----------------------------------------------
    Rule {
        id: "PQC301",
        algorithm: "AES-256",
        classification: Strong,
        severity: Info,
        patterns: &["aes256"],
        guidance: "AES-256 retains a ~128-bit quantum margin; no migration needed.",
        primitive: "block-cipher",
        oid: None,
    },
    Rule {
        id: "PQC302",
        algorithm: "SHA-256",
        classification: Strong,
        severity: Info,
        patterns: &["sha256"],
        guidance: "SHA-256 is quantum-resistant at current margins; no migration needed.",
        primitive: "hash",
        oid: Some("2.16.840.1.101.3.4.2.1"),
    },
    Rule {
        id: "PQC303",
        algorithm: "SHA-384",
        classification: Strong,
        severity: Info,
        patterns: &["sha384"],
        guidance: "SHA-384 is quantum-resistant at current margins; no migration needed.",
        primitive: "hash",
        oid: Some("2.16.840.1.101.3.4.2.2"),
    },
    Rule {
        id: "PQC304",
        algorithm: "SHA-512",
        classification: Strong,
        severity: Info,
        patterns: &["sha512"],
        guidance: "SHA-512 is quantum-resistant at current margins; no migration needed.",
        primitive: "hash",
        oid: Some("2.16.840.1.101.3.4.2.3"),
    },
    Rule {
        id: "PQC305",
        algorithm: "XChaCha20-Poly1305",
        classification: Strong,
        severity: Info,
        patterns: &["xchacha20poly1305"],
        guidance: "XChaCha20-Poly1305 is quantum-resistant at current margins; no migration needed.",
        primitive: "ae",
        oid: None,
    },
    Rule {
        id: "PQC306",
        algorithm: "ChaCha20-Poly1305",
        classification: Strong,
        severity: Info,
        patterns: &["chacha20poly1305"],
        guidance: "ChaCha20-Poly1305 is quantum-resistant at current margins; no migration needed.",
        primitive: "ae",
        oid: None,
    },
    Rule {
        id: "PQC307",
        algorithm: "Argon2",
        classification: Strong,
        severity: Info,
        patterns: &["argon2", "argon2id"],
        guidance: "Argon2id is the recommended password hash; tune memory/time cost to current guidance.",
        primitive: "kdf",
        oid: None,
    },
    Rule {
        id: "PQC308",
        algorithm: "BLAKE3",
        classification: Strong,
        severity: Info,
        patterns: &["blake3"],
        guidance: "BLAKE3 is quantum-resistant at current margins; no migration needed.",
        primitive: "hash",
        oid: None,
    },

    // ---- Migration-risk heuristics (config / buffers / hybrid) ----------
    Rule { id: "PQC110", algorithm: "Legacy TLS", classification: Weak, severity: High,
        patterns: &["tlsv1", "tlsv11", "sslv3"], guidance: "Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2+ (prefer 1.3) and plan hybrid X25519+ML-KEM-768 key exchange.",
        primitive: "protocol", oid: None },
    Rule { id: "PQC111", algorithm: "Legacy crypto package", classification: Weak, severity: Medium,
        patterns: &["rustcrypto"], guidance: "Legacy/unmaintained crypto package in lockfile inventory: audit usage and migrate to maintained primitives (e.g. RustCrypto current crates, hashlib, WebCrypto). Presence alone does not prove weak algorithms are used.",
        primitive: "library", oid: None },
    Rule { id: "PQC112", algorithm: "PQC buffer overflow risk", classification: Weak, severity: Medium,
        patterns: &["pqcbufferoverflow"], guidance: "Fixed-size buffer/column is smaller than ML-KEM/ML-DSA artifacts: enlarge or make length-prefixed/dynamic before migrating, and test fragmentation/MTU behaviour.",
        primitive: "other", oid: None },
    Rule { id: "PQC113", algorithm: "Hybrid combiner unverified", classification: Weak, severity: Medium,
        patterns: &["hybriduncombined"], guidance: "Classical and ML-KEM secrets appear in one file but no KDF/combiner call referencing both was found (heuristic): combine via HKDF/X-Wing-style combiner with ciphertext/context binding; never concatenate raw secrets or use them separately.",
        primitive: "kdf", oid: None },
    Rule { id: "PQC205", algorithm: "Hybrid combiner", classification: PostQuantum, severity: Info,
        patterns: &["hybridok"], guidance: "Classical + ML-KEM secrets appear to flow into a KDF/combiner (heuristic dataflow-lite, not a proof): verify domain separation and ciphertext/context binding manually.",
        primitive: "kdf", oid: None },
    Rule { id: "PQC114", algorithm: "Classical-only key exchange", classification: QuantumVulnerable, severity: Low,
        patterns: &["classicalonly"], guidance: "Classical-only key exchange with no ML-KEM in file: harvest-now-decrypt-later / downgrade risk; add hybrid X25519+ML-KEM-768.",
        primitive: "key-agree", oid: None },
    Rule { id: "PQC115", algorithm: "Deterministic SecureRandom seed", classification: Weak, severity: High,
        patterns: &["setseed"], guidance: "Seeding SecureRandom (setSeed) with a fixed/predictable value makes output deterministic on some providers: never seed manually; let the OS entropy source seed it.",
        primitive: "rng", oid: None },
    // ---- LLVM IR secret-taint (KyberSlash class) ------------------------
    Rule { id: "PQC401", algorithm: "Secret-dependent division", classification: Weak, severity: High,
        patterns: &["kyberslash"], guidance: "Variable-time division/remainder on secret data (KyberSlash class): replace with constant-time Barrett/Montgomery reduction or masked arithmetic; division latency leaks secret bits.",
        primitive: "other", oid: None },
    Rule { id: "PQC402", algorithm: "Secret-dependent branch", classification: Weak, severity: High,
        patterns: &["secretbranch"], guidance: "Conditional branch on secret data leaks through timing/cache: use constant-time selection (cmov/masking) instead of control flow.",
        primitive: "other", oid: None },
    Rule { id: "PQC403", algorithm: "Secret-indexed memory", classification: Weak, severity: High,
        patterns: &["secretindex"], guidance: "Memory access indexed by secret data leaks through cache timing: use constant-time table access (bitsliced / gather with masking) or prefetch the whole table.",
        primitive: "other", oid: None },
    Rule { id: "PQC404", algorithm: "Secret select", classification: Weak, severity: Info,
        patterns: &["secretselect"], guidance: "select on a secret condition usually lowers to cmov, but that is target-dependent: verify the emitted assembly is branchless on every target you ship.",
        primitive: "other", oid: None },
];

/// Split a token into lowercase segments: on non-alphanumeric separators,
/// camelCase boundaries (including acronym ends like `ECDHKey`), and
/// digit→letter transitions (`md5sum` → `md5`, `sum`).
fn segments(token: &str) -> Vec<String> {
    let chars: Vec<char> = token.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some(prev) = current.chars().last() {
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            let boundary = (prev.is_lowercase() && c.is_uppercase())
                || (prev.is_uppercase() && c.is_uppercase() && next_is_lower)
                || (prev.is_ascii_digit() && c.is_alphabetic());
            if boundary {
                out.push(std::mem::take(&mut current));
            }
        }
        current.extend(c.to_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Every string a pattern may legitimately equal for this token: the whole
/// normalized token, each segment, and each run of consecutive segments.
fn match_candidates(token: &str) -> Vec<String> {
    let segs = segments(token);
    // Also refine segments at letter/digit transitions so `Kyber768`
    // yields `kyber` and `MlKem768` yields `ml` + `kem`, while the
    // unrefined segments keep `x25519` and `sha256` intact.
    let mut refined: Vec<String> = Vec::new();
    for seg in &segs {
        let mut current = String::new();
        for c in seg.chars() {
            if let Some(prev) = current.chars().last() {
                if prev.is_alphabetic() != c.is_alphabetic() {
                    refined.push(std::mem::take(&mut current));
                }
            }
            current.push(c);
        }
        if !current.is_empty() {
            refined.push(current);
        }
    }

    let mut candidates = Vec::new();
    for list in [&segs, &refined] {
        for start in 0..list.len() {
            let mut joined = String::new();
            for seg in &list[start..] {
                joined.push_str(seg);
                candidates.push(joined.clone());
            }
        }
    }
    candidates
}

/// Find the best rule for one identifier / string-literal token, if any.
/// The longest matching pattern wins; ties break toward the more severe
/// rule so e.g. a token naming both a weak and a strong algorithm is
/// reported as the weak one.
pub fn match_token(token: &str) -> Option<&'static Rule> {
    if token.len() < 2 || token.len() > 128 {
        return None;
    }
    let candidates = match_candidates(token);
    let mut best: Option<(&Rule, usize)> = None;
    for rule in RULES {
        for pattern in rule.patterns {
            if candidates.iter().any(|c| c == pattern) {
                let better = match best {
                    None => true,
                    Some((best_rule, best_len)) => {
                        pattern.len() > best_len
                            || (pattern.len() == best_len && rule.severity > best_rule.severity)
                    }
                };
                if better {
                    best = Some((rule, pattern.len()));
                }
            }
        }
    }
    best.map(|(rule, _)| rule)
}

pub fn rule_by_id(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).expect("known rule id")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algorithm(token: &str) -> Option<&'static str> {
        match_token(token).map(|r| r.algorithm)
    }

    #[test]
    fn matches_camel_snake_and_kebab_spellings() {
        assert_eq!(algorithm("RsaKeyPair"), Some("RSA"));
        assert_eq!(algorithm("createECDH"), Some("ECDH"));
        assert_eq!(algorithm("x25519_dalek"), Some("X25519"));
        assert_eq!(algorithm("ML-KEM-768"), Some("ML-KEM"));
        assert_eq!(algorithm("ml_kem_768"), Some("ML-KEM"));
        assert_eq!(algorithm("Kyber768"), Some("ML-KEM"));
        assert_eq!(algorithm("sha-256"), Some("SHA-256"));
        assert_eq!(algorithm("SHA256"), Some("SHA-256"));
        assert_eq!(algorithm("md5sum"), Some("MD5"));
        assert_eq!(algorithm("Aes256Gcm"), Some("AES-256"));
        assert_eq!(algorithm("ChaCha20Poly1305"), Some("ChaCha20-Poly1305"));
        assert_eq!(algorithm("XChaCha20Poly1305"), Some("XChaCha20-Poly1305"));
        assert_eq!(algorithm("triple_des"), Some("3DES"));
        assert_eq!(algorithm("DiffieHellman"), Some("Diffie-Hellman"));
        assert_eq!(algorithm("sphincsplus"), None); // segment is sphincsplus, not sphincs
        assert_eq!(algorithm("SphincsPlus"), Some("SLH-DSA"));
        assert_eq!(algorithm("SECP256R1"), Some("EC (NIST curve)"));
        assert_eq!(algorithm("prime256v1"), Some("EC (NIST curve)"));
        assert_eq!(algorithm("x448"), Some("X448"));
        assert_eq!(algorithm("AES/ECB/PKCS5Padding"), Some("ECB mode"));
        assert_eq!(algorithm("md4"), Some("MD4"));
        assert_eq!(algorithm("Blowfish"), Some("Blowfish"));
        assert_eq!(algorithm("argon2id"), Some("Argon2"));
        assert_eq!(algorithm("blake3"), Some("BLAKE3"));
    }

    #[test]
    fn avoids_substring_false_positives() {
        assert_eq!(algorithm("description"), None);
        assert_eq!(algorithm("shared_secret"), None);
        assert_eq!(algorithm("address"), None);
        assert_eq!(algorithm("parse_args"), None);
        assert_eq!(algorithm("design"), None);
        assert_eq!(algorithm("ordinary"), None);
    }

    #[test]
    fn classifications_are_sane() {
        assert_eq!(
            match_token("rsa").unwrap().classification,
            Classification::QuantumVulnerable
        );
        assert_eq!(
            match_token("sha1").unwrap().classification,
            Classification::Weak
        );
        assert_eq!(
            match_token("mldsa").unwrap().classification,
            Classification::PostQuantum
        );
        assert_eq!(
            match_token("aes256").unwrap().classification,
            Classification::Strong
        );
    }
}
