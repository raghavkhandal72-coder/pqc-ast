//! Round-4 integration tests: Swift, LLVM IR taint, prover,
//! attested CBOM, runtime correlation — all through the real binary.
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_pqc-ast"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-round4-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn swift_cryptokit_and_commoncrypto_detected() {
    let dir = temp_dir("swift");
    fs::write(
        dir.join("Crypto.swift"),
        "import CryptoKit\nimport CommonCrypto\n\
         let signing = Curve25519.Signing.PrivateKey()\n\
         let p256 = P256.Signing.PrivateKey()\n\
         let digest = Insecure.MD5.hash(data: data)\n\
         CC_SHA1(bytes, len, &out)\n\
         let alg = kCCAlgorithmDES\n\
         let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA]\n\
         let key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)\n",
    )
    .unwrap();
    let (_, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    for expected in [
        "\"swift\"",
        "X25519",
        "EC (NIST curve)",
        "MD5",
        "SHA-1",
        "DES",
        "RSA",
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn llvm_ir_scan_dispatch_and_flag() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/llvm/kyberslash.ll"
    );
    let (_, out) = run(&["scan", fixture, "--fail-on", "never"]);
    assert!(out.contains("PQC401"), "{out}");
    assert!(out.contains("PQC403"), "{out}");
    let branch = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/llvm/branch.ll");
    let dir = temp_dir("llvm");
    fs::write(dir.join("a.rs"), "fn main() {}\n").unwrap();
    let (_, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--llvm-ir",
        branch,
        "--fail-on",
        "never",
    ]);
    assert!(out.contains("PQC402"), "{out}");
    let clean = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/llvm/clean.ll");
    let (ok, out) = run(&["scan", clean, "--fail-on", "weak"]);
    assert!(ok, "clean IR must exit 0: {out}");
    assert!(!out.contains("PQC40"), "{out}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prover_refutes_downgrade_and_nonce_reuse() {
    let dir = temp_dir("prove");
    fs::write(
        dir.join("kex.rs"),
        "let ss = mlkem768_encapsulate(); let x = x25519_dalek::EphemeralSecret::new();\n\
         // fallback: classical_only when peer lacks ML-KEM\n\
         let nonce = [0u8; 12]; aes_gcm_encrypt(key, nonce, msg);\n",
    )
    .unwrap();
    let (ok, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--prove",
        "--fail-on",
        "never",
    ]);
    assert!(ok);
    assert!(
        out.contains("REFUTED: no silent classical downgrade"),
        "{out}"
    );
    assert!(out.contains("REFUTED: AEAD nonce never reused"), "{out}");
    assert!(out.contains("counterexample"), "{out}");
    assert!(out.contains("DPLL") || out.contains("real Z3"), "{out}");
    // Refuted proof fails the gate when fail-on is not never.
    let (ok, _) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--prove",
        "--fail-on",
        "weak",
    ]);
    assert!(!ok);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prover_proves_safe_hybrid() {
    let dir = temp_dir("prove-safe");
    fs::write(
        dir.join("kex.rs"),
        "let ss = mlkem768_encapsulate(); let x = x25519_dalek::EphemeralSecret::new();\n\
         let combined = hkdf_expand(ss, x);\n\
         let nonce = generate_nonce_random(); aes_gcm_encrypt(key, nonce, msg);\n",
    )
    .unwrap();
    let (_, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--prove",
        "--fail-on",
        "never",
    ]);
    assert!(
        out.contains("PROVEN: no silent classical downgrade"),
        "{out}"
    );
    assert!(out.contains("PROVEN: AEAD nonce never reused"), "{out}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn attested_cbom_verify_and_tamper() {
    let dir = temp_dir("attest");
    fs::write(dir.join("a.rs"), "let k = RsaKeyPair::new();\n").unwrap();
    fs::write(dir.join("b.rs"), "let h = Sha256::new();\n").unwrap();
    let att = dir.join("att.json");
    let (ok, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--attest-cbom",
        att.to_str().unwrap(),
        "--fail-on",
        "never",
    ]);
    assert!(ok, "{out}");
    let att_text = fs::read_to_string(&att).unwrap();
    assert!(att_text.contains("merkle_root"), "{att_text}");
    assert!(att_text.contains("NOT a zero-knowledge"), "{att_text}");
    assert!(!att_text.contains("RsaKeyPair"), "no source in attestation");
    // Inclusion proof for one leaf.
    let (ok, out) = run(&["scan", dir.to_str().unwrap(), "--inclusion-proof", "a.rs"]);
    assert!(ok && out.contains("\"root\""), "{out}");
    // Verify passes on untouched tree.
    let (ok, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--verify-attestation",
        att.to_str().unwrap(),
    ]);
    assert!(ok && out.contains("VERIFIED"), "{out}");
    // Tamper: change a file, verify must fail.
    fs::write(dir.join("b.rs"), "let h = Md5::new();\n").unwrap();
    let (ok, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--verify-attestation",
        att.to_str().unwrap(),
    ]);
    assert!(!ok && out.contains("MISMATCH"), "{out}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_correlation_buckets() {
    let dir = temp_dir("runtime");
    fs::write(dir.join("a.rs"), "let k = RsaKeyPair::new();\n").unwrap();
    let log = dir.join("tls.log");
    fs::write(
        &log,
        "TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\ncipher TLS_RSA_WITH_RC4_128_SHA\n{\"algorithm\":\"MD5\",\"pid\":7}\n",
    )
    .unwrap();
    let (_, out) = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--runtime-log",
        log.to_str().unwrap(),
        "--fail-on",
        "never",
    ]);
    assert!(out.contains("confirmed-at-runtime: RSA"), "{out}");
    assert!(out.contains("runtime-only"), "{out}");
    assert!(out.contains("RC4") && out.contains("MD5"), "{out}");
    let _ = fs::remove_dir_all(&dir);
}
