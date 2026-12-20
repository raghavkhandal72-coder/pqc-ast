//! Kotlin support: JCA string algorithms + SecureRandom seeding,
//! with a clean control that must produce no weak/vulnerable findings.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run_scan(dir: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "never",
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-kotlin-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn kotlin_weak_crypto_detected() {
    let dir = temp_dir("vuln");
    fs::write(
        dir.join("Crypto.kt"),
        "import java.security.MessageDigest\n\
         import java.security.KeyPairGenerator\n\
         import java.security.SecureRandom\n\
         import javax.crypto.Cipher\n\
         fun demo() {\n\
         val md = MessageDigest.getInstance(\"MD5\")\n\
         val sha = MessageDigest.getInstance(\"SHA-1\")\n\
         val des = Cipher.getInstance(\"DES/ECB/PKCS5Padding\")\n\
         val rc4 = Cipher.getInstance(\"RC4\")\n\
         val rsa = KeyPairGenerator.getInstance(\"RSA\")\n\
         val ec = KeyPairGenerator.getInstance(\"EC\")\n\
         val rnd = SecureRandom()\n\
         rnd.setSeed(42L)\n\
         }\n",
    )
    .unwrap();
    let out = run_scan(&dir);
    for expected in [
        "\"kotlin\"",
        "\"MD5\"",
        "\"SHA-1\"",
        "\"DES\"",
        "\"RC4\"",
        "\"RSA\"",
        "PQC115",
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kotlin_clean_control_no_weak_findings() {
    let dir = temp_dir("clean");
    fs::write(
        dir.join("Clean.kt"),
        "import java.security.MessageDigest\n\
         import java.security.SecureRandom\n\
         import javax.crypto.Cipher\n\
         fun demo() {\n\
         val md = MessageDigest.getInstance(\"SHA-256\")\n\
         val aes = Cipher.getInstance(\"AES/GCM/NoPadding\")\n\
         val rnd = SecureRandom()\n\
         val bytes = ByteArray(32)\n\
         rnd.nextBytes(bytes)\n\
         }\n",
    )
    .unwrap();
    let out = run_scan(&dir);
    for forbidden in [
        "\"classification\": \"weak\"",
        "\"classification\": \"quantum-vulnerable\"",
        "PQC115",
    ] {
        assert!(!out.contains(forbidden), "unexpected {forbidden} in {out}");
    }
    let _ = fs::remove_dir_all(&dir);
}
