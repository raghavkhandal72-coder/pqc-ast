//! `--fix-patch` end-to-end: generate a patch over a fixture tree,
//! `git apply --check` + apply it, rescan, and assert the weak-hash
//! findings are gone while guidance-only findings (RSA) remain.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run_bin(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args(args)
        .output()
        .expect("run pqc-ast")
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git")
}

#[test]
fn fix_patch_applies_and_rescan_is_clean_of_weak_hashes() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("pqc-ast-fix-patch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("app.py"),
        "import hashlib\n\n\ndef digest(data):\n    a = hashlib.md5(data).hexdigest()\n    b = hashlib.sha1(data).hexdigest()\n    return a, b\n",
    )
    .unwrap();
    fs::write(
        dir.join("keys.py"),
        "from cryptography.hazmat.primitives.asymmetric import rsa\n\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    )
    .unwrap();
    assert!(git(&dir, &["init", "-q"]).status.success());
    assert!(git(&dir, &["add", "-A"]).status.success());

    let patch_path = dir.join("fix.patch");
    let out = run_bin(&[
        "scan",
        dir.to_str().unwrap(),
        "--fix-patch",
        patch_path.to_str().unwrap(),
        "--fail-on",
        "never",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("2 auto-fixed"), "{stderr}");
    assert!(stderr.contains("guidance-only"), "{stderr}");

    let patch = fs::read_to_string(&patch_path).unwrap();
    assert!(
        patch.contains("-    a = hashlib.md5(data).hexdigest()"),
        "{patch}"
    );
    assert!(
        patch.contains("+    a = hashlib.sha256(data).hexdigest()"),
        "{patch}"
    );
    // RSA is guidance-only: never guessed into the patch.
    assert!(!patch.contains("keys.py"), "{patch}");

    let check = git(&dir, &["apply", "--check", "fix.patch"]);
    assert!(
        check.status.success(),
        "git apply --check: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let apply = git(&dir, &["apply", "fix.patch"]);
    assert!(
        apply.status.success(),
        "git apply: {}",
        String::from_utf8_lossy(&apply.stderr)
    );

    // Rescan: MD5/SHA-1 findings gone, RSA finding still reported.
    let out = run_bin(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let algorithms: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["algorithm"].as_str())
        .collect();
    assert!(!algorithms.contains(&"MD5"), "{algorithms:?}");
    assert!(!algorithms.contains(&"SHA-1"), "{algorithms:?}");
    assert!(algorithms.contains(&"RSA"), "{algorithms:?}");

    let _ = fs::remove_dir_all(&dir);
}
