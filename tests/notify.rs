use std::fs;
use std::process::Command;

fn fixture_dir(name: &str, file: &str, body: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-ast-notify-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(file), body).unwrap();
    dir
}

#[test]
fn bell_rings_on_stderr_and_json_stdout_stays_clean() {
    // RSA = critical severity, so the bell must ring.
    let dir = fixture_dir("bell", "app.py", "from Crypto.PublicKey import RSA\n");
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args(["scan", dir.to_str().unwrap(), "--format", "json", "--bell"])
        .output()
        .expect("run scan");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // stdout must remain parseable JSON — no bell bytes, no headline.
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is valid JSON");
    assert!(parsed.get("summary").is_some(), "{stdout}");
    assert!(!stdout.contains('\x07'), "bell leaked into stdout");
    assert!(
        stderr.contains('\x07'),
        "bell missing on stderr: {stderr:?}"
    );
    assert!(stderr.contains("critical"), "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn no_bell_without_opt_in_and_friendly_clean_summary() {
    let dir = fixture_dir("clean", "app.py", "import hashlib\nh = hashlib.sha256()\n");
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args(["scan", dir.to_str().unwrap()])
        .output()
        .expect("run scan");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains('\x07'), "bell rang without --bell");
    assert!(stdout.contains("thank you for connecting"), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}
