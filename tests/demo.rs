use std::process::Command;

#[test]
fn demo_scans_bundled_sample_and_exits_zero() {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .arg("demo")
        .output()
        .expect("run demo");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pqc-ast demo"), "{stdout}");
    assert!(
        stdout.to_lowercase().contains("rsa") || stdout.to_lowercase().contains("md5"),
        "{stdout}"
    );
}
