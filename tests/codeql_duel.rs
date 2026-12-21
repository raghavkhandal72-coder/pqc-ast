//! CodeQL vs pqc-ast duel fixture: indirect weak crypto named only
//! through byte-code string construction and wrappers must be caught
//! by constant folding, and the clean control must stay clean.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn scan_json(path: PathBuf) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args([
            "scan",
            path.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "never",
        ])
        .output()
        .expect("run pqc-ast");
    assert!(output.status.success(), "scan failed: {output:?}");
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

#[test]
fn duel_fixture_indirect_crypto_is_caught() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("codeql-duel");
    let report = scan_json(dir);
    let findings = report["findings"].as_array().unwrap();

    let app: Vec<&Value> = findings.iter().filter(|f| f["file"] == "app.py").collect();
    let algos: Vec<&str> = app
        .iter()
        .map(|f| f["algorithm"].as_str().unwrap())
        .collect();
    assert_eq!(algos, vec!["SHA-1", "MD5", "RSA"], "app findings: {app:?}");

    // RSA-1024 behind two wrappers, key size written as 512 * 2.
    let rsa = app.iter().find(|f| f["algorithm"] == "RSA").unwrap();
    assert_eq!(rsa["parameter"], "RSA-1024");
    assert_eq!(rsa["rule_id"], "PQC001");

    // Clean control: same tricks, strong algorithm only — no weak or
    // quantum-vulnerable finding may appear.
    let clean: Vec<&Value> = findings
        .iter()
        .filter(|f| f["file"] == "clean.py")
        .collect();
    assert!(
        clean.iter().all(|f| f["classification"] == "strong"),
        "clean findings: {clean:?}"
    );
    assert!(
        clean.iter().any(|f| f["algorithm"] == "SHA-256"),
        "clean findings: {clean:?}"
    );
}
