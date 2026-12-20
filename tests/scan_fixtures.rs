//! End-to-end tests: run the real binary over the fixture trees and
//! assert detections per language plus SARIF/CBOM report shape.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args(args)
        .output()
        .expect("run pqc-ast")
}

fn run_json(dir: &str, format: &str) -> (Output, Value) {
    let path = fixture_dir(dir);
    let output = run(&[
        "scan",
        path.to_str().unwrap(),
        "--format",
        format,
        "--fail-on",
        "never",
    ]);
    let value: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{format} output is not JSON: {e}"));
    (output, value)
}

fn algorithms_for<'a>(report: &'a Value, language: &str) -> Vec<&'a str> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["language"] == language)
        .map(|f| f["algorithm"].as_str().unwrap())
        .collect()
}

#[test]
fn detects_vulnerable_crypto_in_every_language() {
    let (output, report) = run_json("vulnerable", "json");
    assert!(output.status.success());
    assert_eq!(report["filesScanned"], 7);

    let rust = algorithms_for(&report, "rust");
    assert!(rust.contains(&"RSA"), "rust findings: {rust:?}");
    assert!(rust.contains(&"X25519"), "rust findings: {rust:?}");
    assert!(rust.contains(&"SHA-1"), "rust findings: {rust:?}");
    assert!(rust.contains(&"MD5"), "rust findings: {rust:?}");

    let python = algorithms_for(&report, "python");
    assert!(python.contains(&"RSA"), "python findings: {python:?}");
    assert!(python.contains(&"ECDSA"), "python findings: {python:?}");
    assert!(python.contains(&"SHA-1"), "python findings: {python:?}");

    let javascript = algorithms_for(&report, "javascript");
    assert!(javascript.contains(&"ECDH"), "js findings: {javascript:?}");
    assert!(javascript.contains(&"SHA-1"), "js findings: {javascript:?}");
    assert!(javascript.contains(&"DES"), "js findings: {javascript:?}");
    assert!(javascript.contains(&"RSA"), "js findings: {javascript:?}");

    let typescript = algorithms_for(&report, "typescript");
    assert!(
        typescript.contains(&"Diffie-Hellman"),
        "ts findings: {typescript:?}"
    );
    assert!(typescript.contains(&"MD5"), "ts findings: {typescript:?}");
    assert!(typescript.contains(&"RC4"), "ts findings: {typescript:?}");

    let go = algorithms_for(&report, "go");
    assert!(go.contains(&"RSA"), "go findings: {go:?}");
    assert!(go.contains(&"ECDSA"), "go findings: {go:?}");
    assert!(go.contains(&"DSA"), "go findings: {go:?}");
    assert!(go.contains(&"SHA-1"), "go findings: {go:?}");

    let java = algorithms_for(&report, "java");
    assert!(java.contains(&"RSA"), "java findings: {java:?}");
    assert!(java.contains(&"MD5"), "java findings: {java:?}");
    assert!(java.contains(&"DES"), "java findings: {java:?}");
    assert!(java.contains(&"Blowfish"), "java findings: {java:?}");

    let csharp = algorithms_for(&report, "csharp");
    assert!(csharp.contains(&"RSA"), "csharp findings: {csharp:?}");
    assert!(csharp.contains(&"ECDSA"), "csharp findings: {csharp:?}");
    assert!(
        csharp.contains(&"EC (NIST curve)"),
        "csharp findings: {csharp:?}"
    );
    assert!(csharp.contains(&"SHA-1"), "csharp findings: {csharp:?}");
    assert!(csharp.contains(&"DES"), "csharp findings: {csharp:?}");

    // Every finding carries location + guidance.
    for finding in report["findings"].as_array().unwrap() {
        assert!(finding["line"].as_u64().unwrap() >= 1);
        assert!(finding["column"].as_u64().unwrap() >= 1);
        assert!(!finding["guidance"].as_str().unwrap().is_empty());
        assert!(!finding["snippet"].as_str().unwrap().is_empty());
    }
    assert!(report["summary"]["quantum_vulnerable"].as_u64().unwrap() > 0);
    assert!(report["summary"]["weak"].as_u64().unwrap() > 0);
}

#[test]
fn clean_fixtures_have_no_vulnerable_or_weak_findings() {
    let (_output, report) = run_json("clean", "json");
    assert_eq!(report["summary"]["quantum_vulnerable"], 0);
    assert_eq!(report["summary"]["weak"], 0);
    assert!(report["summary"]["post_quantum"].as_u64().unwrap() > 0);
    assert!(report["summary"]["strong"].as_u64().unwrap() > 0);

    let all: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["algorithm"].as_str().unwrap())
        .collect();
    assert!(all.contains(&"ML-KEM"), "clean findings: {all:?}");
    assert!(all.contains(&"ML-DSA"), "clean findings: {all:?}");
    assert!(all.contains(&"AES-256"), "clean findings: {all:?}");
    assert!(all.contains(&"SHA-256"), "clean findings: {all:?}");
    assert!(
        all.contains(&"ChaCha20-Poly1305"),
        "clean findings: {all:?}"
    );
}

#[test]
fn fail_on_controls_exit_code() {
    let vulnerable = fixture_dir("vulnerable");
    let clean = fixture_dir("clean");

    let output = run(&["scan", vulnerable.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "default fail-on=vulnerable");

    let output = run(&["scan", vulnerable.to_str().unwrap(), "--fail-on", "never"]);
    assert!(output.status.success());

    let output = run(&["scan", clean.to_str().unwrap(), "--fail-on", "weak"]);
    assert!(output.status.success(), "clean tree must pass fail-on=weak");
}

#[test]
fn cbom_is_cyclonedx_16_with_crypto_assets() {
    let (_output, cbom) = run_json("vulnerable", "cbom");
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert!(cbom["serialNumber"]
        .as_str()
        .unwrap()
        .starts_with("urn:uuid:"));
    assert_eq!(
        cbom["metadata"]["tools"]["components"][0]["name"],
        "pqc-ast"
    );

    let components = cbom["components"].as_array().unwrap();
    assert!(!components.is_empty());
    for component in components {
        assert_eq!(component["type"], "cryptographic-asset");
        assert_eq!(component["cryptoProperties"]["assetType"], "algorithm");
        assert!(component["cryptoProperties"]["algorithmProperties"]["primitive"].is_string());
        let properties = component["properties"].as_array().unwrap();
        assert!(properties
            .iter()
            .any(|p| p["name"] == "pqc-ast:classification"));
        assert!(properties.iter().any(|p| p["name"] == "pqc-ast:locations"));
    }
    let names: Vec<&str> = components
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"RSA"), "cbom components: {names:?}");
    // RSA carries its well-known OID.
    let rsa = components.iter().find(|c| c["name"] == "RSA").unwrap();
    assert_eq!(rsa["cryptoProperties"]["oid"], "1.2.840.113549.1.1.1");
}

#[test]
fn sarif_is_210_with_rules_and_locations() {
    let (_output, sarif) = run_json("vulnerable", "sarif");
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(!rules.is_empty());
    assert!(rules.iter().all(|r| r["id"].is_string()));

    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        assert!(result["ruleId"].is_string());
        let location = &result["locations"][0]["physicalLocation"];
        assert!(location["artifactLocation"]["uri"].is_string());
        assert!(location["region"]["startLine"].as_u64().unwrap() >= 1);
    }
}
