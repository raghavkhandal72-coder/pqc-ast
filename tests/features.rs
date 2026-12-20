//! Integration tests for baseline files, excludes/.pqcignore, Markdown
//! reports, parameter extraction, and summary statistics.

use std::fs;
use std::path::{Path, PathBuf};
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

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-ast-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

#[test]
fn baseline_grandfathers_existing_findings() {
    let dir = temp_dir("baseline");
    let baseline = dir.join("baseline.json");
    let vulnerable = fixture_dir("vulnerable");

    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--write-baseline",
        baseline.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "write-baseline exits 0");
    let written: Value = serde_json::from_str(&fs::read_to_string(&baseline).unwrap()).unwrap();
    assert_eq!(written["version"], 1);
    assert!(written["entries"].as_array().unwrap().len() > 10);

    // Same tree + baseline: everything suppressed, CI passes.
    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--baseline",
        baseline.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(output.status.success(), "baselined scan must pass fail-on");
    let report = json_stdout(&output);
    assert_eq!(report["summary"]["total"], 0);
    assert!(report["suppressedByBaseline"].as_u64().unwrap() > 10);

    // A new finding not in the baseline still fails.
    let tree = temp_dir("baseline-new");
    fs::write(tree.join("new.py"), "import hashlib\nhashlib.md5(b'x')\n").unwrap();
    let output = run(&[
        "scan",
        tree.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on",
        "weak",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn exclude_flag_and_pqcignore_skip_paths() {
    let vulnerable = fixture_dir("vulnerable");
    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--exclude",
        "crypto.rs",
        "--exclude",
        "*.java",
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    let report = json_stdout(&output);
    assert_eq!(report["filesScanned"], 5);
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["language"] != "rust" && f["language"] != "java"));

    let tree = temp_dir("pqcignore");
    fs::create_dir_all(tree.join("legacy")).unwrap();
    fs::write(
        tree.join("legacy/old.py"),
        "import hashlib\nhashlib.md5(b'x')\n",
    )
    .unwrap();
    fs::write(
        tree.join("app.py"),
        "import hashlib\nhashlib.sha256(b'x')\n",
    )
    .unwrap();
    fs::write(tree.join(".pqcignore"), "# grandfathered\nlegacy/\n").unwrap();
    let output = run(&[
        "scan",
        tree.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "weak",
    ]);
    assert!(output.status.success(), ".pqcignore tree must pass");
    let report = json_stdout(&output);
    assert_eq!(report["filesScanned"], 1);
    assert_eq!(report["summary"]["weak"], 0);
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn markdown_report_and_priority_stats() {
    let vulnerable = fixture_dir("vulnerable");
    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--format",
        "markdown",
        "--fail-on",
        "never",
    ]);
    assert!(output.status.success());
    let md = String::from_utf8(output.stdout).unwrap();
    assert!(md.contains("# pqc-ast crypto inventory"));
    assert!(md.contains("## Migration priority"));
    assert!(md.contains("| RSA |"));
    assert!(md.contains("### `Crypto.java`"));
    assert!(md.contains("Quantum readiness:** 0%"));

    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    let report = json_stdout(&output);
    let summary = &report["summary"];
    assert!(summary["by_language"]["java"].as_u64().unwrap() > 0);
    assert!(summary["by_language"]["csharp"].as_u64().unwrap() > 0);
    assert!(summary["by_severity"]["critical"].as_u64().unwrap() > 0);
    assert_eq!(summary["files_with_findings"], 7);
    let priority = summary["migration_priority"].as_array().unwrap();
    assert!(!priority.is_empty());
    // Ranked by score descending; RSA (critical, many hits) leads.
    assert_eq!(priority[0]["algorithm"], "RSA");
    let scores: Vec<u64> = priority
        .iter()
        .map(|p| p["score"].as_u64().unwrap())
        .collect();
    assert!(scores.windows(2).all(|w| w[0] >= w[1]));
}

#[test]
fn parameter_sizes_are_extracted() {
    let vulnerable = fixture_dir("vulnerable");
    let output = run(&[
        "scan",
        vulnerable.to_str().unwrap(),
        "--include-tests",
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    let report = json_stdout(&output);
    let params: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["parameter"].as_str())
        .collect();
    assert!(params.contains(&"RSA-1024"), "params: {params:?}");
    assert!(params.contains(&"RSA-2048"), "params: {params:?}");
    assert!(params.contains(&"prime256v1"), "params: {params:?}");
    // Undersized RSA carries the urgent note.
    let undersized = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["parameter"] == "RSA-1024")
        .unwrap();
    assert!(undersized["guidance"]
        .as_str()
        .unwrap()
        .contains("classically undersized"));
}

#[test]
fn short_output_flag_writes_file() {
    let dir = temp_dir("output");
    let out = dir.join("report.md");
    let clean = fixture_dir("clean");
    let output = run(&[
        "scan",
        clean.to_str().unwrap(),
        "--include-tests",
        "--format",
        "markdown",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let text = fs::read_to_string(&out).unwrap();
    assert!(text.contains("crypto inventory"));
    assert!(Path::new(&out).exists());
    let _ = fs::remove_dir_all(&dir);
}
