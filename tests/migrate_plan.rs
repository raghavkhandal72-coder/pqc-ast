//! `migrate-plan`: phased roadmap counts, JSON shape, markdown/text
//! rendering, clean-tree behaviour.

use std::path::PathBuf;
use std::process::Command;

fn temp_dir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqc-ast-migrate-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture() -> PathBuf {
    let dir = temp_dir();
    // RSA (phase 1) + ECDSA (phase 2) + MD5 (phase 3) in one file,
    // ML-KEM (already ok) in another.
    std::fs::write(
        dir.join("app.py"),
        "import hashlib\nfrom Crypto.PublicKey import RSA\nfrom ecdsa import ECDSA\nkey = RSA.generate(2048)\nd = hashlib.md5(b'x').hexdigest()\n",
    )
    .unwrap();
    std::fs::write(dir.join("pq.py"), "from kyber import ML_KEM_768\n").unwrap();
    dir
}

fn run(dir: &PathBuf, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .arg("migrate-plan")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn migrate_plan_json_phases_counts_and_shape() {
    let dir = fixture();
    let (code, json, stderr) = run(&dir, &["--format", "json"]);
    assert_eq!(code, 0, "{stderr}");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();

    assert_eq!(v["files_scanned"], 2);
    let phases = v["phases"].as_array().unwrap();
    assert_eq!(phases.len(), 3);
    assert_eq!(phases[0]["phase"], 1);
    assert!(phases[0]["title"]
        .as_str()
        .unwrap()
        .contains("key exchange"));
    assert_eq!(phases[1]["phase"], 2);
    assert_eq!(phases[2]["phase"], 3);

    // RSA x2 phase 1, ECDSA x1 phase 2, MD5 x1 phase 3.
    assert_eq!(phases[0]["findings"], 2, "{json}");
    assert_eq!(phases[1]["findings"], 1, "{json}");
    assert_eq!(phases[2]["findings"], 1, "{json}");
    assert_eq!(v["actionable_findings"], 4);
    assert!(v["already_ok_findings"].as_u64().unwrap() >= 1);

    // Files touched + targets from rule guidance.
    assert_eq!(phases[0]["files_touched"][0], "app.py");
    let rsa = &phases[0]["algorithms"][0];
    assert_eq!(rsa["algorithm"], "RSA");
    assert!(rsa["target"].as_str().unwrap().contains("ML-KEM"));
    assert!(phases[1]["algorithms"][0]["target"]
        .as_str()
        .unwrap()
        .contains("ML-DSA"));

    // Effort is present and honestly labelled an estimate.
    assert!(v["total_effort_days_estimate"].as_f64().unwrap() > 0.0);
    assert!(v["estimate_note"].as_str().unwrap().contains("estimate"));
    for phase in phases {
        assert!(phase["effort_days_estimate"].as_f64().unwrap() > 0.0);
        assert!(!phase["rationale"].as_str().unwrap().is_empty());
    }
}

#[test]
fn migrate_plan_text_and_markdown_render() {
    let dir = fixture();
    let (code, text, _) = run(&dir, &[]);
    assert_eq!(code, 0);
    assert!(text.contains("Phase 1"), "{text}");
    assert!(text.contains("Phase 2"));
    assert!(text.contains("Phase 3"));
    assert!(text.contains("estimate, not a quote"));

    let (code, md, _) = run(&dir, &["--format", "markdown"]);
    assert_eq!(code, 0);
    assert!(md.starts_with("# PQC migration plan"), "{md:.200}");
    assert!(md.contains("## Phase 1"));
    assert!(md.contains("| RSA |"));
    assert!(md.contains("heuristic estimate"));
}

#[test]
fn migrate_plan_clean_tree_says_nothing_to_migrate() {
    let dir = temp_dir();
    std::fs::write(
        dir.join("ok.py"),
        "import hashlib\nd = hashlib.sha256(b'x')\n",
    )
    .unwrap();
    let (code, text, _) = run(&dir, &[]);
    assert_eq!(code, 0);
    assert!(text.contains("Nothing to migrate"), "{text}");

    let (code, json, _) = run(&dir, &["--format", "json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["actionable_findings"], 0);
    assert_eq!(v["total_effort_days_estimate"], 0.0);
}
