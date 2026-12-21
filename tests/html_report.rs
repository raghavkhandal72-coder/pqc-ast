//! `--format html`: self-contained report, escaped source text,
//! counts matching the JSON summary, exit codes unchanged.

use std::path::PathBuf;
use std::process::Command;

fn temp_dir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqc-ast-html-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture() -> PathBuf {
    let dir = temp_dir();
    // Snippet deliberately carries markup: the report must escape it,
    // never emit it as live HTML.
    std::fs::write(
        dir.join("app.py"),
        "import hashlib\npayload = \"<script>alert(1)</script>\"\ndigest = hashlib.md5(payload.encode()).hexdigest()\n",
    )
    .unwrap();
    dir
}

fn run(dir: &PathBuf, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .arg("scan")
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
fn html_report_generated_escaped_and_counts_match_json() {
    let dir = fixture();

    let (code, json, _) = run(&dir, &["--format", "json", "--fail-on", "never"]);
    assert_eq!(code, 0);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let total = value["summary"]["total"].as_u64().unwrap();
    assert!(total >= 1, "fixture must produce findings: {json}");
    let weak = value["summary"]["weak"].as_u64().unwrap();

    // HTML to a file via --output, as documented.
    let report = dir.join("report.html");
    let (code, stdout, stderr) = run(
        &dir,
        &[
            "--format",
            "html",
            "--fail-on",
            "never",
            "--output",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.is_empty(), "report goes to file, not stdout");
    let html = std::fs::read_to_string(&report).unwrap();

    assert!(html.starts_with("<!DOCTYPE html>"), "{html:.200}");
    assert!(html.contains("<style>"), "inline CSS required");
    assert!(!html.contains("src=\"http"), "no external assets");
    assert!(html.contains("app.py:3"), "file:line in table: {html}");
    assert!(html.contains("Migration hint"));
    assert!(html.contains("agent-security-suite"), "ecosystem footer");

    // Escaping: raw script tag from the snippet must not survive.
    assert!(
        !html.contains("<script>alert(1)</script>"),
        "unescaped source text in HTML report"
    );

    // Counts match JSON summary exactly.
    assert!(
        html.contains(&format!("Total findings: <b>{total}</b>")),
        "total mismatch vs JSON ({total})"
    );
    assert!(
        html.contains(&format!(">{weak} weak</span>")),
        "weak mismatch vs JSON ({weak})"
    );
    // Every finding row present (one <tr> per finding in tbody).
    let rows = html.matches("<tr><td><code>").count();
    assert_eq!(rows as u64, total, "finding rows vs JSON total");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn html_format_keeps_exit_codes_and_bell() {
    let dir = fixture();
    // Weak finding + --fail-on weak => exit 1, same as other formats.
    let (code, html, _) = run(&dir, &["--format", "html", "--fail-on", "weak"]);
    assert_eq!(code, 1);
    assert!(html.starts_with("<!DOCTYPE html>"));

    // --bell still rings on stderr only; HTML stdout stays clean.
    let (code, html, stderr) = run(&dir, &["--format", "html", "--fail-on", "never", "--bell"]);
    assert_eq!(code, 0);
    assert!(!html.contains('\u{7}'), "bell byte leaked into HTML");
    let _ = stderr; // bell fires only on critical findings; MD5 is not critical

    let _ = std::fs::remove_dir_all(&dir);
}
