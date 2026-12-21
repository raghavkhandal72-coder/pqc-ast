//! `doom`: Quantum Doomsday Clock JSON shape, badge generation and
//! escaping, clean-tree behaviour.

use std::path::PathBuf;
use std::process::Command;

fn temp_dir() -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqc-ast-doom-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(dir: &PathBuf, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .arg("doom")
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
fn doom_json_clock_categories_and_badge() {
    let dir = temp_dir();
    // RSA (key establishment, ~4-10y) + ECDSA (signatures, ~6-12y).
    std::fs::write(
        dir.join("app.py"),
        "from Crypto.PublicKey import RSA\nfrom ecdsa import ECDSA\nkey = RSA.generate(2048)\n",
    )
    .unwrap();
    let badge = dir.join("badge.svg");
    let (code, json, stderr) = run(
        &dir,
        &["--format", "json", "--badge", badge.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{stderr}");
    // JSON stdout stays pure; the badge note goes to stderr.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(stderr.contains("doom badge"), "{stderr}");

    assert_eq!(v["clock"]["status"], "ticking");
    assert_eq!(v["clock"]["years_low"], 4);
    assert_eq!(v["clock"]["years_high"], 10);
    assert_eq!(v["clock"]["label"], "~4-10y (estimate)");
    assert_eq!(v["clock"]["earliest_break"]["file"], "app.py");
    assert_eq!(v["clock"]["earliest_break"]["algorithm"], "RSA");
    let categories = v["categories"].as_array().unwrap();
    assert_eq!(categories[0]["category"], "key-establishment");
    assert_eq!(categories[1]["category"], "signatures");
    assert!(v["estimate_note"]
        .as_str()
        .unwrap()
        .contains("NOT a prediction"));

    let svg = std::fs::read_to_string(&badge).unwrap();
    assert!(svg.starts_with("<svg "), "{svg}");
    assert!(svg.contains("crypto risk"), "{svg}");
    assert!(svg.contains("~4-10y (estimate)"), "{svg}");
    assert!(svg.contains("app.py"), "{svg}");
    assert!(!svg.contains("<script"), "{svg}");
    assert!(!svg.contains("href"), "{svg}");

    // Text mode says the same, brutally but honestly labelled.
    let (code, text, _) = run(&dir, &[]);
    assert_eq!(code, 0);
    assert!(text.contains("Quantum Doomsday Clock"), "{text}");
    assert!(text.contains("~4-10 years"), "{text}");
    assert!(text.contains("Earliest-breaking file: app.py"), "{text}");
    assert!(text.contains("not a prediction"), "{text}");
}

#[test]
fn doom_badge_escapes_hostile_file_names() {
    let dir = temp_dir();
    // Scanned file names are untrusted input to the badge. `<`/`>` are
    // illegal in Windows file names, so there the hostile name carries
    // only `&` (still escaped end-to-end); `<>&"'` escaping itself is
    // covered platform-independently by the `escape_svg` unit test.
    #[cfg(windows)]
    let (name, escaped) = ("a&b.py", "a&amp;b.py");
    #[cfg(not(windows))]
    let (name, escaped) = ("a&<b>.py", "a&amp;&lt;b&gt;.py");
    std::fs::write(
        dir.join(name),
        "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n",
    )
    .unwrap();
    let badge = dir.join("badge.svg");
    let (code, _, stderr) = run(&dir, &["--badge", badge.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let svg = std::fs::read_to_string(&badge).unwrap();
    assert!(svg.contains(escaped), "{svg}");
    assert!(!svg.contains(name), "{svg}");
}

#[test]
fn doom_clean_tree_has_no_clock() {
    let dir = temp_dir();
    std::fs::write(
        dir.join("ok.py"),
        "import hashlib\nd = hashlib.sha256(b'x')\nfrom kyber import ML_KEM_768\n",
    )
    .unwrap();
    let badge = dir.join("badge.svg");
    let (code, text, _) = run(&dir, &["--badge", badge.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(text.contains("No clock ticking"), "{text}");

    let (code, json, _) = run(&dir, &["--format", "json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["clock"]["status"], "no-clock");
    assert!(v["clock"]["years_low"].is_null());
    assert!(v["clock"]["earliest_break"].is_null());
    assert_eq!(v["actionable_findings"], 0);

    let svg = std::fs::read_to_string(&badge).unwrap();
    assert!(svg.contains("none found"), "{svg}");
    assert!(svg.contains("#2e9e4f"), "{svg}");
}
