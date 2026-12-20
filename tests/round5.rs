// Round 5: inter-procedural LLVM taint via CLI, solver selection,
// ZK feature gating. Z3/Groth16 unit tests live in src (feature-gated).
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
}

#[test]
fn interproc_fixture_flagged_via_cli() {
    let out = bin()
        .args([
            "scan",
            "tests/fixtures/llvm/interproc.ll",
            "--fail-on",
            "never",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("PQC401"), "{text}");
    assert!(text.contains("helper_divide"), "{text}");
}

#[test]
fn solver_dpll_via_cli() {
    let dir = std::env::temp_dir().join("pqc-round5-dpll");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("kex.rs"),
        "let ss = mlkem768(); let x = x25519(); // fallback classical_only\n",
    )
    .unwrap();
    let out = bin()
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--prove",
            "--solver",
            "dpll",
            "--fail-on",
            "never",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("DPLL"), "{text}");
    assert!(
        text.contains("REFUTED: no silent classical downgrade"),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
