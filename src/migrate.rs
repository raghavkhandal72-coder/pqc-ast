//! `migrate-plan` — turn scan findings into a phased PQC migration
//! roadmap instead of a flat list.
//!
//! Phases follow harvest-now-decrypt-later urgency:
//!   1. Critical / key exchange (Shor breaks confidentiality retroactively)
//!   2. Signatures (forgeable once a CRQC exists; long-lived roots first)
//!   3. Hashes / symmetric / hygiene (Grover margin + classical weakness)
//!
//! Effort numbers are a labelled heuristic estimate (per-finding +
//! per-file), not a quote: real effort depends on protocol surface,
//! key management, and interoperability constraints the scanner
//! cannot see.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::rules::{Classification, Severity};
use crate::scanner::{Finding, ScanResult};

#[derive(Debug, Serialize)]
pub struct AlgorithmPlan {
    pub algorithm: &'static str,
    pub findings: usize,
    pub max_severity: &'static str,
    /// Recommended target(s), derived from the rule guidance.
    pub target: String,
    pub guidance: String,
    pub files: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Phase {
    pub phase: u8,
    pub title: &'static str,
    pub rationale: &'static str,
    pub findings: usize,
    pub files_touched: Vec<String>,
    /// Heuristic estimate only — see `estimate_note` on the plan.
    pub effort_days_estimate: f64,
    pub algorithms: Vec<AlgorithmPlan>,
}

#[derive(Debug, Serialize)]
pub struct MigrationPlan {
    pub root: String,
    pub files_scanned: usize,
    pub total_findings: usize,
    /// Quantum-vulnerable + weak findings that need migration work.
    pub actionable_findings: usize,
    /// Post-quantum + strong findings: no migration needed.
    pub already_ok_findings: usize,
    pub quantum_readiness_percent: usize,
    pub total_effort_days_estimate: f64,
    pub estimate_note: &'static str,
    pub phases: Vec<Phase>,
}

const ESTIMATE_NOTE: &str = "Effort is a heuristic estimate (phase base days per finding + 0.25 day per touched file), \
not a quote. Real effort depends on protocol surface, key management, HSM/library support, and interoperability testing.";

fn phase_of(finding: &Finding) -> u8 {
    // Migration blockers (undersized buffers, unverified hybrid
    // combiners) gate Phase 1 work, so they plan with it.
    if matches!(
        finding.algorithm,
        "PQC buffer overflow risk" | "Hybrid combiner unverified"
    ) {
        return 1;
    }
    match finding.rule.primitive {
        "key-agree" | "pke" | "protocol" => 1,
        "signature" => 2,
        _ if finding.severity == Severity::Critical => 1,
        _ => 3,
    }
}

/// Recommended target algorithms, mined from the existing rule
/// guidance so the plan never invents advice the rules don't give.
fn target_of(finding: &Finding) -> String {
    let g = &finding.guidance;
    let mut targets: Vec<&str> = Vec::new();
    for (needle, label) in [
        ("ML-KEM", "ML-KEM (FIPS 203)"),
        ("ML-DSA", "ML-DSA (FIPS 204)"),
        ("SLH-DSA", "SLH-DSA (FIPS 205)"),
        ("hybrid", "hybrid classical+PQC"),
        ("AES-256", "AES-256-GCM"),
        ("ChaCha20-Poly1305", "ChaCha20-Poly1305"),
        ("SHA-256", "SHA-256/384"),
        ("Argon2id", "Argon2id"),
        ("TLS 1.3", "TLS 1.3"),
        ("HKDF", "HKDF combiner"),
    ] {
        if g.contains(needle) && !targets.contains(&label) {
            targets.push(label);
        }
    }
    if targets.is_empty() {
        match phase_of(finding) {
            1 => "ML-KEM (FIPS 203), hybrid first".to_owned(),
            2 => "ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)".to_owned(),
            _ => "see guidance".to_owned(),
        }
    } else {
        targets.join(" + ")
    }
}

fn effort_days(phase: u8, findings: usize, files: usize) -> f64 {
    if findings == 0 {
        return 0.0;
    }
    let per_finding = match phase {
        1 => 0.5,
        2 => 0.4,
        _ => 0.15,
    };
    let raw = findings as f64 * per_finding + files as f64 * 0.25;
    (raw * 2.0).round() / 2.0 // nearest half day; estimates, not precision
}

pub fn build_plan(result: &ScanResult) -> MigrationPlan {
    let actionable: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.classification,
                Classification::QuantumVulnerable | Classification::Weak
            )
        })
        .collect();

    let titles = [
        (
            1u8,
            "Critical / key exchange",
            "Harvest-now-decrypt-later: recorded traffic decrypts retroactively once a CRQC exists, so key establishment migrates first (hybrid X25519+ML-KEM-768, then ML-KEM).",
        ),
        (
            2,
            "Signatures",
            "Signatures are forgeable after a CRQC arrives; long-lived roots and firmware/code signing migrate before short-lived session signatures (ML-DSA, SLH-DSA for conservative roots).",
        ),
        (
            3,
            "Hashes / symmetric / hygiene",
            "Grover only halves symmetric/hash margins and weak primitives are classically broken: upgrade sizes and algorithms (SHA-256+, AES-256, AEAD) on a normal maintenance cadence.",
        ),
    ];

    let mut phases = Vec::new();
    for (phase, title, rationale) in titles {
        let in_phase: Vec<&&Finding> = actionable.iter().filter(|f| phase_of(f) == phase).collect();
        let files: BTreeSet<&str> = in_phase.iter().map(|f| f.file.as_str()).collect();

        let mut by_algo: BTreeMap<&'static str, Vec<&&Finding>> = BTreeMap::new();
        for f in &in_phase {
            by_algo.entry(f.algorithm).or_default().push(f);
        }
        let mut algorithms: Vec<AlgorithmPlan> = by_algo
            .into_iter()
            .map(|(algorithm, fs)| {
                let max_sev = fs
                    .iter()
                    .map(|f| f.severity)
                    .max()
                    .unwrap_or(Severity::Info);
                let algo_files: BTreeSet<&str> = fs.iter().map(|f| f.file.as_str()).collect();
                AlgorithmPlan {
                    algorithm,
                    findings: fs.len(),
                    max_severity: max_sev.as_str(),
                    target: target_of(fs[0]),
                    guidance: fs[0].rule.guidance.to_owned(),
                    files: algo_files.into_iter().map(str::to_owned).collect(),
                }
            })
            .collect();
        algorithms.sort_by(|a, b| {
            b.findings
                .cmp(&a.findings)
                .then(a.algorithm.cmp(b.algorithm))
        });

        phases.push(Phase {
            phase,
            title,
            rationale,
            findings: in_phase.len(),
            effort_days_estimate: effort_days(phase, in_phase.len(), files.len()),
            files_touched: files.into_iter().map(str::to_owned).collect(),
            algorithms,
        });
    }

    MigrationPlan {
        root: result.root.clone(),
        files_scanned: result.files_scanned,
        total_findings: result.summary.total,
        actionable_findings: actionable.len(),
        already_ok_findings: result.summary.post_quantum + result.summary.strong,
        quantum_readiness_percent: result.summary.quantum_readiness_percent,
        total_effort_days_estimate: phases.iter().map(|p| p.effort_days_estimate).sum(),
        estimate_note: ESTIMATE_NOTE,
        phases,
    }
}

pub fn render_text(plan: &MigrationPlan) -> String {
    let mut out = format!(
        "pqc-ast migration plan for {} ({} files scanned)\n\
         {} findings: {} need migration, {} already post-quantum/strong; quantum readiness {}%\n\
         Total effort estimate: ~{:.1} engineer-days (heuristic estimate, not a quote)\n",
        plan.root,
        plan.files_scanned,
        plan.total_findings,
        plan.actionable_findings,
        plan.already_ok_findings,
        plan.quantum_readiness_percent,
        plan.total_effort_days_estimate,
    );
    if plan.actionable_findings == 0 {
        out.push_str(
            "\n✅ Nothing to migrate — no quantum-vulnerable or weak crypto found. \
             Thank you for connecting with pqc-ast.\n",
        );
        return out;
    }
    for phase in &plan.phases {
        out.push_str(&format!(
            "\nPhase {} — {} ({} findings, {} files, ~{:.1} days estimate)\n  {}\n",
            phase.phase,
            phase.title,
            phase.findings,
            phase.files_touched.len(),
            phase.effort_days_estimate,
            phase.rationale,
        ));
        if phase.algorithms.is_empty() {
            out.push_str("  (nothing in this phase)\n");
        }
        for algo in &phase.algorithms {
            out.push_str(&format!(
                "  - {} ×{} [{}] → {}\n      {}\n      files: {}\n",
                algo.algorithm,
                algo.findings,
                algo.max_severity,
                algo.target,
                algo.guidance,
                algo.files.join(", "),
            ));
        }
    }
    out.push_str(&format!("\nNote: {}\n", plan.estimate_note));
    out
}

pub fn render_markdown(plan: &MigrationPlan) -> String {
    let mut out = format!(
        "# PQC migration plan — {}\n\n\
         {} files scanned · {} findings · **{} need migration** · {} already post-quantum/strong · \
         quantum readiness {}% · total effort **~{:.1} engineer-days (heuristic estimate)**\n",
        plan.root,
        plan.files_scanned,
        plan.total_findings,
        plan.actionable_findings,
        plan.already_ok_findings,
        plan.quantum_readiness_percent,
        plan.total_effort_days_estimate,
    );
    if plan.actionable_findings == 0 {
        out.push_str("\n✅ Nothing to migrate — no quantum-vulnerable or weak crypto found.\n");
        return out;
    }
    for phase in &plan.phases {
        out.push_str(&format!(
            "\n## Phase {} — {} ({} findings, {} files, ~{:.1} days estimate)\n\n{}\n",
            phase.phase,
            phase.title,
            phase.findings,
            phase.files_touched.len(),
            phase.effort_days_estimate,
            phase.rationale,
        ));
        if phase.algorithms.is_empty() {
            out.push_str("\n_Nothing in this phase._\n");
            continue;
        }
        out.push_str(
            "\n| Algorithm | Findings | Max severity | Target | Files |\n|---|---|---|---|---|\n",
        );
        for algo in &phase.algorithms {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                algo.algorithm,
                algo.findings,
                algo.max_severity,
                algo.target.replace('|', "\\|"),
                algo.files.join(", ").replace('|', "\\|"),
            ));
        }
        for algo in &phase.algorithms {
            out.push_str(&format!("\n- **{}**: {}\n", algo.algorithm, algo.guidance));
        }
    }
    out.push_str(&format!("\n> {}\n", plan.estimate_note));
    out
}

pub fn render_json(plan: &MigrationPlan) -> String {
    serde_json::to_string_pretty(plan).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RULES;
    use crate::scanner::{make_finding, summarize};

    fn finding(algorithm: &str, file: &str) -> Finding {
        let rule = RULES.iter().find(|r| r.algorithm == algorithm).unwrap();
        make_finding(rule, file, 1, 1, "python", algorithm, String::new(), None)
    }

    #[test]
    fn phases_group_by_primitive_and_effort_is_labelled() {
        let findings = vec![
            finding("RSA", "a.py"),     // pke -> phase 1
            finding("ECDH", "a.py"),    // key-agree -> phase 1
            finding("ECDSA", "b.py"),   // signature -> phase 2
            finding("MD5", "c.py"),     // hash -> phase 3
            finding("ML-KEM", "d.py"),  // already ok
            finding("AES-256", "d.py"), // already ok
        ];
        let result = ScanResult {
            root: "fixture".into(),
            files_scanned: 4,
            files_skipped: 0,
            summary: summarize(&findings),
            findings,
            suppressed_by_baseline: 0,
            diff_ref: None,
            filtered_by_diff: 0,
            binary_path: None,
            binary_only_algorithms: Vec::new(),
            scanned_files: Vec::new(),
        };
        let plan = build_plan(&result);
        assert_eq!(plan.actionable_findings, 4);
        assert_eq!(plan.already_ok_findings, 2);
        assert_eq!(plan.phases[0].findings, 2);
        assert_eq!(plan.phases[0].files_touched, vec!["a.py"]);
        assert_eq!(plan.phases[1].findings, 1);
        assert_eq!(plan.phases[2].findings, 1);
        assert!(plan.phases[0].algorithms[0].target.contains("ML-KEM"));
        assert!(plan.phases[1].algorithms[0].target.contains("ML-DSA"));
        assert!(plan.estimate_note.contains("estimate"));
        assert!(plan.total_effort_days_estimate > 0.0);
        let json: serde_json::Value = serde_json::from_str(&render_json(&plan)).unwrap();
        assert_eq!(json["phases"].as_array().unwrap().len(), 3);
        assert!(render_markdown(&plan).contains("Phase 1"));
        assert!(render_text(&plan).contains("estimate"));
    }
}
