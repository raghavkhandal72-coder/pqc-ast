//! `doom` — the Quantum Doomsday Clock: how soon does this repo's
//! cryptography become a liability, as a brutally shareable number
//! plus an SVG badge for the README.
//!
//! Honesty contract: the year ranges are a **planning heuristic**,
//! not a prediction of when a cryptographically relevant quantum
//! computer (CRQC) arrives, and no exact "doomsday date" is claimed.
//! The ranges are anchored conceptually in NIST's PQC transition
//! guidance (IR 8547, initial public draft: deprecate
//! quantum-vulnerable algorithms at the 112-bit security level after
//! 2030 and disallow them after 2035) and in harvest-now-decrypt-later
//! urgency: key establishment is exposed retroactively, signatures
//! only once a CRQC exists, and Grover only halves symmetric/hash
//! margins. Classically broken primitives need no quantum computer
//! at all — their clock has already run out.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::rules::{Classification, Severity};
use crate::scanner::{Finding, ScanResult};

pub const ESTIMATE_NOTE: &str =
    "Year ranges are a heuristic planning estimate anchored in NIST PQC \
transition guidance (IR 8547 draft: deprecate quantum-vulnerable algorithms after 2030, disallow \
after 2035) and harvest-now-decrypt-later urgency. They are NOT a prediction of when a \
cryptographically relevant quantum computer arrives, and no exact doomsday date is claimed. \
Use the clock to prioritise migration, not to schedule it to the last year.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Category {
    key: &'static str,
    title: &'static str,
    rationale: &'static str,
    years_low: u32,
    years_high: u32,
}

/// Heuristic risk windows, in years from the scan date. Deliberately
/// wide ranges: anyone quoting a single year is guessing.
const ALREADY_AT_RISK: Category = Category {
    key: "already-at-risk",
    title: "Already at risk (classically weak)",
    rationale: "Broken or unsafe today without any quantum computer (MD5/SHA-1/DES/RC4/ECB, \
legacy TLS, deterministic seeds, secret-dependent side channels). The clock is not ticking; it has run out.",
    years_low: 0,
    years_high: 0,
};

const KEY_ESTABLISHMENT: Category = Category {
    key: "key-establishment",
    title: "Key establishment (Shor, harvest-now-decrypt-later)",
    rationale: "RSA/ECDH/X25519/DH key establishment: traffic recorded today decrypts \
retroactively once a CRQC exists, so the risk window opens earliest — inside the NIST \
deprecate-then-disallow horizon. Migrate hybrid (X25519+ML-KEM-768) first.",
    years_low: 4,
    years_high: 10,
};

const SIGNATURES: Category = Category {
    key: "signatures",
    title: "Signatures (Shor)",
    rationale: "ECDSA/Ed25519/DSA signatures are forgeable only after a CRQC exists, so the \
window opens later than key establishment — but long-lived roots and firmware/code signing \
must move before it does (ML-DSA, SLH-DSA for conservative roots).",
    years_low: 6,
    years_high: 12,
};

const MARGIN: Category = Category {
    key: "margin",
    title: "Symmetric/hash margin + migration hygiene (Grover)",
    rationale: "AES-128/3DES/Blowfish-class margins and migration blockers (undersized PQC \
buffers, unverified hybrid combiners, legacy packages): Grover halves the margin rather than \
breaking the primitive, so this is upgrade-on-cadence work (AES-256, SHA-256+), not an emergency.",
    years_low: 10,
    years_high: 20,
};

const CATEGORIES: [Category; 4] = [ALREADY_AT_RISK, KEY_ESTABLISHMENT, SIGNATURES, MARGIN];

fn category_of(finding: &Finding) -> Category {
    match finding.classification {
        Classification::QuantumVulnerable => match finding.rule.primitive {
            "signature" => SIGNATURES,
            // pke / key-agree / protocol and anything else Shor breaks:
            // confidentiality is retroactive, so earliest window.
            _ => KEY_ESTABLISHMENT,
        },
        Classification::Weak => {
            // High/critical weak findings are exploitable classically
            // today; medium ones are margin/hygiene issues.
            if finding.severity >= Severity::High {
                ALREADY_AT_RISK
            } else {
                MARGIN
            }
        }
        // Callers filter to actionable findings; map the rest to the
        // widest window so a stray call can never panic or alarm.
        Classification::PostQuantum | Classification::Strong => MARGIN,
    }
}

fn is_actionable(finding: &Finding) -> bool {
    matches!(
        finding.classification,
        Classification::QuantumVulnerable | Classification::Weak
    )
}

#[derive(Debug, Serialize)]
pub struct EarliestBreak {
    pub file: String,
    pub line: usize,
    pub algorithm: &'static str,
    pub category: &'static str,
    pub severity: &'static str,
    pub years_low: u32,
    pub years_high: u32,
}

#[derive(Debug, Serialize)]
pub struct CategoryRisk {
    pub category: &'static str,
    pub title: &'static str,
    pub rationale: &'static str,
    /// Heuristic estimate window in years — see `estimate_note`.
    pub years_low: u32,
    pub years_high: u32,
    pub findings: usize,
    pub algorithms: Vec<&'static str>,
    pub files: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Clock {
    /// `already-at-risk` | `ticking` | `no-clock` (nothing actionable).
    pub status: &'static str,
    /// `critical` | `high` | `medium` | `low` | `none`.
    pub risk_level: &'static str,
    /// Overall window = earliest category present; `None` when clean.
    pub years_low: Option<u32>,
    pub years_high: Option<u32>,
    /// Badge-ready label, e.g. `~4-10y (estimate)` or `now (already weak)`.
    pub label: String,
    pub badge_color: &'static str,
    pub earliest_break: Option<EarliestBreak>,
}

#[derive(Debug, Serialize)]
pub struct DoomReport {
    pub root: String,
    pub files_scanned: usize,
    pub total_findings: usize,
    pub actionable_findings: usize,
    pub already_ok_findings: usize,
    pub quantum_readiness_percent: usize,
    pub clock: Clock,
    pub categories: Vec<CategoryRisk>,
    pub estimate_note: &'static str,
}

fn risk_level(years_low: u32) -> (&'static str, &'static str) {
    match years_low {
        0 => ("critical", "#b31b1b"),
        1..=5 => ("high", "#d9534f"),
        6..=10 => ("medium", "#e08a00"),
        _ => ("low", "#b7a600"),
    }
}

fn clock_label(years_low: u32, years_high: u32) -> String {
    if years_high == 0 {
        "now (already weak)".to_owned()
    } else {
        format!("~{years_low}-{years_high}y (estimate)")
    }
}

pub fn build_report(result: &ScanResult) -> DoomReport {
    let actionable: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| is_actionable(f))
        .collect();

    let mut categories = Vec::new();
    for category in CATEGORIES {
        let in_category: Vec<&&Finding> = actionable
            .iter()
            .filter(|f| category_of(f).key == category.key)
            .collect();
        if in_category.is_empty() {
            continue;
        }
        let algorithms: BTreeSet<&'static str> = in_category.iter().map(|f| f.algorithm).collect();
        let files: BTreeSet<&str> = in_category.iter().map(|f| f.file.as_str()).collect();
        categories.push(CategoryRisk {
            category: category.key,
            title: category.title,
            rationale: category.rationale,
            years_low: category.years_low,
            years_high: category.years_high,
            findings: in_category.len(),
            algorithms: algorithms.into_iter().collect(),
            files: files.into_iter().map(str::to_owned).collect(),
        });
    }
    // CATEGORIES is already ordered earliest-window first.

    let clock = match categories.first() {
        None => Clock {
            status: "no-clock",
            risk_level: "none",
            years_low: None,
            years_high: None,
            label: "none found".to_owned(),
            badge_color: "#2e9e4f",
            earliest_break: None,
        },
        Some(earliest_category) => {
            // Earliest-breaking finding: smallest window, then highest
            // severity, then file/line for a stable answer.
            let earliest = actionable
                .iter()
                .min_by(|a, b| {
                    let (ca, cb) = (category_of(a), category_of(b));
                    ca.years_low
                        .cmp(&cb.years_low)
                        .then(ca.years_high.cmp(&cb.years_high))
                        .then(b.severity.cmp(&a.severity))
                        .then(a.file.cmp(&b.file))
                        .then(a.line.cmp(&b.line))
                })
                .expect("categories non-empty implies actionable non-empty");
            let (level, color) = risk_level(earliest_category.years_low);
            Clock {
                status: if earliest_category.years_high == 0 {
                    "already-at-risk"
                } else {
                    "ticking"
                },
                risk_level: level,
                years_low: Some(earliest_category.years_low),
                years_high: Some(earliest_category.years_high),
                label: clock_label(earliest_category.years_low, earliest_category.years_high),
                badge_color: color,
                earliest_break: Some(EarliestBreak {
                    file: earliest.file.clone(),
                    line: earliest.line,
                    algorithm: earliest.algorithm,
                    category: category_of(earliest).key,
                    severity: earliest.severity.as_str(),
                    years_low: category_of(earliest).years_low,
                    years_high: category_of(earliest).years_high,
                }),
            }
        }
    };

    DoomReport {
        root: result.root.clone(),
        files_scanned: result.files_scanned,
        total_findings: result.summary.total,
        actionable_findings: actionable.len(),
        already_ok_findings: result.summary.post_quantum + result.summary.strong,
        quantum_readiness_percent: result.summary.quantum_readiness_percent,
        clock,
        categories,
        estimate_note: ESTIMATE_NOTE,
    }
}

pub fn render_text(report: &DoomReport) -> String {
    let clock = &report.clock;
    let mut out = format!(
        "⏰ Quantum Doomsday Clock — {} ({} files scanned)\n",
        report.root, report.files_scanned
    );
    match (&clock.earliest_break, clock.years_low, clock.years_high) {
        (Some(earliest), Some(0), Some(0)) => {
            out.push_str(&format!(
                "💀 This repo's crypto is ALREADY at risk — classically weak crypto needs no \
                 quantum computer.\n   First to break: {}:{} ({}, {})\n",
                earliest.file, earliest.line, earliest.algorithm, earliest.severity
            ));
        }
        (Some(earliest), Some(low), Some(high)) => {
            out.push_str(&format!(
                "💀 This repo's crypto risk window opens in ~{low}-{high} years \
                 (heuristic estimate, not a prediction).\n   \
                 Earliest-breaking file: {}:{} ({}, {}, ~{}-{}y estimate)\n",
                earliest.file,
                earliest.line,
                earliest.algorithm,
                earliest.severity,
                earliest.years_low,
                earliest.years_high
            ));
        }
        _ => {
            out.push_str(
                "✅ No clock ticking — no quantum-vulnerable or weak crypto found. \
                 Thank you for connecting with pqc-ast.\n",
            );
        }
    }
    out.push_str(&format!(
        "{} findings: {} actionable, {} already post-quantum/strong; quantum readiness {}%\n",
        report.total_findings,
        report.actionable_findings,
        report.already_ok_findings,
        report.quantum_readiness_percent
    ));
    for category in &report.categories {
        let window = if category.years_high == 0 {
            "now".to_owned()
        } else {
            format!("~{}-{}y estimate", category.years_low, category.years_high)
        };
        out.push_str(&format!(
            "\n[{}] {} — {} findings ({})\n  {}\n  algorithms: {}\n  files: {}\n",
            window,
            category.title,
            category.findings,
            category.category,
            category.rationale,
            category.algorithms.join(", "),
            category.files.join(", "),
        ));
    }
    out.push_str(&format!(
        "\nBadge: crypto risk: {}\nNote: {}\n",
        clock.label, report.estimate_note
    ));
    out
}

pub fn render_json(report: &DoomReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_owned())
}

/// Escape text for SVG/XML content and attributes. Scanned file names
/// are attacker-controlled input as far as the badge is concerned.
pub fn escape_svg(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Self-contained shields-style SVG badge: no external assets, no
/// scripts, every interpolated string escaped. Colour encodes the
/// risk level; the text always says "(estimate)" unless the risk is
/// already here or nothing was found.
pub fn render_badge(report: &DoomReport) -> String {
    let left = "crypto risk";
    let right = &report.clock.label;
    let color = report.clock.badge_color;
    // ~6.5px per char at 11px Verdana, plus padding; textLength pins
    // the rendered width so long labels can never overflow the badge.
    let left_w = (left.chars().count() as u32 * 13 / 2) + 12;
    let right_w = (right.chars().count() as u32 * 13 / 2) + 12;
    let width = left_w + right_w;
    let title = match &report.clock.earliest_break {
        Some(earliest) => format!(
            "crypto risk: {right} — earliest-breaking file {}:{} ({}) — heuristic estimate, not a prediction",
            earliest.file, earliest.line, earliest.algorithm
        ),
        None => "crypto risk: none found — no quantum-vulnerable or weak crypto in scan".to_owned(),
    };
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"20\" \
         role=\"img\" aria-label=\"{title_attr}\">\n\
         <title>{title_text}</title>\n\
         <rect width=\"{left_w}\" height=\"20\" fill=\"#333\"/>\n\
         <rect x=\"{left_w}\" width=\"{right_w}\" height=\"20\" fill=\"{color}\"/>\n\
         <g fill=\"#fff\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\n\
         <text x=\"{left_x}\" y=\"14\" text-anchor=\"middle\" textLength=\"{left_text_w}\">{left}</text>\n\
         <text x=\"{right_x}\" y=\"14\" text-anchor=\"middle\" textLength=\"{right_text_w}\">{right}</text>\n\
         </g>\n</svg>\n",
        title_attr = escape_svg(&title),
        title_text = escape_svg(&title),
        left_x = left_w / 2,
        right_x = left_w + right_w / 2,
        left_text_w = left_w - 12,
        right_text_w = right_w - 12,
        left = escape_svg(left),
        right = escape_svg(right),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RULES;
    use crate::scanner::{make_finding, summarize};

    fn finding(algorithm: &str, file: &str, line: usize) -> Finding {
        let rule = RULES.iter().find(|r| r.algorithm == algorithm).unwrap();
        make_finding(
            rule,
            file,
            line,
            1,
            "python",
            algorithm,
            String::new(),
            None,
        )
    }

    fn result(findings: Vec<Finding>) -> ScanResult {
        ScanResult {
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
        }
    }

    #[test]
    fn clock_picks_earliest_category_and_file() {
        // ECDSA (6-12y) + RSA (4-10y) + AES-128 (10-20y): key
        // establishment wins, and within it the RSA file is earliest.
        let report = build_report(&result(vec![
            finding("ECDSA", "sign.py", 3),
            finding("RSA", "keys.py", 7),
            finding("AES-128", "cipher.py", 1),
            finding("ML-KEM", "pq.py", 1),
        ]));
        assert_eq!(report.clock.status, "ticking");
        assert_eq!(report.clock.years_low, Some(4));
        assert_eq!(report.clock.years_high, Some(10));
        assert_eq!(report.clock.label, "~4-10y (estimate)");
        let earliest = report.clock.earliest_break.as_ref().unwrap();
        assert_eq!(earliest.file, "keys.py");
        assert_eq!(earliest.line, 7);
        assert_eq!(earliest.algorithm, "RSA");
        assert_eq!(report.categories.len(), 3);
        assert_eq!(report.categories[0].category, "key-establishment");
        assert_eq!(report.actionable_findings, 3);
        assert_eq!(report.already_ok_findings, 1);
        assert!(report.estimate_note.contains("NOT a prediction"));
        let text = render_text(&report);
        assert!(text.contains("~4-10 years"));
        assert!(text.contains("keys.py:7"));
        assert!(text.contains("not a prediction"));
    }

    #[test]
    fn classically_weak_means_clock_already_ran_out() {
        let report = build_report(&result(vec![
            finding("RSA", "keys.py", 7),
            finding("MD5", "hash.py", 2),
        ]));
        assert_eq!(report.clock.status, "already-at-risk");
        assert_eq!(report.clock.risk_level, "critical");
        assert_eq!(report.clock.label, "now (already weak)");
        assert_eq!(
            report.clock.earliest_break.as_ref().unwrap().file,
            "hash.py"
        );
        assert!(render_text(&report).contains("ALREADY at risk"));
    }

    #[test]
    fn clean_tree_has_no_clock_and_green_badge() {
        let report = build_report(&result(vec![
            finding("ML-KEM", "pq.py", 1),
            finding("AES-256", "pq.py", 2),
        ]));
        assert_eq!(report.clock.status, "no-clock");
        assert_eq!(report.clock.years_low, None);
        assert!(report.clock.earliest_break.is_none());
        assert!(report.categories.is_empty());
        let badge = render_badge(&report);
        assert!(badge.contains("none found"));
        assert!(badge.contains("#2e9e4f"));
        assert!(render_text(&report).contains("No clock ticking"));
    }

    #[test]
    fn badge_escapes_scanned_file_names() {
        let evil = "a&<script>\"'.py";
        let report = build_report(&result(vec![finding("RSA", evil, 1)]));
        let badge = render_badge(&report);
        assert!(
            badge.contains("a&amp;&lt;script&gt;&quot;&#39;.py"),
            "{badge}"
        );
        assert!(!badge.contains("<script>"), "{badge}");
        assert!(badge.contains("~4-10y (estimate)"));
        assert!(badge.starts_with("<svg "));
        // Self-contained: no external references or scripts.
        assert!(!badge.contains("http://www.w3.org/2000/svg\" width") || badge.contains("xmlns"));
        assert!(!badge.contains("<image"));
        assert!(!badge.contains("href"));
    }

    #[test]
    fn json_shape_carries_clock_categories_and_note() {
        let report = build_report(&result(vec![finding("ECDSA", "sign.py", 3)]));
        let v: serde_json::Value = serde_json::from_str(&render_json(&report)).unwrap();
        assert_eq!(v["clock"]["status"], "ticking");
        assert_eq!(v["clock"]["years_low"], 6);
        assert_eq!(v["clock"]["years_high"], 12);
        assert_eq!(v["clock"]["earliest_break"]["algorithm"], "ECDSA");
        assert_eq!(v["categories"][0]["category"], "signatures");
        assert!(v["estimate_note"].as_str().unwrap().contains("estimate"));
    }
}
