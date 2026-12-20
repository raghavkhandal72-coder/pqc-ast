//! Baseline files: grandfather known findings so CI only fails on *new*
//! crypto. `pqc-ast scan . --write-baseline baseline.json` records the
//! current findings; later runs with `--baseline baseline.json` suppress
//! exact matches (rule + file + matched text + snippet, line-independent
//! so unrelated edits above a finding don't resurrect it).

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::scanner::{summarize, Finding, ScanResult};

#[derive(Debug, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub tool: String,
    pub entries: Vec<BaselineEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub algorithm: String,
    pub file: String,
    pub matched_text: String,
}

/// Stable fingerprint for one finding: FNV-1a over rule, file, matched
/// text, and snippet. Line/column are deliberately excluded.
pub fn fingerprint(finding: &Finding) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [
        finding.rule_id,
        finding.file.as_str(),
        finding.matched_text.as_str(),
        finding.snippet.as_str(),
    ] {
        for byte in part.bytes().chain(std::iter::once(0u8)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

pub fn write_baseline(result: &ScanResult, path: &Path) -> Result<usize> {
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for finding in &result.findings {
        let fp = fingerprint(finding);
        if seen.insert(fp.clone()) {
            entries.push(BaselineEntry {
                fingerprint: fp,
                rule_id: finding.rule_id.to_owned(),
                algorithm: finding.algorithm.to_owned(),
                file: finding.file.clone(),
                matched_text: finding.matched_text.clone(),
            });
        }
    }
    entries.sort_by(|a, b| (&a.file, &a.rule_id).cmp(&(&b.file, &b.rule_id)));
    let count = entries.len();
    let baseline = Baseline {
        version: 1,
        tool: "pqc-ast".into(),
        entries,
    };
    let text = serde_json::to_string_pretty(&baseline).expect("serializable baseline");
    fs::write(path, format!("{text}\n"))
        .with_context(|| format!("failed to write baseline to {}", path.display()))?;
    Ok(count)
}

/// Remove baselined findings from the result, recompute the summary, and
/// record how many were suppressed. Returns the suppressed count.
pub fn apply_baseline(result: &mut ScanResult, path: &Path) -> Result<usize> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read baseline {}", path.display()))?;
    let baseline: Baseline = serde_json::from_str(&text)
        .with_context(|| format!("invalid baseline file {}", path.display()))?;
    if baseline.version != 1 {
        anyhow::bail!(
            "unsupported baseline version {} in {}",
            baseline.version,
            path.display()
        );
    }
    let known: HashSet<&str> = baseline
        .entries
        .iter()
        .map(|e| e.fingerprint.as_str())
        .collect();
    let before = result.findings.len();
    result
        .findings
        .retain(|finding| !known.contains(fingerprint(finding).as_str()));
    let suppressed = before - result.findings.len();
    result.suppressed_by_baseline = suppressed;
    result.summary = summarize(&result.findings);
    Ok(suppressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::match_token;
    use crate::scanner::Summary;

    fn finding(line: usize, snippet: &str) -> Finding {
        let rule = match_token("rsa").unwrap();
        Finding {
            rule_id: rule.id,
            algorithm: rule.algorithm,
            classification: rule.classification,
            severity: rule.severity,
            file: "src/crypto.rs".into(),
            line,
            column: 5,
            language: "rust",
            matched_text: "rsa".into(),
            snippet: snippet.into(),
            guidance: rule.guidance.into(),
            parameter: None,
            suggested_fix: None,
            rule,
        }
    }

    #[test]
    fn fingerprint_ignores_line_number() {
        assert_eq!(
            fingerprint(&finding(3, "use rsa::RsaPrivateKey;")),
            fingerprint(&finding(99, "use rsa::RsaPrivateKey;"))
        );
        assert_ne!(
            fingerprint(&finding(3, "use rsa::RsaPrivateKey;")),
            fingerprint(&finding(3, "use rsa::RsaPublicKey;"))
        );
    }

    #[test]
    fn baseline_roundtrip_suppresses() {
        let dir = std::env::temp_dir().join(format!("pqc-ast-baseline-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("baseline.json");
        let mut result = ScanResult {
            root: ".".into(),
            files_scanned: 1,
            files_skipped: 0,
            findings: vec![finding(3, "use rsa::RsaPrivateKey;")],
            summary: Summary::default(),
            suppressed_by_baseline: 0,
            diff_ref: None,
            filtered_by_diff: 0,
            binary_path: None,
            binary_only_algorithms: Vec::new(),
            scanned_files: Vec::new(),
        };
        result.summary = summarize(&result.findings);
        assert_eq!(write_baseline(&result, &path).unwrap(), 1);
        // Same finding, moved down the file: still suppressed.
        result.findings[0].line = 42;
        assert_eq!(apply_baseline(&mut result, &path).unwrap(), 1);
        assert!(result.findings.is_empty());
        assert_eq!(result.summary.total, 0);
        assert_eq!(result.summary.quantum_readiness_percent, 100);
        let _ = fs::remove_dir_all(&dir);
    }
}
