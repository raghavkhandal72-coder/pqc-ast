//! Report rendering: human text, JSON, SARIF 2.1.0, and CycloneDX 1.6
//! CBOM (Cryptography Bill of Materials).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::rules::{Classification, RULES};
use crate::scanner::{Finding, ScanResult};

const TOOL_NAME: &str = "pqc-ast";
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn render_text(result: &ScanResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "pqc-ast scan of {} ({} files scanned, {} skipped)",
        result.root, result.files_scanned, result.files_skipped
    );

    if let Some(diff_ref) = &result.diff_ref {
        let _ = writeln!(
            out,
            "Diff-only mode vs {diff_ref}: {} findings on unchanged lines filtered out",
            result.filtered_by_diff
        );
    }
    let mut current_file = "";
    for finding in &result.findings {
        if finding.file != current_file {
            current_file = &finding.file;
            let _ = writeln!(out, "\n{current_file}");
        }
        let _ = writeln!(
            out,
            "  {}:{}  [{}/{}] {} ({}) — {}",
            finding.line,
            finding.column,
            finding.classification.as_str(),
            finding.severity.as_str(),
            match &finding.parameter {
                Some(param) => format!("{} [{param}]", finding.algorithm),
                None => finding.algorithm.to_owned(),
            },
            finding.rule_id,
            finding.snippet
        );
        if matches!(
            finding.classification,
            Classification::QuantumVulnerable | Classification::Weak
        ) {
            let _ = writeln!(out, "      → {}", finding.guidance);
        }
        if let Some(fix) = &finding.suggested_fix {
            for line in fix.lines() {
                let _ = writeln!(out, "      {line}");
            }
        }
    }

    if let Some(binary) = &result.binary_path {
        let _ = writeln!(out, "\nSource vs binary diff ({binary}):");
        if result.binary_only_algorithms.is_empty() {
            let _ = writeln!(out, "  (no binary-only algorithms)");
        } else {
            for algo in &result.binary_only_algorithms {
                let _ = writeln!(out, "  in binary, not in source: {algo}");
            }
        }
    }
    let s = &result.summary;
    let _ = writeln!(
        out,
        "\nSummary: {} findings — {} quantum-vulnerable, {} weak, {} post-quantum, {} strong",
        s.total, s.quantum_vulnerable, s.weak, s.post_quantum, s.strong
    );
    if result.suppressed_by_baseline > 0 {
        let _ = writeln!(
            out,
            "Suppressed by baseline: {}",
            result.suppressed_by_baseline
        );
    }
    let _ = writeln!(
        out,
        "Quantum readiness: {}% of findings are post-quantum or strong classical",
        s.quantum_readiness_percent
    );
    if !s.migration_priority.is_empty() {
        let _ = writeln!(out, "Migration priority (severity-weighted):");
        for item in &s.migration_priority {
            let _ = writeln!(
                out,
                "  {:<18} {:>2} findings  score {}",
                item.algorithm, item.findings, item.score
            );
        }
    }
    if !s.by_algorithm.is_empty() {
        let inventory: Vec<String> = s
            .by_algorithm
            .iter()
            .map(|(algorithm, count)| format!("{algorithm}×{count}"))
            .collect();
        let _ = writeln!(out, "Crypto inventory: {}", inventory.join(", "));
    }
    // Friendly closing line (text mode only; machine formats untouched).
    if s.quantum_vulnerable + s.weak > 0 {
        let _ = writeln!(
            out,
            "\n⚠️  {} finding(s) need migration — start from the top of the priority list, or re-run with --suggest-fix for snippets. Tip: --bell / --notify-webhook <URL> rings you automatically on critical findings.",
            s.quantum_vulnerable + s.weak
        );
    } else {
        let _ = writeln!(
            out,
            "\n✅ No quantum-vulnerable or weak crypto found — thank you for connecting with pqc-ast, and keep it that way!"
        );
    }
    out
}

/// Markdown report for PR comments / audit docs: summary table,
/// migration-priority ranking, then findings grouped by file.
pub fn render_markdown(result: &ScanResult) -> String {
    let s = &result.summary;
    let mut out = String::new();
    let _ = writeln!(out, "# pqc-ast crypto inventory\n");
    let _ = writeln!(
        out,
        "Scan of `{}` — {} files scanned, {} skipped{}.\n",
        result.root,
        result.files_scanned,
        result.files_skipped,
        if result.suppressed_by_baseline > 0 {
            format!(", {} suppressed by baseline", result.suppressed_by_baseline)
        } else {
            String::new()
        }
    );
    let _ = writeln!(out, "| Classification | Findings |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Quantum-vulnerable | {} |", s.quantum_vulnerable);
    let _ = writeln!(out, "| Weak | {} |", s.weak);
    let _ = writeln!(out, "| Post-quantum | {} |", s.post_quantum);
    let _ = writeln!(out, "| Strong classical | {} |", s.strong);
    let _ = writeln!(out, "| **Total** | **{}** |", s.total);
    let _ = writeln!(
        out,
        "\n**Quantum readiness:** {}% of findings are post-quantum or strong classical.\n",
        s.quantum_readiness_percent
    );

    if !s.migration_priority.is_empty() {
        let _ = writeln!(out, "## Migration priority\n");
        let _ = writeln!(
            out,
            "| # | Algorithm | Class | Findings | Score | Migration |"
        );
        let _ = writeln!(out, "| ---: | --- | --- | ---: | ---: | --- |");
        for (i, item) in s.migration_priority.iter().enumerate() {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                i + 1,
                item.algorithm,
                item.classification.as_str(),
                item.findings,
                item.score,
                item.guidance.replace('|', "\\|")
            );
        }
        out.push('\n');
    }

    if !result.findings.is_empty() {
        let _ = writeln!(out, "## Findings\n");
        let mut current_file = "";
        for finding in &result.findings {
            if finding.file != current_file {
                current_file = &finding.file;
                let _ = writeln!(out, "### `{current_file}`\n");
                let _ = writeln!(out, "| Line | Algorithm | Class | Severity | Snippet |");
                let _ = writeln!(out, "| ---: | --- | --- | --- | --- |");
            }
            let algorithm = match &finding.parameter {
                Some(param) => format!("{} [{param}]", finding.algorithm),
                None => finding.algorithm.to_owned(),
            };
            let _ = writeln!(
                out,
                "| {} | {} ({}) | {} | {} | `{}` |",
                finding.line,
                algorithm,
                finding.rule_id,
                finding.classification.as_str(),
                finding.severity.as_str(),
                finding.snippet.replace('|', "\\|").replace('`', "'")
            );
        }
        let fixes: Vec<&Finding> = result
            .findings
            .iter()
            .filter(|f| f.suggested_fix.is_some())
            .collect();
        if !fixes.is_empty() {
            let _ = writeln!(out, "\n## Suggested fixes\n");
            let _ = writeln!(
                out,
                "Guidance snippets only — adapt to your library; not drop-in code.\n"
            );
            for finding in fixes {
                let _ = writeln!(
                    out,
                    "### {} — `{}:{}`\n",
                    finding.algorithm, finding.file, finding.line
                );
                let _ = writeln!(out, "```");
                let _ = writeln!(out, "{}", finding.suggested_fix.as_deref().unwrap_or(""));
                let _ = writeln!(out, "```\n");
            }
        }
    }
    out.push_str(&render_binary_markdown(result));
    out
}

/// Escape text for HTML content/attribute contexts. Every piece of
/// scanned source text (snippets, paths, guidance) goes through this —
/// a report must never execute the code it scanned.
pub fn escape_html(text: &str) -> String {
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

/// Self-contained HTML report: one file, inline CSS, no external
/// assets or scripts — safe to email, archive, or open offline.
/// Counts carry `data-count` attributes matching the JSON summary.
pub fn render_html(result: &ScanResult) -> String {
    let s = &result.summary;
    let mut out = String::new();
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>pqc-ast crypto inventory — {root}</title>\n<style>\n\
:root{{color-scheme:light dark}}\
body{{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;line-height:1.5}}\
h1{{font-size:1.6rem;margin-bottom:.2rem}} .meta{{opacity:.75}}\
.cards{{display:flex;flex-wrap:wrap;gap:.75rem;margin:1.25rem 0}}\
.card{{border:1px solid #8884;border-radius:.6rem;padding:.8rem 1rem;min-width:8.5rem}}\
.card b{{display:block;font-size:1.7rem;line-height:1.1}}\
.critical{{border-top:4px solid #b91c1c}} .high{{border-top:4px solid #ea580c}}\
.medium{{border-top:4px solid #ca8a04}} .low{{border-top:4px solid #2563eb}}\
.info{{border-top:4px solid #16a34a}}\
table{{border-collapse:collapse;width:100%;font-size:.92rem}}\
th,td{{border-bottom:1px solid #8884;padding:.45rem .5rem;text-align:left;vertical-align:top}}\
code{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.86em;word-break:break-word}}\
.sev{{font-weight:600;text-transform:capitalize}}\
.sev-critical{{color:#b91c1c}} .sev-high{{color:#ea580c}} .sev-medium{{color:#a16207}}\
.sev-low{{color:#2563eb}} .sev-info{{color:#16a34a}}\
footer{{margin-top:2rem;border-top:1px solid #8884;padding-top:1rem;opacity:.85}}\
</style>\n</head>\n<body>\n\
<h1>🔐 pqc-ast crypto inventory</h1>\n\
<p class=\"meta\">Scan of <code>{root}</code> — {scanned} files scanned, {skipped} skipped{suppressed}. \
Quantum readiness: <b>{readiness}%</b> of findings are post-quantum or strong classical.</p>\n",
        root = escape_html(&result.root),
        scanned = result.files_scanned,
        skipped = result.files_skipped,
        suppressed = if result.suppressed_by_baseline > 0 {
            format!(", {} suppressed by baseline", result.suppressed_by_baseline)
        } else {
            String::new()
        },
        readiness = s.quantum_readiness_percent,
    );

    // Severity cards (all five, even when zero, for a stable layout).
    out.push_str("<section class=\"cards\" aria-label=\"Findings by severity\">\n");
    for severity in ["critical", "high", "medium", "low", "info"] {
        let count = s.by_severity.get(severity).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "<div class=\"card {severity}\"><b data-count=\"severity-{severity}\">{count}</b>{severity}</div>"
        );
    }
    out.push_str("</section>\n");

    let _ = writeln!(
        out,
        "<p data-count=\"total\">Total findings: <b>{}</b> — \
<span data-count=\"quantum-vulnerable\">{} quantum-vulnerable</span>, \
<span data-count=\"weak\">{} weak</span>, \
<span data-count=\"post-quantum\">{} post-quantum</span>, \
<span data-count=\"strong\">{} strong classical</span>.</p>",
        s.total, s.quantum_vulnerable, s.weak, s.post_quantum, s.strong
    );

    if !s.migration_priority.is_empty() {
        out.push_str("<h2>Migration priority</h2>\n<ol>\n");
        for item in &s.migration_priority {
            let _ = writeln!(
                out,
                "<li><b>{}</b> ({}) — {} finding(s), score {}<br>{}</li>",
                escape_html(item.algorithm),
                escape_html(item.classification.as_str()),
                item.findings,
                item.score,
                escape_html(&item.guidance)
            );
        }
        out.push_str("</ol>\n");
    }

    out.push_str("<h2>Findings</h2>\n");
    if result.findings.is_empty() {
        out.push_str(
            "<p>✅ No cryptographic findings. Thank you for connecting with pqc-ast!</p>\n",
        );
    } else {
        out.push_str(
            "<table>\n<thead><tr><th>Location</th><th>Rule</th><th>Algorithm</th>\
<th>Severity</th><th>Snippet</th><th>Migration hint</th></tr></thead>\n<tbody>\n",
        );
        for finding in &result.findings {
            let algorithm = match &finding.parameter {
                Some(param) => format!("{} [{}]", finding.algorithm, param),
                None => finding.algorithm.to_owned(),
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}:{}:{}</code></td><td><code>{}</code></td><td>{}</td>\
<td class=\"sev sev-{}\">{}</td><td><code>{}</code></td><td>{}</td></tr>",
                escape_html(&finding.file),
                finding.line,
                finding.column,
                escape_html(finding.rule_id),
                escape_html(&algorithm),
                finding.severity.as_str(),
                finding.severity.as_str(),
                escape_html(&finding.snippet),
                escape_html(&finding.guidance),
            );
            if let Some(fix) = &finding.suggested_fix {
                let _ = writeln!(
                    out,
                    "<tr><td colspan=\"6\"><pre><code>{}</code></pre></td></tr>",
                    escape_html(fix)
                );
            }
        }
        out.push_str("</tbody>\n</table>\n");
    }

    if let Some(binary) = &result.binary_path {
        let _ = writeln!(
            out,
            "<h2>Source vs binary diff</h2>\n<p>Binary: <code>{}</code></p>",
            escape_html(binary)
        );
        if result.binary_only_algorithms.is_empty() {
            out.push_str("<p>No binary-only algorithms.</p>\n");
        } else {
            out.push_str("<ul>\n");
            for algo in &result.binary_only_algorithms {
                let _ = writeln!(
                    out,
                    "<li>In binary, not in source: <b>{}</b></li>",
                    escape_html(algo)
                );
            }
            out.push_str("</ul>\n");
        }
    }

    let _ = write!(
        out,
        "<footer><p>Generated by <b>pqc-ast v{version}</b> — thank you for connecting! \
Part of the agent-security ecosystem: \
<a href=\"https://github.com/raghavkhandal72-coder/cybersec-agent-skills\">cybersec-agent-skills</a> · \
<a href=\"https://github.com/raghavkhandal72-coder/agent-security-suite\">agent-security-suite</a> · \
<a href=\"https://github.com/raghavkhandal72-coder/mcp-keepalive\">mcp-keepalive</a> · \
<a href=\"https://github.com/raghavkhandal72-coder/pqc-ast\">pqc-ast</a>. \
This report is self-contained (no external assets) and all scanned source text is HTML-escaped.</p></footer>\n\
</body>\n</html>\n",
        version = TOOL_VERSION
    );
    out
}

pub fn render_binary_markdown(result: &ScanResult) -> String {
    match &result.binary_path {
        None => String::new(),
        Some(binary) => {
            let mut out = format!("\n## Source vs binary diff\n\nBinary: `{binary}`\n\n");
            if result.binary_only_algorithms.is_empty() {
                out.push_str("No binary-only algorithms.\n");
            } else {
                for algo in &result.binary_only_algorithms {
                    let _ = writeln!(out, "- In binary, not in source: **{algo}**");
                }
            }
            out
        }
    }
}

pub fn render_json(result: &ScanResult) -> String {
    let value = json!({
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "root": result.root,
        "filesScanned": result.files_scanned,
        "filesSkipped": result.files_skipped,
        "suppressedByBaseline": result.suppressed_by_baseline,
        "diffRef": result.diff_ref,
        "filteredByDiff": result.filtered_by_diff,
        "binaryPath": result.binary_path,
        "binaryOnlyAlgorithms": result.binary_only_algorithms,
        "summary": result.summary,
        "findings": result.findings,
    });
    serde_json::to_string_pretty(&value).expect("serializable report")
}

/// SARIF 2.1.0 log: every rule in the driver metadata, one result per
/// finding, uploadable to GitHub Code Scanning.
pub fn render_sarif(result: &ScanResult) -> String {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.algorithm.replace(['-', ' '], ""),
                "shortDescription": { "text": format!("{} cryptography detected", rule.algorithm) },
                "fullDescription": {
                    "text": format!(
                        "{} is classified as {} (severity {}).",
                        rule.algorithm,
                        rule.classification.as_str(),
                        rule.severity.as_str()
                    )
                },
                "help": { "text": rule.guidance },
                "defaultConfiguration": { "level": rule.severity.sarif_level() },
                "properties": {
                    "classification": rule.classification.as_str(),
                    "severity": rule.severity.as_str(),
                    "tags": ["security", "cryptography", "post-quantum"]
                }
            })
        })
        .collect();

    let results: Vec<Value> = result
        .findings
        .iter()
        .map(|finding| {
            json!({
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level(),
                "message": {
                    "text": format!(
                        "{} ({}) usage: {}",
                        finding.algorithm,
                        finding.classification.as_str(),
                        finding.guidance
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": finding.file },
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column,
                            "snippet": { "text": finding.snippet }
                        }
                    }
                }],
                "properties": {
                    "algorithm": finding.algorithm,
                    "classification": finding.classification.as_str(),
                    "language": finding.language,
                    "matchedText": finding.matched_text,
                    "suggestedFix": finding.suggested_fix
                }
            })
        })
        .collect();

    let value = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "semanticVersion": TOOL_VERSION,
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&value).expect("serializable report")
}

/// CycloneDX 1.6 CBOM: one `cryptographic-asset` component per distinct
/// algorithm, with classification, guidance, and source locations as
/// properties.
pub fn render_cbom(result: &ScanResult) -> String {
    // Group findings by algorithm, preserving rule metadata.
    let mut by_algorithm: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in &result.findings {
        by_algorithm
            .entry(finding.algorithm)
            .or_default()
            .push(finding);
    }

    let components: Vec<Value> = by_algorithm
        .into_iter()
        .map(|(algorithm, findings)| {
            let rule = findings[0].rule;
            let locations: Vec<String> = findings
                .iter()
                .take(50)
                .map(|f| format!("{}:{}", f.file, f.line))
                .collect();
            let mut crypto_properties = Map::new();
            crypto_properties.insert("assetType".into(), json!("algorithm"));
            crypto_properties.insert(
                "algorithmProperties".into(),
                json!({ "primitive": rule.primitive }),
            );
            if let Some(oid) = rule.oid {
                crypto_properties.insert("oid".into(), json!(oid));
            }

            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypto-{}", rule.id.to_lowercase()),
                "name": algorithm,
                "cryptoProperties": crypto_properties,
                "properties": [
                    { "name": "pqc-ast:classification", "value": rule.classification.as_str() },
                    { "name": "pqc-ast:severity", "value": rule.severity.as_str() },
                    { "name": "pqc-ast:rule-id", "value": rule.id },
                    { "name": "pqc-ast:occurrences", "value": findings.len().to_string() },
                    { "name": "pqc-ast:locations", "value": locations.join(";") },
                    { "name": "pqc-ast:migration-guidance", "value": rule.guidance }
                ]
            })
        })
        .collect();

    let value = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", new_uuid_v4()),
        "version": 1,
        "metadata": {
            "timestamp": rfc3339_now(),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION
                }]
            },
            "component": {
                "type": "application",
                "name": result.root,
                "bom-ref": "scan-root"
            }
        },
        "components": components
    });
    serde_json::to_string_pretty(&value).expect("serializable report")
}

/// Random-enough UUID v4 from time, pid, and an xorshift generator —
/// avoids a uuid dependency for one serial number.
fn new_uuid_v4() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&next().to_be_bytes());
    bytes[8..].copy_from_slice(&next().to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Current UTC time as RFC 3339, via civil-date conversion (no chrono).
fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (hour, minute, second) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::summarize;

    fn empty_result() -> ScanResult {
        ScanResult {
            root: ".".into(),
            files_scanned: 0,
            files_skipped: 0,
            findings: Vec::new(),
            summary: summarize(&[]),
            suppressed_by_baseline: 0,
            diff_ref: None,
            filtered_by_diff: 0,
            binary_path: None,
            binary_only_algorithms: Vec::new(),
            scanned_files: Vec::new(),
        }
    }

    #[test]
    fn cbom_shape_is_cyclonedx_16() {
        let value: Value = serde_json::from_str(&render_cbom(&empty_result())).unwrap();
        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["specVersion"], "1.6");
        assert!(value["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        assert_eq!(
            value["metadata"]["tools"]["components"][0]["name"],
            "pqc-ast"
        );
        assert!(value["components"].is_array());
    }

    #[test]
    fn sarif_shape_is_210_with_rules() {
        let value: Value = serde_json::from_str(&render_sarif(&empty_result())).unwrap();
        assert_eq!(value["version"], "2.1.0");
        let driver = &value["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "pqc-ast");
        assert_eq!(driver["rules"].as_array().unwrap().len(), RULES.len());
        assert!(value["runs"][0]["results"].is_array());
    }

    #[test]
    fn markdown_report_has_tables() {
        let md = render_markdown(&empty_result());
        assert!(md.contains("# pqc-ast crypto inventory"));
        assert!(md.contains("| Quantum-vulnerable | 0 |"));
        assert!(md.contains("Quantum readiness:** 100%"));
    }

    #[test]
    fn html_report_is_self_contained_and_escaped() {
        let mut result = empty_result();
        result.root = "<script>alert(1)</script>".into();
        let html = render_html(&result);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<style>"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("data-count=\"total\""));
        assert!(html.contains("agent-security-suite"));
        assert_eq!(
            escape_html("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn uuid_is_v4_shaped() {
        let uuid = new_uuid_v4();
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "4");
    }

    #[test]
    fn timestamp_is_rfc3339_shaped() {
        let ts = rfc3339_now();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
    }
}
