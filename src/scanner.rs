//! Filesystem walking and tree-sitter AST scanning.
//!
//! Every supported file is parsed with its real grammar; identifier,
//! property, type, and string-literal nodes are matched against the rule
//! table. Comments are never inspected, so mentioning RSA in a comment is
//! not a finding — but this is identifier matching, not dataflow analysis
//! (see the README's limitations section).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use tree_sitter::{Language, Node, Parser};

use crate::analysis;
use crate::fix;
use crate::rules::{self, Classification, Rule, Severity};
use crate::surfaces::{self, Surface};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".git",
    "vendor",
    "dist",
    "build",
    ".venv",
    "__pycache__",
];
const TEST_DIRS: &[&str] = &["tests", "test", "__tests__", "spec", "fixtures", "testdata"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceLanguage {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Go,
    Java,
    CSharp,
    C,
    Cpp,
    Swift,
    Kotlin,
}

impl SourceLanguage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::Java => "java",
            Self::CSharp => "csharp",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Swift => "swift",
            Self::Kotlin => "kotlin",
        }
    }

    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "rs" => Self::Rust,
            "py" | "pyi" => Self::Python,
            "js" | "mjs" | "cjs" | "jsx" => Self::JavaScript,
            "ts" | "mts" | "cts" | "tsx" => Self::TypeScript,
            "go" => Self::Go,
            "java" => Self::Java,
            "cs" => Self::CSharp,
            "c" | "h" => Self::C,
            "cpp" | "cc" | "cxx" | "hpp" | "hh" => Self::Cpp,
            "swift" => Self::Swift,
            "kt" | "kts" => Self::Kotlin,
            _ => return None,
        })
    }

    fn grammar(&self, path: &Path) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::TypeScript => {
                if path.extension().is_some_and(|e| e == "tsx") {
                    tree_sitter_typescript::LANGUAGE_TSX.into()
                } else {
                    tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
                }
            }
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Swift => tree_sitter_swift::LANGUAGE.into(),
            Self::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub algorithm: &'static str,
    pub classification: Classification,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub language: &'static str,
    pub matched_text: String,
    pub snippet: String,
    pub guidance: String,
    /// Extracted parameter detail where the line names one, e.g.
    /// `RSA-1024`, `ML-KEM-512`, `secp256r1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    /// `--suggest-fix` migration snippet (guidance, not drop-in code).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_fix: Option<String>,
    #[serde(skip)]
    pub rule: &'static Rule,
}

/// Build a finding from a rule (shared by surface/binary/analysis scans).
#[allow(clippy::too_many_arguments)]
pub fn make_finding(
    rule: &'static Rule,
    file: &str,
    line: usize,
    column: usize,
    language: &'static str,
    matched_text: &str,
    snippet: String,
    parameter: Option<String>,
) -> Finding {
    Finding {
        rule_id: rule.id,
        algorithm: rule.algorithm,
        classification: rule.classification,
        severity: rule.severity,
        file: file.to_owned(),
        line,
        column,
        language,
        matched_text: matched_text.to_owned(),
        snippet,
        guidance: rule.guidance.to_owned(),
        parameter,
        suggested_fix: None,
        rule,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MigrationPriority {
    pub algorithm: &'static str,
    pub classification: Classification,
    pub findings: usize,
    /// Severity-weighted score (critical=10, high=7, medium=4, low=2).
    pub score: usize,
    pub guidance: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub total: usize,
    pub quantum_vulnerable: usize,
    pub weak: usize,
    pub post_quantum: usize,
    pub strong: usize,
    pub by_algorithm: BTreeMap<&'static str, usize>,
    pub by_severity: BTreeMap<&'static str, usize>,
    pub by_language: BTreeMap<&'static str, usize>,
    pub files_with_findings: usize,
    /// Share of findings already post-quantum or strong classical, 0-100.
    /// 100 when there are no findings at all.
    pub quantum_readiness_percent: usize,
    /// Quantum-vulnerable + weak algorithms ranked by severity-weighted
    /// finding count: migrate from the top.
    pub migration_priority: Vec<MigrationPriority>,
}

/// Recompute the summary for a finding set (also used after baseline
/// suppression removes findings).
pub fn summarize(findings: &[Finding]) -> Summary {
    let mut summary = Summary {
        total: findings.len(),
        ..Summary::default()
    };
    let mut files = BTreeSet::new();
    let mut priority: BTreeMap<&'static str, (Classification, usize, usize, String)> =
        BTreeMap::new();
    for finding in findings {
        match finding.classification {
            Classification::QuantumVulnerable => summary.quantum_vulnerable += 1,
            Classification::Weak => summary.weak += 1,
            Classification::PostQuantum => summary.post_quantum += 1,
            Classification::Strong => summary.strong += 1,
        }
        *summary.by_algorithm.entry(finding.algorithm).or_default() += 1;
        *summary
            .by_severity
            .entry(finding.severity.as_str())
            .or_default() += 1;
        *summary.by_language.entry(finding.language).or_default() += 1;
        files.insert(&finding.file);
        if matches!(
            finding.classification,
            Classification::QuantumVulnerable | Classification::Weak
        ) {
            let weight = match finding.severity {
                Severity::Critical => 10,
                Severity::High => 7,
                Severity::Medium => 4,
                Severity::Low => 2,
                Severity::Info => 0,
            };
            let entry = priority.entry(finding.algorithm).or_insert_with(|| {
                (
                    finding.classification,
                    0,
                    0,
                    finding.rule.guidance.to_owned(),
                )
            });
            entry.1 += 1;
            entry.2 += weight;
        }
    }
    summary.files_with_findings = files.len();
    summary.quantum_readiness_percent = ((summary.post_quantum + summary.strong) * 100)
        .checked_div(summary.total)
        .unwrap_or(100);
    let mut ranked: Vec<MigrationPriority> = priority
        .into_iter()
        .map(
            |(algorithm, (classification, count, score, guidance))| MigrationPriority {
                algorithm,
                classification,
                findings: count,
                score,
                guidance,
            },
        )
        .collect();
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then(a.algorithm.cmp(b.algorithm)));
    summary.migration_priority = ranked;
    summary
}

#[derive(Debug)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<Finding>,
    pub summary: Summary,
    pub suppressed_by_baseline: usize,
    /// `--diff <ref>` the findings were filtered to, if any.
    pub diff_ref: Option<String>,
    /// Findings dropped because their line was not added/modified.
    pub filtered_by_diff: usize,
    /// `--binary` artifact scanned, if any.
    pub binary_path: Option<String>,
    /// Algorithms found in the binary but not in source (diff section).
    pub binary_only_algorithms: Vec<String>,
    /// Relative paths of every file scanned (attestation leaves).
    pub scanned_files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub include_tests: bool,
    /// Extra exclude patterns (in addition to `.pqcignore` in the scan
    /// root): a pattern with `*`/`?` is a glob matched against the
    /// root-relative path; otherwise it matches as a substring.
    pub excludes: Vec<String>,
    /// Attach a migration snippet to each migratable finding.
    pub suggest_fix: bool,
}

/// Scan a file or directory tree.
pub fn scan(root: &Path, options: ScanOptions) -> Result<ScanResult> {
    if !root.exists() {
        bail!("path does not exist: {}", root.display());
    }

    let mut excludes = options.excludes.clone();
    if root.is_dir() {
        excludes.extend(load_pqcignore(root));
    }

    let mut files = Vec::new();
    if root.is_file() {
        // An explicitly named file is always scanned, even under tests/.
        if SourceLanguage::from_path(root).is_some()
            || Surface::from_path(root).is_some()
            || is_llvm_ir(root)
        {
            files.push(root.to_path_buf());
        }
    } else {
        collect_files(root, root, options.include_tests, &excludes, &mut files)?;
    }
    files.sort();

    let mut parser = Parser::new();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut scanned_files: Vec<String> = Vec::new();
    let mut files_skipped = 0usize;

    for file in &files {
        match scan_file(&mut parser, root, file, options.suggest_fix) {
            Ok(Some(mut file_findings)) => {
                files_scanned += 1;
                scanned_files.push(display_path(root, file));
                findings.append(&mut file_findings);
            }
            Ok(None) => files_skipped += 1,
            Err(err) => {
                files_skipped += 1;
                eprintln!("warning: skipping {}: {err:#}", file.display());
            }
        }
    }

    findings.sort_by(|a, b| {
        (&a.file, a.line, a.column, a.rule_id).cmp(&(&b.file, b.line, b.column, b.rule_id))
    });

    let summary = summarize(&findings);

    Ok(ScanResult {
        root: root.display().to_string(),
        files_scanned,
        files_skipped,
        findings,
        summary,
        suppressed_by_baseline: 0,
        diff_ref: None,
        filtered_by_diff: 0,
        binary_path: None,
        binary_only_algorithms: Vec::new(),
        scanned_files,
    })
}

pub fn is_llvm_ir(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("ll"))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    include_tests: bool,
    excludes: &[String],
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries =
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();

    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Never follow symlinks: avoids cycles and escaping the tree.
        let Ok(file_type) = path.symlink_metadata().map(|m| m.file_type()) else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_excluded(&relative, excludes) {
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_str())
                || name.starts_with('.')
                || (!include_tests && TEST_DIRS.contains(&name.as_str()))
            {
                continue;
            }
            collect_files(root, &path, include_tests, excludes, out)?;
        } else if file_type.is_file()
            && (SourceLanguage::from_path(&path).is_some()
                || Surface::from_path(&path).is_some()
                || is_llvm_ir(&path))
            && (include_tests || !is_test_file(&name))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Read `.pqcignore` from the scan root: one pattern per line, `#`
/// comments and blank lines ignored (same pattern syntax as `--exclude`).
fn load_pqcignore(root: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(root.join(".pqcignore")) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn is_excluded(relative_path: &str, excludes: &[String]) -> bool {
    excludes.iter().any(|pattern| {
        let pattern = pattern.trim_matches('/');
        if pattern.contains('*') || pattern.contains('?') {
            glob_match(pattern, relative_path)
                || glob_match(
                    pattern,
                    relative_path.rsplit('/').next().unwrap_or(relative_path),
                )
        } else {
            relative_path == pattern
                || relative_path.starts_with(&format!("{pattern}/"))
                || relative_path.contains(pattern)
        }
    })
}

/// Minimal glob matcher: `*` matches any run (including `/`), `?` one char.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    // Classic two-pointer wildcard match with backtracking on `*`.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if let Some(star_pi) = star {
            pi = star_pi + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_test_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("test_")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower == "tests.rs"
        || lower == "test.rs"
}

/// Returns `Ok(None)` for files skipped by size/binary checks.
fn scan_file(
    parser: &mut Parser,
    root: &Path,
    path: &Path,
    suggest_fix: bool,
) -> Result<Option<Vec<Finding>>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_FILE_BYTES {
        return Ok(None);
    }
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    if bytes.iter().take(8192).any(|b| *b == 0) {
        return Ok(None); // Binary file.
    }
    let Ok(source) = String::from_utf8(bytes) else {
        return Ok(None);
    };

    let display_path_early = display_path(root, path);
    if is_llvm_ir(path) {
        return Ok(Some(crate::llvm::analyze_ir(
            &source,
            &display_path_early,
            &[],
        )));
    }
    if SourceLanguage::from_path(path).is_none() {
        if let Some(surface) = Surface::from_path(path) {
            let mut findings = match surface {
                Surface::Pem => surfaces::scan_pem(&source, &display_path_early),
                Surface::Config => surfaces::scan_config(&source, &display_path_early),
                Surface::Lockfile => surfaces::scan_lockfile(&source, &display_path_early),
                Surface::Sql => Vec::new(),
            };
            findings.extend(analysis::buffer_findings(
                &source,
                &display_path_early,
                surface.language(),
            ));
            return Ok(Some(findings));
        }
        return Ok(None);
    }
    let language = SourceLanguage::from_path(path).expect("filtered by extension");
    parser
        .set_language(&language.grammar(path))
        .context("failed to load tree-sitter grammar")?;
    let Some(tree) = parser.parse(&source, None) else {
        return Ok(None);
    };

    let display_path = display_path(root, path);
    let consts = analysis::collect_constants(&source);
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    // Constant-propagated identifiers report once per binding (first
    // usage site), not on every mention, parameter, and assignment.
    let mut seen_const: HashSet<(String, &'static str)> = HashSet::new();

    // Iterative preorder walk (source order) without recursion limits.
    let mut stack: Vec<Node> = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if is_inspectable(node.kind()) {
            if let Ok(text) = node.utf8_text(source.as_bytes()) {
                let token = clean_token(text);
                // Constant propagation: identifier bound to a string
                // literal naming an algorithm resolves to that rule.
                let const_rule = consts.get(token).and_then(|v| match v {
                    analysis::ConstVal::Str(s) => rules::match_token(s),
                    analysis::ConstVal::Num(_) => None,
                });
                let direct_rule = rules::match_token(token);
                if let Some(rule) = direct_rule.or(const_rule) {
                    let start = node.start_position();
                    let line = start.row + 1;
                    let snippet_preview = snippet(&lines, start.row);
                    // Constant-only matches: skip the binding site and
                    // function-parameter declarations, report first usage.
                    let const_only = direct_rule.is_none();
                    let is_binding_site = {
                        let trimmed = snippet_preview.trim();
                        let after_token = trimmed.strip_prefix(token).map(str::trim_start);
                        matches!(after_token, Some(rest) if rest.starts_with('=') && !rest.starts_with("=="))
                            || ["def ", "fn ", "func ", "function "]
                                .iter()
                                .any(|kw| trimmed.starts_with(kw))
                    };
                    // One finding per rule per line: `rsa.RsaKeyPair`
                    // on one line is one RSA usage, not two.
                    if !(const_only && is_binding_site)
                        && !(const_only && !seen_const.insert((token.to_owned(), rule.id)))
                        && seen.insert((line, rule.id))
                    {
                        let snippet_text = snippet(&lines, start.row);
                        let resolved = analysis::resolved_numbers(&snippet_text, &consts);
                        let augmented = if resolved.is_empty() {
                            snippet_text.clone()
                        } else {
                            format!(
                                "{snippet_text} {}",
                                resolved
                                    .iter()
                                    .map(u64::to_string)
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            )
                        };
                        let (parameter, extra_guidance) =
                            extract_parameter(rule.algorithm, token, &augmented);
                        let mut guidance = rule.guidance.to_owned();
                        if let Some(extra) = extra_guidance {
                            guidance = format!("{guidance} {extra}");
                        }
                        findings.push(Finding {
                            rule_id: rule.id,
                            algorithm: rule.algorithm,
                            classification: rule.classification,
                            severity: rule.severity,
                            file: display_path.clone(),
                            line,
                            column: start.column + 1,
                            language: language.as_str(),
                            matched_text: token.to_owned(),
                            snippet: snippet_text,
                            guidance,
                            parameter,
                            suggested_fix: suggest_fix
                                .then(|| fix::suggested_fix(rule.algorithm, language.as_str()))
                                .flatten(),
                            rule,
                        });
                    }
                }
            }
        }
        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }

    // Inline string construction (byte-code algorithm names passed
    // straight to getattr/importlib/hashlib.new) has no binding for
    // constant propagation to resolve; fold those expressions directly.
    for mut finding in analysis::constructed_findings(&source, &display_path, language.as_str()) {
        if findings
            .iter()
            .any(|f| f.line == finding.line && f.rule_id == finding.rule_id)
        {
            continue;
        }
        if suggest_fix {
            finding.suggested_fix = fix::suggested_fix(finding.algorithm, language.as_str());
        }
        findings.push(finding);
    }

    downgrade_hybrid_classical(&mut findings);
    let (hybrid, classical_only) =
        analysis::hybrid_findings(&source, &display_path, language.as_str());
    findings.extend(hybrid);
    if classical_only {
        for f in findings.iter_mut() {
            if matches!(f.algorithm, "X25519" | "ECDH") && !f.guidance.contains("classical-only") {
                f.guidance = format!(
                    "{} No ML-KEM in this file: classical-only downgrade / harvest-now-decrypt-later risk.",
                    f.guidance
                );
            }
        }
    }
    findings.extend(analysis::buffer_findings(
        &source,
        &display_path,
        language.as_str(),
    ));
    Ok(Some(findings))
}

/// Pull a parameter size/name out of the finding's line where one is
/// named: RSA modulus sizes, ML-KEM parameter sets, EC curve names.
/// Returns the parameter label plus extra guidance for undersized choices.
fn extract_parameter(
    algorithm: &str,
    token: &str,
    snippet: &str,
) -> (Option<String>, Option<String>) {
    let numbers: Vec<u32> = snippet
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|part| part.parse().ok())
        .collect();
    match algorithm {
        "RSA" => {
            for size in [512, 1024, 2048, 3072, 4096] {
                if numbers.contains(&size) {
                    let extra = (size < 2048).then(|| {
                        format!(
                            "RSA-{size} is also classically undersized (<2048 bits): treat as urgent."
                        )
                    });
                    return (Some(format!("RSA-{size}")), extra);
                }
            }
            (None, None)
        }
        "ML-KEM" => {
            let haystack = format!("{token} {snippet}").to_ascii_lowercase();
            for size in [512, 768, 1024] {
                if haystack.contains(&size.to_string()) {
                    let extra = (size == 512).then(|| {
                        "ML-KEM-512 is the lowest parameter set: prefer ML-KEM-768.".into()
                    });
                    return (Some(format!("ML-KEM-{size}")), extra);
                }
            }
            (None, None)
        }
        "EC (NIST curve)" => (Some(token.to_owned()), None),
        _ => (None, None),
    }
}

/// X25519/ECDH next to ML-KEM in the same file is probably a hybrid key
/// exchange already; keep the finding (verify the combiner!) but lower
/// its severity so hybrid adopters aren't shouted at like classical-only
/// users.
fn downgrade_hybrid_classical(findings: &mut [Finding]) {
    let has_ml_kem = findings.iter().any(|f| f.algorithm == "ML-KEM");
    if !has_ml_kem {
        return;
    }
    for finding in findings.iter_mut() {
        if matches!(finding.algorithm, "X25519" | "ECDH") && finding.severity > Severity::Low {
            finding.severity = Severity::Low;
            finding.guidance = format!(
                "{} ML-KEM also appears in this file, so this may already be a hybrid \
                 exchange — verify both shares are actually combined.",
                finding.guidance
            );
        }
    }
}

/// Node kinds whose text can name an algorithm: identifiers of every
/// flavour across the grammars, plus string-literal contents (so
/// `createHash("sha1")` and `Cipher.getInstance("DES")` are caught).
/// String *container* kinds are excluded where a content child exists, to
/// avoid double-reporting; Go's string literals are leaves, so they are
/// included and cleaned of quotes.
fn is_inspectable(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "package_identifier"
            | "string_content"
            | "string_fragment"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "string_literal_content"
            | "verbatim_string_literal"
            | "system_lib_string"
            | "simple_identifier"
    )
}

/// Strip surrounding quotes/backticks from a string-literal token.
fn clean_token(text: &str) -> &str {
    let text = text.trim();
    for quote in ['"', '\'', '`'] {
        if text.len() >= 2 && text.starts_with(quote) && text.ends_with(quote) {
            return &text[1..text.len() - 1];
        }
    }
    text
}

fn snippet(lines: &[&str], row: usize) -> String {
    let line = lines.get(row).map(|l| l.trim()).unwrap_or_default();
    if line.chars().count() > 160 {
        let truncated: String = line.chars().take(157).collect();
        format!("{truncated}...")
    } else {
        line.to_owned()
    }
}

fn display_path(root: &Path, path: &Path) -> String {
    let relative = if root.is_file() {
        path.file_name().map(Path::new).unwrap_or(path)
    } else {
        path.strip_prefix(root).unwrap_or(path)
    };
    // SARIF/CBOM consumers expect forward slashes on every platform.
    relative.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_detection() {
        assert!(is_test_file("crypto_test.go"));
        assert!(is_test_file("test_crypto.py"));
        assert!(is_test_file("crypto.test.ts"));
        assert!(!is_test_file("crypto.rs"));
        assert!(!is_test_file("latest.py"));
    }

    #[test]
    fn language_detection() {
        assert_eq!(
            SourceLanguage::from_path(Path::new("a.tsx")),
            Some(SourceLanguage::TypeScript)
        );
        assert_eq!(SourceLanguage::from_path(Path::new("a.md")), None);
        assert_eq!(
            SourceLanguage::from_path(Path::new("Crypto.java")),
            Some(SourceLanguage::Java)
        );
        assert_eq!(
            SourceLanguage::from_path(Path::new("Crypto.cs")),
            Some(SourceLanguage::CSharp)
        );
    }

    #[test]
    fn exclude_patterns_match() {
        assert!(is_excluded("src/legacy/crypto.rs", &["legacy".into()]));
        assert!(is_excluded("src/a.gen.rs", &["*.gen.rs".into()]));
        assert!(is_excluded("vendor/x.py", &["vendor/".into()]));
        assert!(!is_excluded("src/crypto.rs", &["legacy".into()]));
        assert!(glob_match("src/*/crypto.??", "src/a/crypto.rs"));
        assert!(!glob_match("*.py", "src/crypto.rs"));
    }

    #[test]
    fn parameter_extraction() {
        let (param, extra) = extract_parameter("RSA", "rsa", "key_size=1024");
        assert_eq!(param.as_deref(), Some("RSA-1024"));
        assert!(extra.is_some());
        let (param, extra) = extract_parameter("RSA", "rsa", "key_size=4096");
        assert_eq!(param.as_deref(), Some("RSA-4096"));
        assert!(extra.is_none());
        let (param, extra) = extract_parameter("ML-KEM", "ML-KEM-512", "");
        assert_eq!(param.as_deref(), Some("ML-KEM-512"));
        assert!(extra.is_some());
        assert_eq!(extract_parameter("MD5", "md5", "md5(data)").0, None);
    }

    #[test]
    fn clean_token_strips_quotes() {
        assert_eq!(clean_token("\"sha1\""), "sha1");
        assert_eq!(clean_token("`DES`"), "DES");
        assert_eq!(clean_token("identifier"), "identifier");
    }
}
