//! Filesystem walking and tree-sitter AST scanning.
//!
//! Every supported file is parsed with its real grammar; identifier,
//! property, type, and string-literal nodes are matched against the rule
//! table. Comments are never inspected, so mentioning RSA in a comment is
//! not a finding — but this is identifier matching, not dataflow analysis
//! (see the README's limitations section).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use tree_sitter::{Language, Node, Parser};

use crate::rules::{self, Classification, Rule, Severity};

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
}

impl SourceLanguage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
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
    #[serde(skip)]
    pub rule: &'static Rule,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub total: usize,
    pub quantum_vulnerable: usize,
    pub weak: usize,
    pub post_quantum: usize,
    pub strong: usize,
    pub by_algorithm: BTreeMap<&'static str, usize>,
}

#[derive(Debug)]
pub struct ScanResult {
    pub root: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<Finding>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub include_tests: bool,
}

/// Scan a file or directory tree.
pub fn scan(root: &Path, options: ScanOptions) -> Result<ScanResult> {
    if !root.exists() {
        bail!("path does not exist: {}", root.display());
    }

    let mut files = Vec::new();
    if root.is_file() {
        // An explicitly named file is always scanned, even under tests/.
        if SourceLanguage::from_path(root).is_some() {
            files.push(root.to_path_buf());
        }
    } else {
        collect_files(root, options.include_tests, &mut files)?;
    }
    files.sort();

    let mut parser = Parser::new();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;

    for file in &files {
        match scan_file(&mut parser, root, file) {
            Ok(Some(mut file_findings)) => {
                files_scanned += 1;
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

    let mut summary = Summary {
        total: findings.len(),
        ..Summary::default()
    };
    for finding in &findings {
        match finding.classification {
            Classification::QuantumVulnerable => summary.quantum_vulnerable += 1,
            Classification::Weak => summary.weak += 1,
            Classification::PostQuantum => summary.post_quantum += 1,
            Classification::Strong => summary.strong += 1,
        }
        *summary.by_algorithm.entry(finding.algorithm).or_default() += 1;
    }

    Ok(ScanResult {
        root: root.display().to_string(),
        files_scanned,
        files_skipped,
        findings,
        summary,
    })
}

fn collect_files(dir: &Path, include_tests: bool, out: &mut Vec<PathBuf>) -> Result<()> {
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
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_str())
                || name.starts_with('.')
                || (!include_tests && TEST_DIRS.contains(&name.as_str()))
            {
                continue;
            }
            collect_files(&path, include_tests, out)?;
        } else if file_type.is_file()
            && SourceLanguage::from_path(&path).is_some()
            && (include_tests || !is_test_file(&name))
        {
            out.push(path);
        }
    }
    Ok(())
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
fn scan_file(parser: &mut Parser, root: &Path, path: &Path) -> Result<Option<Vec<Finding>>> {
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

    let language = SourceLanguage::from_path(path).expect("filtered by extension");
    parser
        .set_language(&language.grammar(path))
        .context("failed to load tree-sitter grammar")?;
    let Some(tree) = parser.parse(&source, None) else {
        return Ok(None);
    };

    let display_path = display_path(root, path);
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();

    // Iterative preorder walk (source order) without recursion limits.
    let mut stack: Vec<Node> = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if is_inspectable(node.kind()) {
            if let Ok(text) = node.utf8_text(source.as_bytes()) {
                let token = clean_token(text);
                if let Some(rule) = rules::match_token(token) {
                    let start = node.start_position();
                    let line = start.row + 1;
                    // One finding per rule per line: `rsa.RsaKeyPair`
                    // on one line is one RSA usage, not two.
                    if seen.insert((line, rule.id)) {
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
                            snippet: snippet(&lines, start.row),
                            guidance: rule.guidance.to_owned(),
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

    downgrade_hybrid_classical(&mut findings);
    Ok(Some(findings))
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
/// flavour across the five grammars, plus string-literal contents (so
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
    }

    #[test]
    fn clean_token_strips_quotes() {
        assert_eq!(clean_token("\"sha1\""), "sha1");
        assert_eq!(clean_token("`DES`"), "DES");
        assert_eq!(clean_token("identifier"), "identifier");
    }
}
