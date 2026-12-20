//! `--diff <ref>` PR diff-only mode.
//!
//! Runs `git diff --unified=0 <ref>` in the repository containing the
//! scan root and keeps only findings whose line was added or modified
//! relative to that ref, so a legacy codebase can gate PRs on *new*
//! quantum-vulnerable crypto without first fixing 5,000 old findings
//! (the baseline file covers the old ones). Untracked files count as
//! entirely added. Deleted lines and unchanged context never produce
//! findings.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::scanner::{summarize, ScanResult};

/// Added/modified line numbers per file, keyed by path relative to the
/// scan root (forward slashes, matching `Finding::file`).
pub type AddedLines = HashMap<String, HashSet<usize>>;

fn git(dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| format!("failed to run git in {}", dir.display()))
}

/// Compute added lines for `scan_root` relative to `git_ref`.
pub fn added_lines(scan_root: &Path, git_ref: &str) -> Result<AddedLines> {
    let start = if scan_root.is_file() {
        scan_root.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        scan_root.to_path_buf()
    };
    let start = fs::canonicalize(&start)
        .with_context(|| format!("scan path does not exist: {}", scan_root.display()))?;

    let top = git(&start, &["rev-parse", "--show-toplevel"])?;
    if !top.status.success() {
        bail!(
            "--diff requires a git repository, but {} is not inside one",
            scan_root.display()
        );
    }
    let repo_root = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
    let repo_root = fs::canonicalize(&repo_root).unwrap_or(repo_root);

    let verify = git(
        &repo_root,
        &["rev-parse", "--verify", &format!("{git_ref}^{{commit}}")],
    )?;
    if !verify.status.success() {
        bail!(
            "--diff ref '{git_ref}' not found in {} (fetch it first, e.g. `git fetch origin`)",
            repo_root.display()
        );
    }

    // Prefix that turns repo-relative paths into scan-root-relative ones.
    let prefix = start
        .strip_prefix(&repo_root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let relativize = |repo_path: &str| -> Option<String> {
        if prefix.is_empty() {
            Some(repo_path.to_owned())
        } else {
            repo_path
                .strip_prefix(&format!("{prefix}/"))
                .map(str::to_owned)
        }
    };

    let diff = git(
        &repo_root,
        &[
            "diff",
            "--unified=0",
            "--no-color",
            "--no-renames",
            git_ref,
            "--",
        ],
    )?;
    if !diff.status.success() {
        bail!(
            "git diff {git_ref} failed: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        );
    }
    let mut added: AddedLines = HashMap::new();
    for (repo_path, lines) in parse_unified_diff(&String::from_utf8_lossy(&diff.stdout)) {
        if let Some(relative) = relativize(&repo_path) {
            added.entry(relative).or_default().extend(lines);
        }
    }

    // Untracked files are entirely new: every line counts as added.
    let untracked = git(
        &repo_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?;
    if untracked.status.success() {
        for repo_path in String::from_utf8_lossy(&untracked.stdout).split('\0') {
            if repo_path.is_empty() {
                continue;
            }
            let Some(relative) = relativize(repo_path) else {
                continue;
            };
            if let Ok(text) = fs::read_to_string(repo_root.join(repo_path)) {
                let count = text.lines().count().max(1);
                added.entry(relative).or_default().extend(1..=count);
            }
        }
    }
    Ok(added)
}

/// Parse `git diff --unified=0` output into added line numbers per file
/// (paths as written after `+++ b/`).
pub fn parse_unified_diff(diff: &str) -> AddedLines {
    let mut added: AddedLines = HashMap::new();
    let mut current_file: Option<String> = None;
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("+++ ") {
            let path = path.trim().trim_matches('"');
            current_file = if path == "/dev/null" {
                None
            } else {
                Some(path.strip_prefix("b/").unwrap_or(path).to_owned())
            };
        } else if line.starts_with("@@ ") {
            // @@ -old[,count] +new[,count] @@
            let Some(file) = &current_file else { continue };
            let Some(plus) = line.split_whitespace().nth(2) else {
                continue;
            };
            let Some(range) = plus.strip_prefix('+') else {
                continue;
            };
            let mut parts = range.split(',');
            let Ok(start) = parts.next().unwrap_or("0").parse::<usize>() else {
                continue;
            };
            let count: usize = parts.next().and_then(|c| c.parse().ok()).unwrap_or(1);
            if count > 0 && start > 0 {
                added
                    .entry(file.clone())
                    .or_default()
                    .extend(start..start + count);
            }
        }
    }
    added
}

/// Drop findings not on an added/modified line; recompute the summary.
/// Returns how many findings were filtered out.
pub fn apply_diff(result: &mut ScanResult, added: &AddedLines) -> usize {
    let before = result.findings.len();
    result.findings.retain(|finding| {
        added
            .get(&finding.file)
            .is_some_and(|lines| lines.contains(&finding.line))
    });
    result.summary = summarize(&result.findings);
    before - result.findings.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_added_lines() {
        let diff = "\
diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -2,0 +3,2 @@ import hashlib
+hashlib.md5(b'x')
+hashlib.sha1(b'y')
@@ -10 +12 @@ def f():
-old
+new
diff --git a/gone.py b/gone.py
--- a/gone.py
+++ /dev/null
@@ -1,3 +0,0 @@
-a
-b
-c
";
        let added = parse_unified_diff(diff);
        assert_eq!(added["src/app.py"], HashSet::from([3, 4, 12]));
        assert!(!added.contains_key("gone.py"));
    }

    #[test]
    fn empty_diff_is_empty() {
        assert!(parse_unified_diff("").is_empty());
    }
}
