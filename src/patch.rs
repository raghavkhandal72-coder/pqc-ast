//! `--fix-patch <out.patch>`: auto-fix unified diff generation.
//!
//! Only *mechanically safe* replacements are patched: exact, well-known
//! call shapes where swapping the algorithm token preserves the call
//! signature (hash constructor/name swaps). Everything else — RSA, ECDH,
//! ECDSA, DES, ECB, key-size bumps, anything needing new imports, key
//! management, or peer negotiation — is guidance-only (`--suggest-fix`)
//! and is counted, never guessed into a patch.
//!
//! Auto-fixable today (weak hash → SHA-256, same call shape):
//! - Python: `hashlib.md5(` / `hashlib.sha1(` → `hashlib.sha256(`
//! - JS/TS: `createHash("md5"|"sha1")` → `createHash("sha256")`
//! - Go: `md5.New()` / `sha1.New()` → `sha256.New()` (import fix is
//!   still on you: `crypto/md5` → `crypto/sha256`)
//! - Java: `MessageDigest.getInstance("MD5"|"SHA-1"|"SHA1")` → `"SHA-256"`
//! - C/C++: `EVP_md5()` / `EVP_sha1()` → `EVP_sha256()`
//! - Swift: `Insecure.MD5` / `Insecure.SHA1` → `SHA256` (CryptoKit)
//! - C#: `MD5.Create()` / `SHA1.Create()` → `SHA256.Create()`
//!
//! Note: digest *length* changes (16/20 → 32 bytes). Code that hard-codes
//! digest size, stores/compares old digests, or uses the hash as a
//! non-crypto checksum must be reviewed — the patch header says so.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use crate::scanner::Finding;

/// Exact substring replacements per language. Each preserves call shape.
fn replacements(language: &str) -> &'static [(&'static str, &'static str)] {
    match language {
        "python" => &[
            ("hashlib.md5(", "hashlib.sha256("),
            ("hashlib.sha1(", "hashlib.sha256("),
        ],
        "javascript" | "typescript" => &[
            ("createHash(\"md5\")", "createHash(\"sha256\")"),
            ("createHash('md5')", "createHash('sha256')"),
            ("createHash(\"sha1\")", "createHash(\"sha256\")"),
            ("createHash('sha1')", "createHash('sha256')"),
        ],
        "go" => &[
            ("md5.New()", "sha256.New()"),
            ("sha1.New()", "sha256.New()"),
        ],
        "java" => &[
            ("getInstance(\"MD5\")", "getInstance(\"SHA-256\")"),
            ("getInstance(\"SHA-1\")", "getInstance(\"SHA-256\")"),
            ("getInstance(\"SHA1\")", "getInstance(\"SHA-256\")"),
        ],
        "c" | "cpp" => &[
            ("EVP_md5()", "EVP_sha256()"),
            ("EVP_sha1()", "EVP_sha256()"),
        ],
        "swift" => &[("Insecure.MD5", "SHA256"), ("Insecure.SHA1", "SHA256")],
        "csharp" => &[
            ("MD5.Create()", "SHA256.Create()"),
            ("SHA1.Create()", "SHA256.Create()"),
        ],
        _ => &[],
    }
}

/// Whether a finding's line has a mechanically safe replacement.
fn is_auto_fixable(language: &str, line: &str) -> bool {
    replacements(language)
        .iter()
        .any(|(from, _)| line.contains(from))
}

fn fix_line(language: &str, line: &str) -> Option<String> {
    let mut out = line.to_owned();
    let mut changed = false;
    for (from, to) in replacements(language) {
        if out.contains(from) {
            out = out.replace(from, to);
            changed = true;
        }
    }
    changed.then_some(out)
}

pub struct PatchOutcome {
    pub patch: String,
    pub fixed: usize,
    pub guidance_only: usize,
}

/// Build a unified diff (git-style `a/` `b/` headers, 3 context lines)
/// for auto-fixable findings under `root`. Paths in the patch are
/// root-relative, matching `finding.file`.
pub fn generate_patch(root: &Path, findings: &[Finding]) -> Result<PatchOutcome> {
    // file -> line number (1-based) -> fixed line
    let mut edits: BTreeMap<String, BTreeMap<usize, String>> = BTreeMap::new();
    let mut fixed = 0usize;
    let mut guidance_only = 0usize;
    let mut file_cache: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for finding in findings {
        if !matches!(
            finding.classification,
            crate::rules::Classification::Weak | crate::rules::Classification::QuantumVulnerable
        ) {
            continue;
        }
        let lines = match file_cache.get(&finding.file) {
            Some(lines) => lines.clone(),
            None => {
                let path = if root.is_file() {
                    root.to_path_buf()
                } else {
                    root.join(&finding.file)
                };
                let text = fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                let lines: Vec<String> = text.lines().map(str::to_owned).collect();
                file_cache.insert(finding.file.clone(), lines.clone());
                lines
            }
        };
        let Some(original) = lines.get(finding.line.saturating_sub(1)) else {
            guidance_only += 1;
            continue;
        };
        match is_auto_fixable(finding.language, original)
            .then(|| fix_line(finding.language, original))
            .flatten()
        {
            Some(fixed_line) => {
                let entry = edits.entry(finding.file.clone()).or_default();
                if entry.insert(finding.line, fixed_line).is_none() {
                    fixed += 1;
                }
            }
            None => guidance_only += 1,
        }
    }

    let mut patch = String::new();
    patch.push_str(
        "# pqc-ast --fix-patch: mechanically safe weak-hash -> SHA-256 swaps only.\n\
         # Digest length changes (16/20 -> 32 bytes): review stored/compared digests,\n\
         # hard-coded sizes, and imports (e.g. Go crypto/md5 -> crypto/sha256).\n\
         # All other findings are guidance-only; see --suggest-fix.\n",
    );
    for (file, line_edits) in &edits {
        let lines = &file_cache[file];
        patch.push_str(&format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n"
        ));
        // Group edits into hunks with 3 context lines.
        let edit_lines: Vec<usize> = line_edits.keys().copied().collect();
        let mut hunks: Vec<(usize, usize)> = Vec::new(); // (start, end) 1-based inclusive
        for &ln in &edit_lines {
            let start = ln.saturating_sub(3).max(1);
            let end = (ln + 3).min(lines.len());
            if let Some(last) = hunks.last_mut() {
                if start <= last.1 + 1 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            hunks.push((start, end));
        }
        for (start, end) in hunks {
            let count = end - start + 1;
            patch.push_str(&format!("@@ -{start},{count} +{start},{count} @@\n"));
            for ln in start..=end {
                if let Some(fixed_line) = line_edits.get(&ln) {
                    patch.push_str(&format!("-{}\n+{}\n", lines[ln - 1], fixed_line));
                } else {
                    patch.push_str(&format!(" {}\n", lines[ln - 1]));
                }
            }
        }
    }
    Ok(PatchOutcome {
        patch,
        fixed,
        guidance_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_safe_shapes_are_fixable() {
        assert!(is_auto_fixable("python", "h = hashlib.md5(data)"));
        assert!(is_auto_fixable("go", "h := md5.New()"));
        assert!(is_auto_fixable(
            "java",
            "MessageDigest.getInstance(\"SHA-1\")"
        ));
        // Guidance-only: no guessed replacements.
        assert!(!is_auto_fixable(
            "python",
            "key = rsa.generate_private_key()"
        ));
        assert!(!is_auto_fixable("go", "block, _ := des.NewCipher(key)"));
        assert!(!is_auto_fixable("rust", "let d = Md5::digest(data);"));
        assert!(!is_auto_fixable("python", "hashlib.new('md5')"));
    }

    #[test]
    fn fix_line_swaps_all_occurrences() {
        assert_eq!(
            fix_line("python", "a=hashlib.md5(x); b=hashlib.sha1(y)").unwrap(),
            "a=hashlib.sha256(x); b=hashlib.sha256(y)"
        );
        assert!(fix_line("python", "hashlib.sha256(x)").is_none());
    }
}
