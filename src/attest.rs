//! Attested CBOM via hash commitment (Merkle root).
//!
//! Honest scope: this is a *commitment attestation*, not a
//! zero-knowledge proof. It gives tamper-evidence (any change to a
//! scanned file or finding changes the root) and source privacy (the
//! attestation contains hashes and counts, never source contents),
//! but it does not prove the scan was run correctly by a third party
//! who cannot rescan — that needs a zkVM (RISC Zero / SP1) proof,
//! which is roadmap, not implemented here. Verification is by
//! rescanning and recomputing the root, or by checking a Merkle
//! inclusion proof for one file leaf against a published root.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scanner::{Finding, ScanResult};

#[derive(Debug, Clone, Serialize)]
pub struct Attestation {
    pub schema: &'static str,
    pub tool: &'static str,
    pub tool_version: &'static str,
    /// Unix seconds when the attestation was created.
    pub timestamp_unix: u64,
    /// `git rev-parse HEAD` of the scan root, when available.
    pub commit_sha: Option<String>,
    pub policy: String,
    /// Hex SHA-256 Merkle root over per-file leaves.
    pub merkle_root: String,
    pub leaves: usize,
    pub files_scanned: usize,
    pub findings_total: usize,
    pub quantum_vulnerable: usize,
    pub weak: usize,
    /// Per-file leaf hashes (hex), keyed by relative path. Hashes
    /// only — no source contents leave the machine in this file.
    pub leaf_hashes: BTreeMap<String, String>,
    pub note: &'static str,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Leaf = SHA256(path || 0x00 || content_sha256 || 0x00 || findings)
/// where findings is a canonical `rule@line;...` list for that file.
pub fn leaf_hash(path: &str, content: &[u8], findings: &[&Finding]) -> String {
    let mut canonical = String::new();
    let mut sorted: Vec<&&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| (f.line, f.rule_id));
    for f in sorted {
        canonical.push_str(&format!("{}@{}:{};", f.rule_id, f.line, f.algorithm));
    }
    let mut h = Sha256::new();
    h.update(path.as_bytes());
    h.update([0u8]);
    h.update(sha256_hex(content).as_bytes());
    h.update([0u8]);
    h.update(canonical.as_bytes());
    hex(&h.finalize())
}

/// Merkle root over hex leaf hashes (sorted by caller). Odd level
/// duplicates the last node (documented, deterministic).
pub fn merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"pqc-ast:empty");
    }
    let mut level: Vec<Vec<u8>> = leaves.iter().map(|l| unhex(l)).collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            let mut h = Sha256::new();
            h.update(left);
            h.update(right);
            next.push(h.finalize().to_vec());
        }
        level = next;
    }
    hex(&level[0])
}

/// Inclusion proof: sibling hashes from leaf level to root, each with
/// a flag whether the sibling is on the left.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf: String,
    pub siblings: Vec<(String, bool)>, // (hash, sibling_is_left)
    pub root: String,
}

pub fn inclusion_proof(leaves: &[String], index: usize) -> Option<InclusionProof> {
    if index >= leaves.len() {
        return None;
    }
    let root = merkle_root(leaves);
    let mut level: Vec<Vec<u8>> = leaves.iter().map(|l| unhex(l)).collect();
    let mut idx = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        if sibling_idx < level.len() {
            siblings.push((hex(&level[sibling_idx]), idx % 2 == 1));
        } else {
            // Odd tail duplicates itself.
            siblings.push((hex(&level[idx]), false));
        }
        let mut next = Vec::new();
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            let mut h = Sha256::new();
            h.update(left);
            h.update(right);
            next.push(h.finalize().to_vec());
        }
        level = next;
        idx /= 2;
    }
    Some(InclusionProof {
        leaf: leaves[index].clone(),
        siblings,
        root,
    })
}

pub fn verify_inclusion(proof: &InclusionProof) -> bool {
    let mut current = unhex(&proof.leaf);
    for (sibling, sibling_is_left) in &proof.siblings {
        let sib = unhex(sibling);
        let mut h = Sha256::new();
        if *sibling_is_left {
            h.update(&sib);
            h.update(&current);
        } else {
            h.update(&current);
            h.update(&sib);
        }
        current = h.finalize().to_vec();
    }
    hex(&current) == proof.root
}

fn git_head(root: &Path) -> Option<String> {
    let dir = if root.is_file() {
        root.parent()?.to_path_buf()
    } else {
        root.to_path_buf()
    };
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
}

/// Build leaf hashes for every scanned file from a scan result.
/// File contents are read from `root` (relative paths in findings /
/// scanned_files are resolved against it).
pub fn build_leaves(root: &Path, result: &ScanResult) -> BTreeMap<String, String> {
    let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &result.findings {
        by_file.entry(f.file.as_str()).or_default().push(f);
    }
    let mut leaves = BTreeMap::new();
    for rel in &result.scanned_files {
        let full = if root.is_file() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let content = std::fs::read(&full).unwrap_or_default();
        let empty: Vec<&Finding> = Vec::new();
        let findings = by_file.get(rel.as_str()).unwrap_or(&empty);
        leaves.insert(rel.clone(), leaf_hash(rel, &content, findings));
    }
    leaves
}

pub fn attest(root: &Path, result: &ScanResult, policy: &str) -> Attestation {
    let leaf_hashes = build_leaves(root, result);
    let leaves: Vec<String> = leaf_hashes.values().cloned().collect();
    Attestation {
        schema: "pqc-ast/attestation-v1",
        tool: "pqc-ast",
        tool_version: env!("CARGO_PKG_VERSION"),
        timestamp_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        commit_sha: git_head(root),
        policy: policy.to_owned(),
        merkle_root: merkle_root(&leaves),
        leaves: leaves.len(),
        files_scanned: result.files_scanned,
        findings_total: result.summary.total,
        quantum_vulnerable: result.summary.quantum_vulnerable,
        weak: result.summary.weak,
        leaf_hashes,
        note: "Hash-commitment attestation (Merkle root). Tamper-evident and source-private, \
               but NOT a zero-knowledge proof; zkVM attestation is roadmap.",
    }
}

/// Verify an attestation against a fresh scan result: recompute the
/// root and compare. Returns Ok(true) on match.
pub fn verify(root: &Path, result: &ScanResult, att: &Attestation) -> bool {
    let leaf_hashes = build_leaves(root, result);
    let leaves: Vec<String> = leaf_hashes.values().cloned().collect();
    merkle_root(&leaves) == att.merkle_root && leaf_hashes.len() == att.leaves
}

pub fn write_attestation(att: &Attestation, out: &Path) -> Result<()> {
    let json = serde_json::to_string_pretty(att)?;
    std::fs::write(out, json)
        .with_context(|| format!("failed to write attestation to {}", out.display()))
}

pub fn read_attestation(path: &Path) -> Result<Attestation> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read attestation {}", path.display()))?;
    // Deserialize into an owned mirror (static fields deserialize fine
    // only for &'static str via leaking; use Value -> manual build).
    let v: serde_json::Value = serde_json::from_str(&text)?;
    let leaf_hashes: BTreeMap<String, String> = v
        .get("leaf_hashes")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or_default();
    Ok(Attestation {
        schema: "pqc-ast/attestation-v1",
        tool: "pqc-ast",
        tool_version: env!("CARGO_PKG_VERSION"),
        timestamp_unix: v
            .get("timestamp_unix")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        commit_sha: v
            .get("commit_sha")
            .and_then(|x| x.as_str())
            .map(str::to_owned),
        policy: v
            .get("policy")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_owned(),
        merkle_root: v
            .get("merkle_root")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_owned(),
        leaves: v.get("leaves").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        files_scanned: v.get("files_scanned").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        findings_total: v
            .get("findings_total")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize,
        quantum_vulnerable: v
            .get("quantum_vulnerable")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize,
        weak: v.get("weak").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
        leaf_hashes,
        note: "Hash-commitment attestation (Merkle root).",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_and_inclusion_proof() {
        let leaves: Vec<String> = (0..5)
            .map(|i| sha256_hex(format!("leaf{i}").as_bytes()))
            .collect();
        let root = merkle_root(&leaves);
        for i in 0..leaves.len() {
            let proof = inclusion_proof(&leaves, i).unwrap();
            assert_eq!(proof.root, root);
            assert!(verify_inclusion(&proof), "leaf {i}");
            // Tampered sibling must fail.
            let mut bad = proof.clone();
            if let Some(first) = bad.siblings.first_mut() {
                first.0 = sha256_hex(b"tampered");
            }
            assert!(!verify_inclusion(&bad));
        }
        assert!(inclusion_proof(&leaves, 99).is_none());
        // Single leaf root is the leaf itself.
        assert_eq!(merkle_root(&leaves[..1]), leaves[0]);
    }

    #[test]
    fn leaf_hash_changes_with_content() {
        let a = leaf_hash("a.rs", b"let x = rsa();", &[]);
        let b = leaf_hash("a.rs", b"let x = mlkem();", &[]);
        assert_ne!(a, b);
        assert_eq!(a, leaf_hash("a.rs", b"let x = rsa();", &[]));
    }
}
