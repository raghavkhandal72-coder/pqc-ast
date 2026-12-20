# Changelog

All notable changes to `pqc-ast` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--diff <ref>` PR diff-only mode: only findings on added/modified
  lines vs the ref (untracked files count as new); composes with
  `--fail-on`, all formats, and baselines.
- `--suggest-fix`: language-specific hybrid-PQC migration snippets per
  finding (text/JSON `suggested_fix`/Markdown/SARIF), labelled as
  guidance, not drop-in code.
- `.pre-commit-hooks.yaml` hook definition.
- `scripts/benchmark.sh` real-world corpus benchmark + measured README
  table (requests/gin/tokio); Threat Model & Non-Goals README section.

- Java and C# grammars (7 languages total) with vulnerable/clean fixtures.
- 7 new rules (30 total): EC NIST curves, X448, ECB mode, MD4, Blowfish,
  Argon2, BLAKE3.
- Parameter extraction: RSA modulus, ML-KEM parameter set, and EC curve
  names from the finding's line (`RSA-1024` gets an urgent note).
- Baseline files: `--write-baseline` / `--baseline` with line-independent
  fingerprints, so CI fails only on new findings.
- `--exclude` patterns (repeatable, glob or substring) and `.pqcignore`.
- Markdown report format (`--format markdown`) for PR comments/audits.
- Summary statistics: by severity/language, files with findings,
  quantum-readiness percentage, severity-weighted migration-priority
  ranking. `-o` short flag for `--output`.
- Repository polish: release/scorecard/CodeQL workflows, architecture docs,
  examples, logo, `CITATION.cff`, and community health files.

## [0.1.0] - 2026-12-19

Initial release.

### Added

- Tree-sitter AST scanning for Rust, Python, JavaScript, TypeScript/TSX, and Go — comments and unrelated identifiers never match (segment-aware matching, e.g. `description` is not DES).
- 23 rules covering quantum-vulnerable crypto (RSA, ECDSA, ECDH, X25519, DSA, Diffie-Hellman, …) and weak crypto (MD5, SHA-1, DES, RC4, ECB, …), each with migration guidance.
- Hybrid-aware severity: X25519 findings are downgraded when ML-KEM appears in the same file.
- Four output formats: human text, JSON, SARIF 2.1.0 (GitHub Code Scanning), and CycloneDX 1.6 CBOM for crypto inventory.
- `pqc-ast scan [PATH] [--format …] [--output FILE] [--fail-on vulnerable|weak|never] [--include-tests]` with CI-friendly exit codes.
- Vulnerable + clean fixtures for every supported language; CI on Linux/macOS/Windows with fmt + clippy gates.

[Unreleased]: https://github.com/raghavkhandal72-coder/pqc-ast/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/raghavkhandal72-coder/pqc-ast/releases/tag/v0.1.0
