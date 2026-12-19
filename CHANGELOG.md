# Changelog

All notable changes to `pqc-ast` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
