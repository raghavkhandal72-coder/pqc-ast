# Changelog

All notable changes to `pqc-ast` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added — Quantum Doomsday Clock
- `pqc-ast doom [PATH] [--format text|json] [--badge badge.svg]`:
  heuristic years-until-risk window per finding category (already
  at risk now / key establishment ~4–10y / signatures ~6–12y /
  margin ~10–20y), the earliest-breaking file, and a self-contained
  SVG README badge (`crypto risk: ~4-10y (estimate)`, coloured by
  risk, all scanned text escaped). Ranges are a planning estimate
  anchored in NIST PQC transition guidance (IR 8547 draft) — not a
  prediction, and no exact doomsday date is claimed.

### Added — phased migration plan
- `pqc-ast migrate-plan [PATH] [--format text|json|markdown]
  [--output FILE]`: scans, then groups quantum-vulnerable/weak
  findings into a phased roadmap — Phase 1 critical/key exchange
  (ML-KEM/hybrid), Phase 2 signatures (ML-DSA/SLH-DSA), Phase 3
  hashes/symmetric/hygiene — with per-phase finding counts, files
  touched, target algorithms derived from rule guidance, and a
  heuristic effort estimate in engineer-days (labelled an estimate,
  not a quote). Post-quantum/strong findings count as already-ok.

### Added — self-contained HTML report
- `pqc-ast scan --format html [--output report.html]`: one-file HTML
  report with inline CSS (no external assets/scripts), severity
  cards, summary counts matching the JSON summary, migration
  priority, and a findings table (file:line, rule, algorithm,
  severity, snippet, migration hint). All scanned source text is
  HTML-escaped, so a report can never execute the code it scanned.
  Exit codes and `--bell`/`--notify-webhook` behaviour unchanged.

### Added — opt-in alerts + friendly summary
- `pqc-ast scan --bell`: rings the terminal bell on stderr when
  critical-severity findings appear or the scan errors.
- `--notify-webhook <URL>`: POSTs a counts-only JSON alert (never
  source snippets) on the same triggers; `http://` direct,
  `https://` via `curl` when present, clear stderr warning otherwise.
  Alert failures never change the exit code; JSON/SARIF/CBOM stdout
  is never polluted. Text reports end with a friendly next-step /
  thank-you line.

### Added — Kotlin support + GitHub Action
- Kotlin (`.kt`/`.kts`, tree-sitter-kotlin-ng grammar): 11th language.
  JCA string algorithms detected (MessageDigest MD5/SHA-1, Cipher
  DES/RC4, KeyPairGenerator RSA/EC) plus new rule PQC115 for
  deterministic `SecureRandom.setSeed`. Clean Kotlin control
  (SHA-256, AES-GCM, unseeded SecureRandom) produces no weak findings.
- Root `action.yml` composite GitHub Action: downloads the release
  binary, verifies SHA-256 against `SHA256SUMS`, runs a SARIF scan;
  example workflow with `codeql-action/upload-sarif` in
  `docs/GITHUB_ACTIONS.md` (not on Marketplace yet).

### Added — auto-fix patch mode
- `pqc-ast scan --fix-patch <out.patch>`: unified diff of mechanically
  safe weak-hash → SHA-256 swaps only (exact known call shapes across
  Python/JS/TS/Go/Java/C/C++/Swift/C#); all other findings are
  guidance-only and counted, never guessed. Verified end-to-end:
  fixture patch passes `git apply --check`, applies, and rescan shows
  MD5/SHA-1 findings gone while RSA remains. Digest-length change is
  called out in the patch header.

### Changed — pre-commit hook
- `.pre-commit-hooks.yaml`: `entry`/`args` split (`pqc-ast scan` +
  `[., --fail-on, vulnerable]`) so consumer `args:` overrides work
  cleanly; dropped `always_run` so the `files:` filter actually
  gates runs; filter now covers all 10 languages (added C/C++ and
  Swift extensions). Verified with real `pre-commit try-repo`:
  RSA fixture fails (exit 1), clean fixture passes.

### Added — interactive TUI
- `pqc-ast tui [PATH] [--include-tests]`: Codex-style dark 2-pane
  ratatui/crossterm UI — findings list + red/green vulnerable-vs-
  migration diff (left), severity table + rule metadata + migration
  steps/priority (right), `↑/↓ navigate · / filter · Tab switch pane
  · q quit` shortcut bar, `/` filter mode, `j`/`k`, `g`/`G`.
  Terminal restored on exit/panic; non-TTY exits 2 with a clear
  error. 5 headless tests (state + TestBackend render); 79 tests
  default, 84 with `--features z3,zk`.

### Added (round 5) — v0.5.0
- Real Z3 prover backend (`--features z3`, `--solver auto|z3|dpll`):
  libz3 via the `z3` crate (verified 5.5.0), same two properties
  plus a bit-vector AEAD nonce-counter-wrap property with concrete
  counterexample values. DPLL remains the no-feature fallback.
- Real Groth16 ZK attested CBOM (`--features zk`, `--zk-attest` /
  `--zk-verify`): arkworks BN254 + MiMC Merkle circuit, 128-byte
  proof, tamper fails. Not a zkVM (RISC Zero/SP1 toolchain installs
  attempted, blocked by sandbox TLS — documented in DESIGN.md);
  local trusted setup, ceremony needed for production.
- Inter-procedural LLVM IR taint: summary fixpoint (param→sink,
  param→return), caller secret into helper division flagged with
  cross-function path; clang-generated `interproc.ll` fixture.
- `ebpf/loader.c` raw-syscall loader + genuine load attempt:
  BPF_MAP_CREATE/BPF_PROG_LOAD EPERM, perf_event_open EACCES under
  sandbox seccomp (exact errnos in DESIGN.md/ebpf README).
- 74 tests default; 79 with `--features z3,zk`.

### Added (round 4) — v0.4.0
- Swift grammar (10 languages): CryptoKit/CommonCrypto/
  Security.framework classical names via the rule table.
- LLVM IR secret-taint analysis (`.ll` scan dispatch + `--llvm-ir`,
  `--secret-pattern`): KyberSlash-class secret division (PQC401),
  secret branch (PQC402), secret-indexed memory (PQC403), secret
  select (PQC404), with taint paths. Intra-procedural, name-based
  sources; verified on a real clang-generated fixture.
- `--prove`: built-in DPLL SAT constraint prover (not Z3) over
  extracted boolean facts; proves/refutes no-silent-downgrade and
  nonce-never-reused with counterexamples + evidence lines.
- `--attest-cbom` / `--verify-attestation` / `--inclusion-proof`:
  SHA-256 Merkle hash-commitment attested CBOM (tamper-evident,
  source-private; explicitly not zero-knowledge).
- `ebpf/tls_uprobe.c` OpenSSL uprobe tracer (compile-verified with
  clang -target bpf; not loaded by pqc-ast) + `--runtime-log`
  static-vs-runtime correlation buckets.
- 40 rules total; 70 tests.

### Added (round 3)
- C and C++ grammars (9 languages total): OpenSSL/BoringSSL/SymCrypt/
  CNG/libsodium classical names via the rule table.
- File-level constant propagation: `KEY_SIZE = 1024` / `ALGO = "RSA"`
  resolve at use sites (parameter extraction + algorithm detection).
- Non-code surfaces: PEM cert/key OID scan, TLS/infra config scan
  (legacy TLS, weak ciphers, RSA key-exchange suites), lockfile
  legacy-crypto-package inventory, SQL column sizes.
- Hybrid combiner verification (PQC205 ok / PQC113 uncombined,
  heuristic dataflow-lite) and classical-only downgrade notes.
- Buffer/MTU overflow predictor vs ML-KEM-768/ML-DSA-65 sizes (PQC112).
- `--binary <path>`: embedded crypto string/constant scan with
  source-vs-binary diff section.
- `--mcp`: stdio MCP server (2024-11-05) exposing `pqc_scan`.
- `docs/DESIGN.md` with honest limits and not-implemented roadmap.
- 36 rules total; 48 tests.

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

- cargo-binstall/Docker/Nix/demo/troubleshooting/NO_COLOR.
