<div align="center">

<img src="assets/logo.svg" alt="pqc-ast logo" width="96" height="96">

# 🔐 pqc-ast

**Inventory the cryptography in your codebase — before you have to migrate it blind.**

A tree-sitter AST scanner that finds quantum-vulnerable and weak crypto in
Rust, Python, JavaScript/TypeScript, Go, Java, C#, C/C++, Swift, and Kotlin source (11 languages), plus LLVM IR, and emits text,
JSON, SARIF, CycloneDX CBOM, Markdown, and self-contained HTML reports with concrete migration guidance.

[![CI](https://github.com/raghavkhandal72-coder/pqc-ast/actions/workflows/ci.yml/badge.svg)](https://github.com/raghavkhandal72-coder/pqc-ast/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/raghavkhandal72-coder/pqc-ast/badge)](https://securityscorecards.dev/viewer/?uri=github.com/raghavkhandal72-coder/pqc-ast)
[![CodeQL](https://github.com/raghavkhandal72-coder/pqc-ast/actions/workflows/codeql.yml/badge.svg)](https://github.com/raghavkhandal72-coder/pqc-ast/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![crates.io](https://img.shields.io/crates/v/pqc-ast.svg)](https://crates.io/crates/pqc-ast)

<img src="assets/demo.gif" alt="pqc-ast scanning a vulnerable app — real output" width="860">

</div>

[Install](#-install) · [Quickstart](#-30-second-quickstart) · [Demo](#-see-it-scan) · [Rules](#-rules) · [Examples](examples/) · [Architecture](docs/ARCHITECTURE.md) · [FAQ](#-faq) · [Ecosystem](#-the-ecosystem)

---

## 😖 The problem

Post-quantum migration starts with an inventory, and most teams don't have
one. The RSA key generation is in a Go service, the ECDSA signing is in a
Python script, somebody's JS still calls `createHash("sha1")`, and grep
drowns you in comments, docs, and variables named `description`.

You can't migrate what you can't list. And a hand-written spreadsheet is
stale the day after you make it.

## ✨ The fix

`pqc-ast` parses your source with real [tree-sitter](https://tree-sitter.github.io/)
grammars — not regex over raw text — and reports every algorithm the code
actually names, with file, line, column, classification, and what to migrate
it to:

```sh
pqc-ast scan .                                  # text report
pqc-ast scan . --format cbom -o cbom.json       # CycloneDX 1.6 CBOM
pqc-ast scan . --format sarif -o results.sarif  # GitHub Code Scanning
pqc-ast scan . --format markdown -o report.md   # PR-comment-ready report
pqc-ast scan . --format html -o report.html     # self-contained HTML, share/archive offline
pqc-ast scan . --diff origin/main --suggest-fix # PR gate: new lines only, with fixes
pqc-ast scan . --bell --notify-webhook https://hooks.example.com/pqc # ring me on critical findings
```

| | |
| --- | --- |
| 🌳 **AST, not grep** | Identifier, type, property, and string-literal nodes only — comments never produce findings, and `description` doesn't match DES. |
| 🧬 **41 rules** | Quantum-vulnerable (RSA, ECDSA, ECDH, EC/NIST curves, X25519/X448-only, Ed25519, DSA, DH), weak (SHA-1, MD5, MD4, DES, 3DES, RC4, Blowfish, ECB mode, AES-128), post-quantum (ML-KEM, ML-DSA, SLH-DSA, FN-DSA), and strong classical (AES-256, SHA-2, ChaCha20-Poly1305, Argon2, BLAKE3). |
| 📐 **Parameter extraction** | Key sizes and parameter sets named on the finding's line are reported (`RSA-1024`, `ML-KEM-512`, `secp256r1`); undersized RSA gets an urgent note. |
| 🔀 **PR diff-only mode** | `--diff origin/main` reports only findings on added/modified lines (untracked files count as new), so legacy codebases can gate PRs on new crypto without fixing history first. |
| 🩹 **Migration snippets** | `--suggest-fix` attaches a language-specific hybrid-PQC guidance snippet to each finding (ML-KEM-768+X25519, ML-DSA, AES-256-GCM, SHA-256/Argon2id) in text/JSON/Markdown/SARIF. |
| 🧬 **Dataflow-lite** | Constant propagation (`ALGO = "RSA"`, `KEY_SIZE = 1024`), hybrid combiner check (combined vs uncombined), and a buffer/MTU overflow predictor vs ML-KEM-768/ML-DSA-65 sizes. Heuristics — see [docs/DESIGN.md](docs/DESIGN.md). |
| 🗂️ **Non-code surfaces** | PEM cert/key OID scan, TLS/infra config scan, lockfile legacy-package inventory, SQL column sizes, and `--binary` embedded-crypto scan with source-vs-binary diff. |
| 🕵️ **LLVM IR taint** | `.ll` files (or `--llvm-ir`) get KyberSlash-class secret-taint analysis: secret division/branch/indexed-memory sinks with taint paths. Inter-procedural (summary fixpoint: caller secret → helper sink flagged), name-based sources — see DESIGN.md. |
| ⚖️ **Constraint prover** | `--prove --solver auto\|z3\|dpll`: real Z3 (libz3, `--features z3`) proves/refutes "no silent classical downgrade" and "AEAD nonce never reused" plus a bit-vector nonce-counter-wrap property, with counterexamples; built-in DPLL fallback without the feature. |
| 🔏 **Attested CBOM + ZK** | `--attest-cbom` Merkle hash commitment; `--zk-attest`/`--zk-verify` (`--features zk`) real Groth16 proof (arkworks BN254, MiMC Merkle root, 128-byte proof) of knowledge of private CBOM leaves — real ZK, **not** a zkVM; local trusted setup, see DESIGN.md. |
| 📡 **Runtime correlation** | `--runtime-log` buckets algorithms into confirmed-at-runtime / static-only / runtime-only from TLS/OpenSSL/eBPF logs; `ebpf/tls_uprobe.c` is a compile-verified OpenSSL uprobe tracer. |
| 🤖 **MCP server** | `pqc-ast --mcp` serves `pqc_scan` over stdio (protocol 2024-11-05) for Claude/Cursor — config below. |
| 🧯 **Baselines & excludes** | `--write-baseline`/`--baseline` grandfather existing findings (line-independent fingerprints) so CI fails only on new crypto; `--exclude` globs and a `.pqcignore` file skip paths. |
| 🎯 **Migration priority** | Severity-weighted ranking of what to migrate first, plus a quantum-readiness percentage, in text/JSON/Markdown output. |
| 🧾 **Standards output** | SARIF 2.1.0 for GitHub Code Scanning, CycloneDX 1.6 CBOM for crypto-inventory tooling, plus JSON, Markdown, self-contained HTML (inline CSS, severity cards, findings table, escaped source text — safe to email or archive), and text. |
| 🧭 **Migration guidance** | Every finding says where to go: RSA → ML-KEM/ML-DSA, X25519 → hybrid X25519+ML-KEM-768, SHA-1 → SHA-256, … |
| 🤝 **Hybrid-aware** | X25519/ECDH severity drops when ML-KEM appears in the same file — probably already hybrid; the finding stays so you verify the combiner. |
| 🚦 **CI-ready** | `--fail-on vulnerable\|weak\|never` with exit codes 0/1/2. Skip logic for `target/`, `node_modules/`, `vendor/`, test code, binaries, and >2 MB files. |
| 🦀 **Single Rust binary** | No runtime dependencies, no network calls by default, scans stay on your machine. |
| 🔔 **Opt-in alerts** | `--bell` rings the terminal bell and `--notify-webhook <URL>` POSTs a counts-only JSON alert when critical findings appear or the scan errors — stderr/webhook only, JSON/SARIF stdout stays clean. |

## 📦 Install

**From source with Cargo** (MSRV: Rust 1.75):

```sh
cargo install --git https://github.com/raghavkhandal72-coder/pqc-ast
```

**Homebrew (macOS/Linux):**

```sh
brew tap raghavkhandal72-coder/tap
brew install pqc-ast
```

**From a clone:**

```sh
git clone https://github.com/raghavkhandal72-coder/pqc-ast
cd pqc-ast
cargo install --path .
```

**Prebuilt binaries:** every `v*` tag publishes Linux x86_64, macOS
arm64/x86_64, and Windows x86_64 archives (with `SHA256SUMS`) on the
[Releases page](https://github.com/raghavkhandal72-coder/pqc-ast/releases)
— download, verify the checksum, put the binary on your `PATH`. That is
also the easiest way to use it in CI without a Rust toolchain.

**As a pre-commit hook** (`.pre-commit-hooks.yaml` ships in this repo;
pre-commit builds it with Cargo, no manual install). It scans the repo
root whenever a source file is staged and fails the commit on
quantum-vulnerable findings (`--fail-on vulnerable`):

```yaml
repos:
  - repo: https://github.com/raghavkhandal72-coder/pqc-ast
    rev: main  # hook improvements land on main; pin the next release tag once cut (v0.5.0 has the older hook)
    hooks:
      - id: pqc-ast
        # args: [., --fail-on, weak]        # also fail on weak crypto
        # args: [., --diff, HEAD, --fail-on, vulnerable]  # new lines only
```

More: [examples/](examples/) (a deliberately vulnerable multi-language
sample with expected findings) ·
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[CHANGELOG.md](CHANGELOG.md)

## 🚀 30-second quickstart

```sh
git clone https://github.com/raghavkhandal72-coder/pqc-ast
cd pqc-ast
cargo install --path .

# Scan your project (exit 1 if quantum-vulnerable crypto is found)
pqc-ast scan /path/to/your/repo

# Generate a CycloneDX CBOM for your crypto inventory
pqc-ast scan /path/to/your/repo --format cbom --output cbom.json
```

### In CI (GitHub Actions)

```yaml
- name: Scan for quantum-vulnerable crypto
  run: pqc-ast scan . --format sarif --output results.sarif --fail-on weak

- name: Upload to Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## 🎬 See it scan

Real output from scanning this repo's own vulnerable fixtures
(`tests/fixtures/vulnerable`, one file per language — 7 files, 41 findings), trimmed:

```text
$ pqc-ast scan tests/fixtures/vulnerable --include-tests
pqc-ast scan of tests/fixtures/vulnerable (7 files scanned, 0 skipped)

crypto.go
  7:2  [quantum-vulnerable/critical] RSA (PQC001) — "crypto/rsa"
      → Migrate RSA key establishment to ML-KEM (FIPS 203), ideally hybrid
        X25519+ML-KEM-768 during transition; migrate RSA signatures to ML-DSA (FIPS 204).
  8:2  [weak/high] SHA-1 (PQC101) — "crypto/sha1"
      → Replace SHA-1 with SHA-256 or SHA-384 (SHA-1 collisions are practical).

crypto.js
  4:7  [quantum-vulnerable/high] ECDH (PQC003) — const ecdh = crypto.createECDH("prime256v1");
      → Replace ECDH-only key agreement with hybrid X25519+ML-KEM-768, then ML-KEM (FIPS 203) as peers allow.
  6:39 [weak/high] DES (PQC104) — const cipher = crypto.createCipheriv("des-cbc", key, iv);
      → Replace DES with AES-256-GCM or ChaCha20-Poly1305.

crypto.rs
  2:5  [quantum-vulnerable/critical] RSA (PQC001) — use rsa::RsaPrivateKey;
  3:5  [quantum-vulnerable/medium] X25519 (PQC004) — use x25519_dalek::StaticSecret;
      → X25519 alone is classical-only: combine it with ML-KEM-768 in a hybrid
        key exchange (e.g. X25519MLKEM768) so the session stays secure if either holds.

Summary: 41 findings — 23 quantum-vulnerable, 18 weak, 0 post-quantum, 0 strong
Quantum readiness: 0% of findings are post-quantum or strong classical
Migration priority (severity-weighted):
  RSA                10 findings  score 100
  MD5                 7 findings  score 49
  SHA-1               6 findings  score 42
Crypto inventory: Blowfish×1, DES×3, DSA×2, Diffie-Hellman×2, EC (NIST curve)×3, ECDH×3, ECDSA×4, MD5×7, RC4×1, RSA×10, SHA-1×6, X25519×1
(exit code 1)
```

And the CBOM it emits (one `cryptographic-asset` component per algorithm):

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto-pqc001",
  "name": "RSA",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "pke" },
    "oid": "1.2.840.113549.1.1.1"
  },
  "properties": [
    { "name": "pqc-ast:classification", "value": "quantum-vulnerable" },
    { "name": "pqc-ast:severity", "value": "critical" },
    { "name": "pqc-ast:occurrences", "value": "7" },
    { "name": "pqc-ast:locations", "value": "crypto.go:7;crypto.js:7;crypto.py:3" }
  ]
}
```

## 🧠 How it works

```mermaid
flowchart LR
    A[Walk source tree] --> B[Parse with tree-sitter<br/>Rust · Python · JS/TS · Go · Java · C# · C/C++ · Swift · Kotlin (11 languages)]
    B --> C[Match AST nodes<br/>against 41 rules]
    C --> D[Dedupe per file/line/rule<br/>hybrid-aware severity]
    D --> E{Report}
    E --> F[Text]
    E --> G[JSON]
    E --> H[SARIF 2.1.0]
    E --> I[CycloneDX 1.6 CBOM]
    E --> J[Markdown]
```

1. **Walk** with `std::fs`, skipping `target/`, `node_modules/`, `.git/`,
   `vendor/`, hidden dirs, test code (unless `--include-tests`), files over
   2 MB, binaries, and symlinks.
2. **Parse** each file with its real grammar. Comments can't match.
3. **Match** segment-aware: `createECDH`, `x25519_dalek`, `ML_KEM_768`, and
   `"sha-256"` match; `description` (DES) and `shared_secret` (SHA) don't.
   String literals catch `createHash("sha1")`-style APIs.
4. **Report** with locations, inventory counts, and migration guidance.

## 📏 Rules

| ID | Algorithm | Classification | Severity | Migration |
| --- | --- | --- | --- | --- |
| PQC001 | RSA | quantum-vulnerable | critical | ML-KEM (key establishment), ML-DSA (signatures) |
| PQC002 | ECDSA | quantum-vulnerable | high | ML-DSA / SLH-DSA |
| PQC003 | ECDH | quantum-vulnerable | high | Hybrid X25519+ML-KEM-768 |
| PQC004 | X25519 | quantum-vulnerable | medium | Add ML-KEM-768 (hybrid) |
| PQC005 | Ed25519 | quantum-vulnerable | high | ML-DSA / SLH-DSA |
| PQC006 | DSA | quantum-vulnerable | high | ML-DSA |
| PQC007 | Diffie-Hellman | quantum-vulnerable | high | Hybrid X25519+ML-KEM-768 |
| PQC008 | EC (NIST curve) | quantum-vulnerable | high | ML-DSA / hybrid X25519+ML-KEM-768 |
| PQC009 | X448 | quantum-vulnerable | medium | Add ML-KEM-768 (hybrid) |
| PQC101 | SHA-1 | weak | high | SHA-256/384 |
| PQC102 | MD5 | weak | high | SHA-256/384 (Argon2id for passwords) |
| PQC103 | 3DES | weak | medium | AES-256-GCM / ChaCha20-Poly1305 |
| PQC104 | DES | weak | high | AES-256-GCM / ChaCha20-Poly1305 |
| PQC105 | RC4 | weak | high | AES-256-GCM / ChaCha20-Poly1305 |
| PQC106 | AES-128 | weak | medium | AES-256 (Grover margin) |
| PQC107 | ECB mode | weak | high | AEAD (AES-256-GCM / ChaCha20-Poly1305) |
| PQC108 | MD4 | weak | high | SHA-256/384 (Argon2id for passwords) |
| PQC109 | Blowfish | weak | medium | AES-256-GCM / ChaCha20-Poly1305 |
| PQC110 | Legacy TLS (1.0/1.1, SSLv3) | weak | high | TLS 1.2+ (prefer 1.3), hybrid key exchange |
| PQC111 | Legacy crypto package (lockfile) | weak | medium | Audit + migrate to maintained primitives |
| PQC112 | PQC buffer overflow risk | weak | medium | Enlarge buffers for ML-KEM/ML-DSA sizes |
| PQC113 | Hybrid combiner unverified | weak | medium | HKDF/X-Wing-style combiner (heuristic check) |
| PQC114 | Classical-only key exchange | quantum-vulnerable | low | Add hybrid X25519+ML-KEM-768 |
| PQC115 | Deterministic SecureRandom seed | weak | high | Never seed manually; OS entropy |
| PQC201 | ML-KEM / Kyber | post-quantum | info | Prefer ML-KEM-768+, hybrid during transition |
| PQC202 | ML-DSA / Dilithium | post-quantum | info | Prefer ML-DSA-65+ |
| PQC203 | SLH-DSA / SPHINCS+ | post-quantum | info | — |
| PQC204 | FN-DSA / Falcon | post-quantum | info | Track FIPS 206 |
| PQC205 | Hybrid combiner (verified-looking) | post-quantum | info | Verify domain separation manually |
| PQC301–308 | AES-256, SHA-256/384/512, (X)ChaCha20-Poly1305, Argon2, BLAKE3 | strong | info | No migration needed |

| PQC401–404 | LLVM IR secret-taint (division/branch/indexed memory/select) | weak | high/info | Constant-time code (KyberSlash class) |

## ⚖️ How it compares

| Approach | Sees source code? | Knows algorithms? | Machine-readable inventory? |
| --- | --- | --- | --- |
| `grep -ri rsa` | ✅ | ❌ comments & false positives | ❌ |
| TLS/SSH endpoint scanners | ❌ live endpoints only | ✅ negotiated suites | ⚠️ varies |
| Dependency SBOM | ⚠️ packages, not usage | ❌ | ✅ CycloneDX/SPDX |
| Manual spreadsheet | ✅ once | ✅ | ❌ stale immediately |
| **pqc-ast** | ✅ AST-level | ✅ 41 rules + guidance | ✅ CBOM + SARIF |

These are complements, not competitors: endpoint scanning sees what's
negotiated on the wire, SBOMs see dependencies, and `pqc-ast` sees what your
own code names. A full inventory uses all three.

## 🗺️ Migration plan

`pqc-ast migrate-plan .` turns a scan into a phased roadmap instead of a
flat findings list — ordered by harvest-now-decrypt-later urgency:

- **Phase 1 — Critical / key exchange:** RSA/ECDH/X25519/DH, legacy TLS,
  and migration blockers (undersized buffers, unverified hybrid
  combiners) → ML-KEM (FIPS 203), hybrid X25519+ML-KEM-768 first.
- **Phase 2 — Signatures:** ECDSA/Ed25519/DSA → ML-DSA (FIPS 204),
  SLH-DSA (FIPS 205) for conservative/long-lived roots.
- **Phase 3 — Hashes / symmetric / hygiene:** MD5/SHA-1/DES/RC4/AES-128
  → SHA-256+, AES-256-GCM, Argon2id for passwords.

Each phase reports finding count, files touched, per-algorithm target
(from the rule guidance) and a **heuristic effort estimate** in
engineer-days — labelled an estimate, not a quote; real effort depends
on protocol surface, key management, and interoperability testing.
`--format json` for tooling, `--format markdown` for audit docs/PRs,
`--output FILE` to write either to a file. Post-quantum/strong findings
are counted as already-ok, never planned as work.

## ⏰ Quantum Doomsday Clock

`pqc-ast doom . --badge badge.svg` answers the question every
developer actually asks — *how long have I got?* — with a brutally
shareable number and an SVG badge for your README:

```text
⏰ Quantum Doomsday Clock — . (1 files scanned)
💀 This repo's crypto risk window opens in ~4-10 years (heuristic estimate, not a prediction).
   Earliest-breaking file: app.py:1 (RSA, critical, ~4-10y estimate)
Badge: crypto risk: ~4-10y (estimate)
```

Findings are grouped into documented heuristic risk windows
(years from the scan date):

| Window | Category | Why |
|---|---|---|
| **now** | Already at risk | MD5/SHA-1/DES/RC4/ECB, legacy TLS, deterministic seeds — broken classically, no quantum computer needed |
| **~4–10y** | Key establishment | RSA/ECDH/X25519/DH: harvest-now-decrypt-later makes recorded traffic retroactively readable |
| **~6–12y** | Signatures | ECDSA/Ed25519/DSA: forgeable only once a CRQC exists; long-lived roots move first |
| **~10–20y** | Margin / hygiene | AES-128-class margins (Grover halves, doesn't break) and migration blockers |

The badge is self-contained SVG (no external assets, no scripts,
all scanned text escaped), coloured by risk — red ticking, dark
red already-weak, green when nothing actionable is found
(`crypto risk: none found`). `--format json` gives the clock,
per-category windows, and earliest-breaking file for tooling;
badge writes go to stderr so JSON stdout stays pure.

**Honest limits:** these ranges are a *planning heuristic*
anchored conceptually in NIST's PQC transition guidance (IR 8547
draft: deprecate quantum-vulnerable algorithms after 2030,
disallow after 2035) — **not a prediction** of when a
cryptographically relevant quantum computer arrives, and no exact
doomsday date is claimed. Anyone quoting a single year is
guessing; use the clock to prioritise migration (see
`migrate-plan`), not to schedule it to the last year. The clock
only sees what the scanner sees: identifier-matched findings in
scanned files, not protocol negotiation, key sizes in config, or
data-retention lifetime — the last of which is what really sets
your harvest-now-decrypt-later deadline.

## 🛠️ CLI reference

```text
pqc-ast scan [PATH] [--format text|json|sarif|cbom|markdown|html] [--output FILE]
                    [--fail-on vulnerable|weak|never] [--include-tests]
                    [--exclude PATTERN]... [--baseline FILE | --write-baseline FILE]
                    [--diff REF] [--suggest-fix] [--fix-patch FILE] [--binary FILE]
                    [--llvm-ir FILE.ll] [--secret-pattern NAME]...
                    [--prove] [--attest-cbom FILE | --verify-attestation FILE]
                    [--inclusion-proof RELPATH] [--runtime-log FILE]
                    [--bell] [--notify-webhook URL]
pqc-ast tui [PATH] [--include-tests]
pqc-ast migrate-plan [PATH] [--format text|json|markdown] [--output FILE] [--include-tests]
pqc-ast doom [PATH] [--format text|json] [--badge badge.svg] [--include-tests]
```

### 🖥️ Interactive TUI

`pqc-ast tui [PATH]` opens a Codex-style dark 2-pane terminal UI
(ratatui + crossterm): the left pane lists findings with a red/green
diff (vulnerable line vs. the `--suggest-fix` migration snippet), the
right pane shows the severity summary table, rule/language metadata,
migration steps, and the severity-weighted migration priority.
Keys: `↑`/`↓` or `j`/`k` navigate, `/` filter (algorithm, file, rule,
severity…), `Tab` switch pane, `g`/`G` top/bottom, `q`/`Ctrl+C` quit.
The terminal is restored on exit and on panic. It is human-only:
with stdin/stdout not a TTY it exits 2 with a clear message — use
`scan` for pipes and CI.

- `PATH` defaults to `.`; running bare `pqc-ast` scans `.` as text.
- `--fail-on` defaults to `vulnerable`.
- Exit codes: `0` clean (or `--fail-on never`), `1` threshold met,
  `2` scan error.
- `--exclude PATTERN` (repeatable): glob (`*`/`?`) or substring matched
  against root-relative paths. A `.pqcignore` file in the scan root takes
  the same patterns, one per line (`#` comments allowed).
- `--write-baseline FILE` records current findings and exits 0;
  `--baseline FILE` suppresses them later. Fingerprints cover
  rule + file + matched text + snippet (not line numbers), so unrelated
  edits don't resurrect grandfathered findings — but editing the flagged
  line itself does, deliberately.
- `--diff REF` (e.g. `origin/main`, `HEAD~1`): PR diff-only mode. Runs
  `git diff --unified=0 REF` in the repo containing `PATH` and keeps only
  findings on added/modified lines; untracked files count as entirely
  added. Composes with `--fail-on`, every format, and `--baseline`
  (diff filtering happens first). JSON gains `diffRef`/`filteredByDiff`.
  Clear exit-2 errors outside a git repo or for an unknown ref.
- `--suggest-fix`: attach a language-specific migration snippet to each
  quantum-vulnerable/weak finding — hybrid X25519+ML-KEM-768 for key
  establishment, ML-DSA for signatures, AES-256-GCM/ChaCha20-Poly1305 for
  weak ciphers, SHA-256 (Argon2id for passwords) for weak hashes. JSON
  field: `suggested_fix`; also in text, Markdown, and SARIF properties.
  Snippets are guidance pseudocode, **not drop-in code** — library APIs,
  key management, and peer negotiation still need real engineering.
- `--fix-patch FILE`: write a unified-diff auto-fix patch (apply with
  `git apply`). Only *mechanically safe* replacements are patched:
  exact weak-hash → SHA-256 call shapes (`hashlib.md5(`/`sha1(`,
  `createHash("md5")`, Go `md5.New()`, Java
  `MessageDigest.getInstance("MD5")`, C `EVP_md5()`, Swift
  `Insecure.MD5`, C# `MD5.Create()`, and SHA-1 equivalents). Digest
  length changes (16/20 → 32 bytes) — review stored/compared digests
  and imports (Go `crypto/md5` → `crypto/sha256`). Everything else
  (RSA, ECDH/ECDSA, DES/ECB, key sizes…) is guidance-only via
  `--suggest-fix`, counted in the stderr summary, never guessed.
- `--bell` / `--notify-webhook URL`: opt-in alerting. On critical-severity
  findings (or a scan error) the terminal bell rings on stderr and/or a
  small JSON payload (counts + headline, never source snippets) is POSTed
  to the webhook. `http://` is direct; `https://` uses `curl` when present
  and warns clearly when it is not. Alert failures never change the exit
  code, and machine-readable stdout (JSON/SARIF/CBOM) is never polluted.
- Summary statistics (JSON `summary`, text, Markdown): counts by
  classification/severity/language/algorithm, files with findings,
  `quantum_readiness_percent` (share of findings already post-quantum or
  strong classical), and `migration_priority` — vulnerable/weak
  algorithms ranked by severity-weighted score (critical=10, high=7,
  medium=4, low=2).

## 🏎️ Real-world benchmark

Measured 2026-12-20 with [`scripts/benchmark.sh`](scripts/benchmark.sh):
shallow clones (depth 1), release binary, default options (test dirs
skipped), best of 3 wall-clock runs on Linux x86_64. LOC counts only
files in supported languages. Findings are identifier matches and can
include false positives (e.g. short `dh`/`des` identifiers).

| Repo | Supported LOC | Files scanned | Scan time | Findings |
| --- | ---: | ---: | ---: | ---: |
| [requests](https://github.com/psf/requests) (Python) | 12,032 | 22 | 106 ms | 22 (6 quantum-vulnerable, 8 weak, 8 strong) |
| [gin](https://github.com/gin-gonic/gin) (Go) | 25,896 | 57 | 139 ms | 0 |
| [tokio](https://github.com/tokio-rs/tokio) (Rust) | 197,350 | 505 | 2,910 ms | 11 (6 quantum-vulnerable, 5 weak) |

Rerun `scripts/benchmark.sh` to reproduce; pass other repo URLs to
benchmark your own corpus.

## 🛡️ Threat model & non-goals

**What this helps block**

- New quantum-vulnerable/weak crypto entering a codebase: `--diff`
  PR gating and `--fail-on` CI exit codes catch it at review time.
- Blind PQC migration: the CBOM/inventory shows where RSA/ECDH/weak
  hashes actually live, with migration priority, before deadlines hit.
- Silent crypto drift: baselines + SARIF tracking make new findings
  visible instead of grandfathering everything forever.

**What this does NOT block**

- It is an inventory scanner, not a vulnerability scanner: a finding is
  not proof of exploitability, and no finding is not proof of safety.
- Runtime-chosen algorithms, negotiated TLS/SSH suites, and
  obfuscated/dynamic names are invisible. Config, PEM, lockfile, and
  `--binary` scans are heuristics (see docs/DESIGN.md), not proofs.
- Hybrid combiner checking is dataflow-lite: it cannot prove correct
  combining, domain separation, or `--suggest-fix` correctness.
- False positives exist (see limitations); treat output as an audit
  starting point, not a compliance verdict.
- The prover's facts are a boolean abstraction of source patterns
  (real Z3 solving, heuristic extraction); the ZK attestation is
  Groth16 over a MiMC root with a locally generated trusted setup
  (not a zkVM, not a ceremony); the eBPF loader passes on a real Linux kernel in GitHub
  Actions (the `ebpf-test` job, CI run #36: map created, program
  loaded, uprobe attached under sudo) — the dev sandbox itself
  blocks loading (EPERM, seccomp), so CI is the public proof.
  Exact scopes: docs/DESIGN.md.

## ⚠️ Honest limitations

- **Identifier matching, not dataflow.** It finds algorithms named in code.
  Crypto chosen at runtime from config, negotiated over the wire, hidden
  behind generic wrappers (`encrypt(data)`), or inside dependencies'
  compiled code is invisible to it.
- **Imports count** as findings, deliberately for inventory — occurrence
  counts are inflated accordingly.
- **False positives exist**: a variable named `dh`/`des`, or UI text
  mentioning `"RSA"`, will flag. Obfuscated/dynamic names are missed.
  Scanning this repo flags its own rule table.
- **X25519 is flagged classical-only**, not "broken" — and the scanner can't
  prove a hybrid combiner is correct, only notice ML-KEM nearby.
- **Parameter extraction is line-local plus constants**: sizes on the
  finding's line, or bound to a simple file-level constant
  (`KEY_SIZE = 1024`), are resolved; cross-file/computed values aren't.
- Languages: Rust, Python, JavaScript/TypeScript, Go, Java, C#, C, C++,
  Swift, Kotlin, plus LLVM IR (`.ll`) taint analysis. PHP is a natural next grammar.

## ❓ FAQ

**Is this a vulnerability scanner?**
It's an inventory tool. Quantum-vulnerable ≠ exploitable today; the point is
knowing where migration work lives before deadlines force it.

**Why flag AES-128 and X25519?**
AES-128 has reduced margin against Grover-style search (AES-256 is the
comfortable target), and X25519-only key exchange has no post-quantum
component. Both are "plan the migration" findings, with severities to match.

**Can I gate CI on it?**
Yes — `--fail-on vulnerable` (default) or `weak`, plus SARIF upload to
GitHub Code Scanning for tracking findings over time.

**Does it phone home?**
No network calls by default. Your source never leaves the machine. The
only exception is the explicitly opt-in `--notify-webhook`, which sends
counts (never snippets) to a URL you choose.

## 🗺️ Roadmap

- [x] Java and C# grammars
- [x] Parameter-size extraction (RSA key size, ML-KEM parameter set)
- [x] Baseline file to grandfather existing findings in CI
- [x] PR diff-only mode (`--diff`) and `--suggest-fix` snippets
- [x] Pre-commit hook (`.pre-commit-hooks.yaml`)
- [x] C/C++ and Swift grammars
- [x] LLVM IR secret-taint (KyberSlash class, inter-procedural), real Z3
  prover + DPLL fallback, Groth16 ZK-attested CBOM, eBPF tracer +
  loader + runtime correlation
- [ ] PHP grammar
- [ ] Config file (`pqc-ast.toml`) for fail-on/excludes
- [x] Prebuilt release binaries (signed v0.5.0 release with SLSA attestation is live)

Ideas and votes welcome in [issues](https://github.com/raghavkhandal72-coder/pqc-ast/issues).

## 🧩 The ecosystem

| Project | What it does |
| --- | --- |
| [mcp-keepalive](https://github.com/raghavkhandal72-coder/mcp-keepalive) | Keep MCP sessions alive across crashes and sleep/wake |
| [agent-security-suite](https://github.com/raghavkhandal72-coder/agent-security-suite) | `mcp-lock` rug-pull blocker, `pii-shield`, `env-ghost`, `slop-guard` |
| **[pqc-ast](https://github.com/raghavkhandal72-coder/pqc-ast)** | Quantum-vulnerable crypto scanner with CBOM/SARIF output (this repo) |
| [cybersec-agent-skills](https://github.com/raghavkhandal72-coder/cybersec-agent-skills) | Agent skills with executable scripts for PQC, MCP security, and more |

These four connect into one workflow: **cybersec-agent-skills** teaches
your agent the PQC migration playbook, **pqc-ast** inventories the crypto
(this repo, also as an MCP server), **mcp-keepalive** keeps that MCP
session alive across crashes, and **agent-security-suite** locks the
tool surface (`mcp-lock`), redacts PII (`pii-shield`), and guards installs
(`slop-guard`) while you migrate. Thank you for connecting with the
ecosystem — issues and ideas on any of the four are welcome.

## 🤝 Contributing

Issues and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). New rules
need a rule-table entry with migration guidance, spelling tests including a
false-positive guard, and fixture coverage. New languages need a grammar
crate plus vulnerable/clean fixtures.

Security issues: please use private reporting — see [SECURITY.md](SECURITY.md).

## 📄 License

MIT — see [LICENSE](LICENSE).

---

<div align="center">

Thank you for connecting with pqc-ast! 🙏 If this saved you a crypto audit, a ⭐ helps other teams find it.

</div>

## 🤖 MCP server mode

```sh
pqc-ast --mcp   # stdio JSON-RPC, protocol 2024-11-05, tool: pqc_scan
```

Claude Desktop / Cursor (`mcpServers` config):

```json
{
  "mcpServers": {
    "pqc-ast": { "command": "pqc-ast", "args": ["--mcp"] }
  }
}
```

`pqc_scan` takes `{path, format?, fail_on?}` and returns the report
(JSON by default) as text content. Design and honest limits:
[docs/DESIGN.md](docs/DESIGN.md). 105 tests by default, all passing
(`cargo test`); `--features z3,zk` adds the prover/ZK test suites.

## Verify a release

Release artifacts ship with SHA-256 checksums (`SHA256SUMS`) and a
GitHub Artifact Attestation (SLSA build provenance) generated by the
release workflow. Verify a downloaded artifact before running it:

```sh
gh attestation verify <artifact.tar.gz> --repo raghavkhandal72-coder/pqc-ast
sha256sum --check SHA256SUMS
```

`pqc-ast demo` runs a bundled vulnerable sample scan. Install also via `cargo binstall pqc-ast`, Docker (`docker build .`), or Nix (`nix build`) — Docker/Nix definitions are in-repo, verify locally. See docs/TROUBLESHOOTING.md for exit codes.
