# Architecture

`pqc-ast` is a single Rust binary that parses source code
with tree-sitter grammars, matches identifiers against a crypto rule
table, and renders the findings as text, JSON, SARIF 2.1.0, Markdown, or a
CycloneDX 1.6 CBOM (Cryptography Bill of Materials).

```
paths ─▶ scanner ─▶ rules ─▶ report ─▶ text / JSON / SARIF / CBOM / Markdown
          │           │
          │           └─ 30 rules: quantum-vulnerable + weak, with
          │              migration guidance and severity logic
          └─ tree-sitter parse per language; identifier extraction
             from AST nodes (never comments, never raw text grep)
```

## Module map

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | CLI (clap): `scan` subcommand, format/output/`--fail-on` handling, exit codes. |
| `src/scanner.rs` | Filesystem walking, language detection by extension, tree-sitter parsing, identifier extraction with file/line locations. |
| `src/rules.rs` | The rule table and segment-aware identifier matching; severity classification (quantum-vulnerable vs weak) and hybrid downgrade logic. |
| `src/report.rs` | Renderers: human text, JSON, SARIF 2.1.0 for GitHub Code Scanning, CycloneDX 1.6 CBOM inventory, Markdown. |
| `src/baseline.rs` | Baseline write/apply: line-independent FNV fingerprints grandfather known findings. |

## How scanning works

1. **Walk** the given path, skipping VCS/build directories; test files are
   excluded unless `--include-tests` is passed.
2. **Parse** each supported file (Rust, Python, JavaScript, TypeScript/TSX,
   Go, Java, C#) with its real tree-sitter grammar. Files that fail to parse are
   reported, not silently skipped.
3. **Extract identifiers** from AST nodes — function names, type names,
   imports, member expressions. Comments and string contents are not
   identifiers, so they never produce findings.
4. **Match segment-aware**: identifiers are split on case boundaries and
   separators, so `createECDH`, `x25519_dalek`, and `generate_private_key`
   match their rules while `description` does not match DES and
   `ML-DSA` does not false-match classical DSA.
5. **Classify**: quantum-vulnerable (broken by Shor's algorithm: RSA,
   ECDSA, ECDH, X25519, DSA, finite-field DH, …) vs weak (broken or
   deprecated today: MD5, SHA-1, DES, RC4, ECB, …). If ML-KEM appears in
   the same file, X25519 severity is downgraded — hybrid key exchange is
   the recommended migration path, not a finding to alarm on.
6. **Report** in the chosen format; exit code follows `--fail-on`
   (`vulnerable` default, `weak`, or `never` for inventory-only runs).

## Output formats

- **Text** — grouped findings with file:line, rule, and migration hint.
- **JSON** — machine-readable findings for custom tooling.
- **SARIF 2.1.0** — upload to GitHub Code Scanning; findings appear as
  code-scanning alerts on the exact lines.
- **CycloneDX 1.6 CBOM** — one `cryptographic-asset` component per
  distinct algorithm found, for crypto inventory / compliance workflows.
- **Markdown** — summary + migration-priority tables and findings by file,
  for PR comments and audit docs.

## Design decisions and trade-offs

- **AST, not grep.** Parsing costs a grammar dependency per language but
  eliminates whole classes of false positives (comments, strings,
  substring accidents). It is still *identifier* matching, not dataflow:
  crypto hidden behind a wrapper with an innocent name, or chosen by
  runtime config, will be missed. That is the documented boundary.
- **Inventory first.** The CBOM output exists because migration starts
  with knowing what you have; `--fail-on never` supports audit-only runs
  that should not break CI.
- **Line-local parameter extraction.** RSA modulus / ML-KEM parameter
  set / curve names are read from the finding's own line; no dataflow.
- **Seven languages.** Rust/Python/JS/TS/Go/Java/C#; adding a language
  means a grammar crate plus vulnerable/clean fixtures (see CONTRIBUTING).
- **Baselines over suppression comments.** Grandfathering lives in one
  reviewable JSON file with line-independent fingerprints, not scattered
  `// pqc-ignore` comments.
- **Single static binary.** No runtime, no network by default (opt-in --notify-webhook only), no telemetry — safe
  to run in locked-down CI.

## Testing

`tests/scan_fixtures.rs` scans vulnerable and clean fixture trees (one
file per language) and asserts exact finding counts, SARIF/CBOM shape,
and zero findings on the clean controls. Rule spelling tests include
false-positive guards (`description`, `ML-DSA`, …).
