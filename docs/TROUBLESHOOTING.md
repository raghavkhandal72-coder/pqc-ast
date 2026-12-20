# Troubleshooting & exit codes — pqc-ast

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Scan/demo/TUI succeeded; no finding at/above `--fail-on` |
| 1 | Findings at/above `--fail-on` (default: quantum-vulnerable), or attestation mismatch |
| 2 | Usage/runtime error (bad path, unreadable file, non-TTY TUI, MCP server error) |

## Common issues
- **No findings on a big tree**: test dirs are skipped by default — add `--include-tests`; check `.pqcignore`.
- **TUI refuses to start**: it needs a real terminal; in CI use `scan --format json|sarif`.
- **`--solver z3` errors**: Z3 is an optional feature (`--features z3`, needs libz3); default build falls back to DPLL with `--solver auto`.
- **Colors**: CLI/TUI respect `NO_COLOR=1`; piped output is plain.
