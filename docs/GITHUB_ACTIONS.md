# GitHub Actions

Run pqc-ast in CI and upload findings to GitHub Code Scanning as SARIF.
The composite action at the repo root downloads the release binary and
verifies it against the release `SHA256SUMS` before running it.

> Honest note: the action is not published on the GitHub Marketplace yet;
> reference it directly by repo + tag as below.

## Example workflow

`.github/workflows/pqc-ast.yml`:

```yaml
name: pqc-ast
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write # required to upload SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan for quantum-vulnerable crypto
        uses: raghavkhandal72-coder/pqc-ast@v0.5.0
        with:
          path: .
          fail-on: vulnerable # vulnerable | weak | never
          sarif-file: pqc-ast.sarif
      - name: Upload SARIF to Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqc-ast.sarif
          category: pqc-ast
```

Notes:

- `if: always()` on the upload step matters: when findings fail the
  `fail-on` gate, the scan step exits non-zero but the SARIF file is
  already written, and you still want it in Code Scanning.
- `fail-on: weak` also fails on classically weak crypto (MD5, DES, RC4,
  SHA-1, deterministic `SecureRandom` seeding, …).
- Pin `version:` to a release tag for reproducible CI; `latest` tracks
  the newest release.
- Supported runners: Linux x86_64, macOS arm64/x86_64, Windows x86_64
  (matching the published release archives).
