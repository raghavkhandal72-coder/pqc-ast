# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| Latest release on `main` | ✅ |
| Older releases | ❌ — please upgrade |

Security fixes land on `main` and ship in the next release. There are
no long-term support branches.

## Reporting a vulnerability

Please report security issues **privately** via GitHub Security
Advisories (private vulnerability reporting is enabled on this repo):

1. Open https://github.com/raghavkhandal72-coder/pqc-ast/security/advisories/new
   (or the repository's **Security** tab → **Report a vulnerability**).
3. Describe the issue, affected versions, and reproduction steps.

Please do not open a public issue, discussion, or pull request for a
suspected vulnerability until it has been addressed.

### What counts as a vulnerability here

pqc-ast is a local scanner: it reads source code, binaries, certs and
git history you point it at, and writes reports. In scope:

- Crashes/panics or hangs triggered by crafted input files (the
  parser and DER/binary readers are fuzzed — see `fuzz/`).
- Report output that executes or injects markup when viewed
  (HTML/SARIF/SVG escaping failures).
- Findings that leak private key material or secrets from scanned
  files into reports.
- Supply-chain issues in release artifacts, the GitHub Action, or
  the Docker image.

Out of scope: false positives/negatives in crypto detection (open a
normal issue with a fixture), and vulnerabilities in code that
pqc-ast merely scans.

## What to expect

- Acknowledgement as soon as the maintainer sees the report
  (best effort within a few days; this is a small open-source
  project, not a staffed security team).
- A fix or mitigation plan coordinated with you before public
  disclosure; coordinated disclosure within 90 days at the latest.
- Credit in the release notes/advisory if you'd like it.

## Verifying releases

Release artifacts carry SLSA build-provenance attestations; verify
with `gh attestation verify <artifact> --repo raghavkhandal72-coder/pqc-ast`.
Checksums (`SHA256SUMS`) are published with each release.
