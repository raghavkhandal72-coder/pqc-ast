# Trust stack & OpenSSF Scorecard status

Honest status of the Scorecard alerts on `main` (reviewed
2026-12-21). "Fixed locally" means the change is in this repo tree;
workflow files still need the browser-route push (the GitHub App
cannot push `.github/workflows/`), and Scorecard only re-scores
after the next run on `main`.

## Per-alert verdict

| Alert | Verdict |
|---|---|
| Token-Permissions `ci.yml:1` | **Fixed locally** — top-level `permissions: contents: read` added; it was the only workflow missing one. |
| Token-Permissions `release.yml:72` | **Justified, may keep flagging** — the release job needs `contents: write` (publish release), `id-token: write` + `attestations: write` (SLSA provenance). It is job-scoped, tag-triggered only, and top-level stays `contents: read`. Removing any of the three breaks releases/attestations, so we keep and document rather than game the check. |
| Pinned-Dependencies `Dockerfile:4,9` | **Fixed locally** — `rust:1-slim` and `debian:bookworm-slim` pinned by multi-arch manifest-index digest (fetched from registry-1.docker.io 2026-12-21), tags kept alongside. Dependabot `docker` ecosystem added so digest updates arrive as PRs. |
| Security-Policy | **Improved locally** — `SECURITY.md` existed; now has supported-versions table, in/out-of-scope, response + 90-day coordinated-disclosure expectations, release verification. Scorecard also checks the file is recognized/linked; if it still flags after this lands, check the repo's Security tab settings. |
| Vulnerabilities | **Partly fixed** — see below. |
| Code-Review | **Needs GitHub settings + humans** — Scorecard wants changes reviewed before merge. Solo maintainer today; branch protection (below) is the mechanism, but self-review doesn't satisfy the spirit. Improves when external contributors/PRs arrive. |
| Branch-Protection | **Needs GitHub settings** — exact steps below. |
| Maintained | **Needs time** — repo is days old; Scorecard wants ≥90 days of activity. Nothing to fix in code. |
| CII-Best-Practices | **Needs user account step** — register at bestpractices.dev and complete the questionnaire; then add the badge. Cannot be done from the repo alone. |

## Vulnerabilities detail (OSV scan of Cargo.lock, 2026-12-21)

Fixed by dependency bumps (tests green):

- `lru 0.12.5` (RUSTSEC-2026-0002, RUSTSEC-2026-0253 — real
  soundness/UAF issues) via `ratatui 0.29 → 0.30.2`, pulling
  `lru 0.18.5`.
- `z3 0.12.1` (RUSTSEC-2026-0295, optional `z3` feature) →
  `z3 0.21.1`; prover backend ported to the context-free API.

Remaining, all transitive through the **optional `zk` feature**
(arkworks), not in the default build:

- `tracing-subscriber 0.2.25` (RUSTSEC-2025-0055, ANSI log
  poisoning) via `ark-relations`; fix is 0.3.20 but ark pins 0.2.
- `derivative 2.2.0` (RUSTSEC-2024-0388, unmaintained notice) via
  `ark-crypto-primitives`.
- `paste 1.0.15` (RUSTSEC-2024-0436, unmaintained notice) via
  `ark-ff`.

These clear when arkworks updates its dependency tree (or the `zk`
feature is dropped). They stay visible here rather than being
hidden with audit ignores.

## Branch protection — exact settings (repo owner, GitHub UI)

Settings → Branches → Add branch protection rule (or Rulesets →
New ruleset targeting `main`):

1. Branch name pattern: `main`.
2. ✅ Require a pull request before merging
   - Required approvals: `1` (with a solo maintainer this blocks
     self-merge unless "Allow specified actors to bypass" includes
     the owner — see tradeoff below).
   - ✅ Dismiss stale pull request approvals when new commits are
     pushed.
3. ✅ Require status checks to pass before merging
   - Required checks: `Format & Clippy`, `Test (ubuntu-latest)`,
     `Test (macos-latest)`, `Test (windows-latest)`,
     `Analyze (Rust)`.
   - ✅ Require branches to be up to date before merging.
4. ✅ Require conversation resolution before merging.
5. ✅ Do not allow bypassing the above settings — **tradeoff:**
   with this on and 1 required approval, a solo maintainer cannot
   merge their own PRs at all. Practical solo setup: require PR +
   status checks, approvals `0` (or owner bypass allowed), and
   raise approvals to 1 when a second maintainer exists. That
   still gets most Branch-Protection credit and forces every
   change through CI; Code-Review credit needs real second-person
   reviews over time.
6. Also enable, under Settings → Code security: Dependabot alerts
   + security updates, secret scanning + push protection, private
   vulnerability reporting (SECURITY.md assumes it).

Note: direct snapshot pushes to `main` (the current Muse
workflow) will be rejected once "require PR" is on — changes then
go branch → PR → checks → merge.
