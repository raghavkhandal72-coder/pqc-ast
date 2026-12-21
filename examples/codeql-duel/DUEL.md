# Duel plan — CodeQL vs pqc-ast on one PR (prepared, not executed)

Status: local proof done (see README.md in this directory).
Pushing the branch, opening the PR, and any workflow change need the
repo owner's approval cards and coordination with the main chat,
where earlier feature batches are still being pushed. Nothing here
has been pushed yet.

## Setup

- Branch: `showcase/codeql-duel`
- Branch contents:
  1. This directory (`examples/codeql-duel/`) — fixture + docs.
  2. The constant-folding scanner changes (`src/analysis.rs`,
     `src/scanner.rs`, `tests/codeql_duel.rs`) if not already on main
     by then — without them pqc-ast reports 0 findings on the fixture,
     which is exactly the before/after the duel is meant to show.
  3. CodeQL workflow: add `python` to the language matrix in
     `.github/workflows/codeql.yml` (currently Rust-only; a matrix
     with `build-mode: none` for both languages works). Workflow
     files cannot be pushed by the GitHub App (403) — upload via the
     GitHub web UI / browser route.
  4. A pqc-ast PR job (new workflow or a job in an existing one)
     using this repo's own action with SARIF upload so both bots
     annotate the same PR:

     ```yaml
     permissions:
       contents: read
       security-events: write
     steps:
       - uses: actions/checkout@v7
         with:
           fetch-depth: 0
       - uses: ./  # this repo's action.yml, or the released tag
         with:
           path: examples/codeql-duel
           upload-sarif: "true"
           sarif-category: pqc-ast-duel
           base-ref: origin/main
           fail-on: never   # duel is a showcase, not a gate
     ```

     (`fail-on: never` keeps the check green so the PR thread shows
     annotations, not a red X argument. Drop it if a failing gate is
     the point of a later screenshot.)

## PR draft

Title: `showcase: CodeQL vs pqc-ast bot duel — indirect weak crypto fixture`

Body:

> This PR adds a deliberately indirect weak-crypto fixture
> (`examples/codeql-duel/app.py`): SHA-1 named only by byte codes,
> MD5 via `getattr` on a constructed name, and RSA-1024 loaded by a
> constructed module name behind two wrappers — plus a clean control
> using the same tricks for SHA-256.
>
> Both bots run on this PR: GitHub CodeQL (Python) and pqc-ast
> (SARIF upload). Whatever each bot actually reports is the result —
> no claims are made in advance about what either one misses.
>
> Local pqc-ast result: SHA-1 (app.py:20), MD5 (app.py:31),
> RSA-1024 (app.py:38); clean control clean. This PR is a showcase
> and will be closed without merging the fixture into the example
> tree as production code (or merged as an example, owner's call).

## Comparing the bots

1. Wait for both checks: `Analyze (python)` (CodeQL) and the
   pqc-ast job; confirm SARIF upload succeeded in the job log.
2. Open the PR's Files changed tab — Code Scanning annotations from
   both tools appear inline on `app.py` lines. Also check
   Security → Code scanning, filtered by tool (`CodeQL` vs
   `pqc-ast`) and by this PR's ref.
3. Screenshot the inline annotations side by side (same file, same
   lines). Record exactly: which of SHA-1 / MD5 / RSA-1024 each bot
   flagged, at which line, and whether the clean control stayed
   clean for both.
4. Post the comparison as a PR comment with the screenshot. Wording
   must match the evidence: only say a bot "missed" a case if its
   completed analysis on this PR contains no alert for it.

## Cleanup

- Close the PR without merging (fixture stays available on the
  branch), or merge only the example directory + scanner changes and
  delete the branch. Owner's choice at screenshot time.
- If Python stays in the CodeQL matrix afterwards, that is a real
  improvement for the repo's own Python fixtures — keep it.
- Dismiss/resolve the duel alerts in Code Scanning with reason
  "used in tests" / fixture so the Security tab stays honest.
