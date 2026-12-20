# pqc-ast for VS Code

Inline diagnostics (squiggles) for quantum-vulnerable and weak cryptography,
powered by the [pqc-ast](https://github.com/raghavkhandal72-coder/pqc-ast) CLI.
Supports Rust, Python, JS/TS, Go, Java, C#, C/C++ and Swift.

## Prerequisites

Install the scanner binary first:

```sh
cargo install pqc-ast
# or: brew install raghavkhandal72-coder/tap/pqc-ast
```

## Install (from .vsix)

> Honest note: this extension is **not on the VS Code Marketplace yet** —
> that needs a publisher account. Install from the packaged `.vsix`:

```sh
cd vscode-extension
npm install && npm run compile
npx @vscode/vsce package
code --install-extension pqc-ast-0.1.0.vsix
```

## Features

- Diagnostics from `pqc-ast scan --format json` with severity mapping
  (critical/high → error, medium → warning, low → information).
- Hover: algorithm, classification, rule id and migration guidance.
- Commands: **pqc-ast: Scan Workspace**, **pqc-ast: Scan Current File**.
- Scan on save (debounced, stale runs cancelled), status-bar summary.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `pqcAst.binaryPath` | `pqc-ast` | Path to the binary |
| `pqcAst.scanOnSave` | `true` | Scan current file on save |
| `pqcAst.includeTests` | `false` | Pass `--include-tests` |

## Development

```sh
npm install
npm test        # unit tests for JSON→diagnostic mapping (no VS Code host)
npm run compile # tsc
```
