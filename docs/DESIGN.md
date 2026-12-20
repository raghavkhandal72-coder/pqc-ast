# Design & Limitations

`pqc-ast` is an inventory scanner, not a proof engine. This document
states exactly how each analysis works and where it stops.

## Architecture

- `src/scanner.rs` — filesystem walk + tree-sitter AST scanning
  (Rust, Python, JS/TS, Go, Java, C#, C, C++). Identifier, type,
  property, and string-literal nodes are matched against the rule
  table in `src/rules.rs` (36 rules). Comments are never inspected.
- `src/analysis.rs` — dataflow-lite: constant propagation, hybrid
  combiner check, buffer/MTU overflow predictor.
- `src/surfaces.rs` — non-code surfaces: PEM, TLS/infra configs,
  lockfiles, SQL columns.
- `src/binary.rs` — `--binary` embedded-string/constant scan and
  source-vs-binary algorithm diff.
- `src/mcp.rs` — `--mcp` stdio JSON-RPC MCP server (2024-11-05),
  tool `pqc_scan`.
- `src/report.rs` — text / JSON / SARIF 2.1.0 / CycloneDX CBOM /
  Markdown. `src/diff.rs`, `src/baseline.rs`, `src/fix.rs` — PR
  diff-only mode, baselines, `--suggest-fix` snippets.

## How each heuristic works (and its limits)

### Constant propagation
Simple literal bindings per file (`#define`, `const/let/var/val/final`,
plain `NAME = <literal>`) are tracked; an identifier bound to `"RSA"`
resolves to the RSA rule at the use site, and one bound to `1024`
feeds parameter extraction (`RSA-1024`). No scope analysis, no
cross-file resolution, no expression evaluation; later bindings win.
Unbound identifiers never produce findings from this pass.

### Hybrid combiner verification
If a file names both classical (X25519/ECDH) and ML-KEM, the scanner
looks for a KDF/combiner call (HKDF, X-Wing, SHA-256/512, BLAKE3, …)
whose ±2-line window references both secret families (or ≥2
`secret` names). Found → `PQC205` hybrid-ok (info); not found →
`PQC113` hybrid-uncombined (warning). Classical-only files get a
downgrade/HNDL note on the classical finding. This is **not** a proof
of correct combining: domain separation and ciphertext/context
binding must be verified manually. A combiner in another file will
false-positive as uncombined.

### Buffer / MTU overflow predictor
Fixed sizes (`[u8; N]`, `char x[N]`, `[N]byte`, `byte[N]`,
`VARCHAR(N)`/`VARBINARY(N)`) on a line with crypto context words
(key/sig/cert/handshake/…) are compared against ML-KEM-768 public
key 1184 B / ciphertext 1088 B and ML-DSA-65 signature 3309 B /
public key 1952 B. Sizes <1500 B with UDP/packet/handshake context
also get an MTU/fragmentation note. Context is same-line only, to
avoid flagging neighbouring unrelated buffers; sizes set via
constants or in other files are missed.

### PEM scan
Base64-decodes each PEM block and scans the DER bytes for algorithm
OID TLVs (rsaEncryption, ecPublicKey, id-Ed25519). Not full X.509
parsing: key size, expiry, and chain are not inspected, and a
coincidental OID byte sequence inside key material could
false-positive.

### Config / lockfile scan
Line-based text scan (comments skipped) for legacy TLS versions,
weak ciphers, and RSA key-exchange suites in nginx/Envoy/HAProxy/
Terraform-style configs; lockfiles flag known legacy crypto package
names as inventory. Presence in a lockfile does not prove the weak
algorithm is reachable.

### Binary scan
Printable-string scan (like `strings`) for known crypto symbol/name
markers plus AES S-box and SHA-1 IV byte constants. No disassembly,
no symbol-table/section parsing, no reachability. Stripped/renamed
symbols are missed; marker strings in docs/resources false-positive.
The source-vs-binary diff lists algorithms found in the binary but
not in the scanned source tree.

## False-positive handling
Segment-aware token matching (`description` ≠ DES), one finding per
rule per line, baselines for grandfathering, `--exclude`/`.pqcignore`,
test dirs skipped by default, and honest severity (info for
post-quantum/strong, low for hybrid-adjacent classical). Findings are
an audit starting point, not a compliance verdict.

## NOT implemented (roadmap, not claimed)
LLVM IR secret-taint / KyberSlash timing verification, Z3/SMT misuse
proving, zkVM-attested CBOMs (SP1/RISC Zero), eBPF runtime telemetry
fusion, LMS/XMSS state-reuse checking, dead-store zeroization
auditing, inter-procedural call-graph/HNDL scoring, deterministic
codemods, and build-graph (Bazel) monorepo analysis. None of these
exist in this codebase today; they are listed so nobody mistakes the
heuristics above for them.
