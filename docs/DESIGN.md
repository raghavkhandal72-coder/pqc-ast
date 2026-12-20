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

## Round 4: research-grade modes — exact scope

### Swift
tree-sitter-swift grammar; CryptoKit (`Curve25519`, `P256`/`P384`,
`Insecure.MD5/SHA1`), CommonCrypto (`CC_SHA1`, `kCCAlgorithmDES/RC4`),
Security.framework (`SecKeyCreateRandomKey`, `kSecAttrKeyTypeRSA`)
match through the segment-aware rule table. Same identifier-matching
limits as every other language.

### LLVM IR secret-taint (`src/llvm.rs`, PQC401–404)
Textual IR parser-lite: `define` blocks, SSA defs/uses. Secret
sources are name-based (args/values matching `secret|sk|private|
decaps|nonce|key_material`, extendable via `--secret-pattern`; short
patterns must match a whole segment so `%mask` is not a source) plus
results of known decapsulation calls. Taint propagates through
arithmetic/bitwise/`phi`/`select`/casts/`icmp`/loads. Sinks: secret
`sdiv/udiv/srem/urem` (KyberSlash class), secret `br i1`, secret
`getelementptr` index / store pointer, secret `select` condition
(info). Findings carry the taint path. Verified against a real
clang-23-generated `.ll` fixture (`tests/fixtures/llvm/kyberslash.ll`,
provenance in header) plus hand-written branch/clean fixtures; the
clean constant-time fixture yields zero findings.
Limits: intra-procedural only, name-based sources (unnamed `%0`
secrets are missed unless derived from a named source), no alias
analysis, no inter-procedural propagation. A lint with a taint path,
not a constant-time proof.

### Constraint prover (`src/prover.rs`, `--prove`)
A small real DPLL SAT solver (unit propagation + model extraction)
over a boolean abstraction of facts extracted from source text
(hybrid present, classical fallback branch, KDF binding, AEAD,
nonce constant/random/counter — each with file:line evidence).
Properties: "no silent classical downgrade"
(downgrade ↔ fallback ∧ ¬kdf_binding ∧ classical) and "AEAD nonce
never reused" (reuse ↔ aead ∧ constant ∧ ¬random ∧ ¬counter).
Refutation prints a concrete counterexample assignment; proof means
no assignment consistent with the extracted facts violates the
property. This is NOT Z3: no bit-vectors/arithmetic/full CFG. A z3
binary, if present, is detected and reported, but the built-in
solver runs; an SMT backend is roadmap. Absence of a fact pattern is
recorded as false, so proofs are only as complete as extraction.

### Attested CBOM (`src/attest.rs`, `--attest-cbom`)
SHA-256 Merkle root over per-file leaves
`SHA256(path || content_sha256 || canonical findings)`, plus commit
SHA (git HEAD when available), policy, counts, timestamp. The
attestation contains hashes/counts only — no source.
`--verify-attestation` rescans and recomputes (tamper test in
integration suite); `--inclusion-proof <relpath>` emits a Merkle
inclusion proof verifiable against the root.
This is a hash-commitment attestation: tamper-evident and
source-private, but NOT zero-knowledge — it does not prove correct
scanning to a party who cannot rescan. zkVM (RISC Zero/SP1) proofs
remain roadmap.

### eBPF + runtime correlation (`ebpf/`, `src/runtime.rs`)
`ebpf/tls_uprobe.c`: real eBPF uprobes on OpenSSL
(`SSL_read/write`, `EVP_DigestInit_ex`, `EVP_EncryptInit_ex`,
`RSA_generate_key_ex`, `EVP_PKEY_keygen_init`), ring-buffer events,
freestanding (vendored minimal definitions). Compile-verified with
clang 23 `-target bpf` (6 uprobe sections); NOT loaded/run in the
dev sandbox (no CAP_BPF) and pqc-ast never loads it — see
`ebpf/README.md` for loader steps and limits (EVP name resolution is
loader-side; x86-64 arg registers).
`--runtime-log <file>` fully works today: parses TLS handshake /
OpenSSL trace / eBPF JSON lines into observed algorithms and
correlates with static findings into confirmed-at-runtime,
static-only, and runtime-only (the dangerous gap) buckets.

## NOT implemented (roadmap, not claimed)
Full Z3/SMT proving (bit-precise), zkVM-attested CBOMs (SP1/RISC
Zero), inter-procedural LLVM taint / alias analysis, LMS/XMSS
state-reuse checking, dead-store zeroization auditing,
inter-procedural call-graph/HNDL scoring, deterministic codemods,
and build-graph (Bazel) monorepo analysis. The round-4 modes above
are deliberately scoped subsets of the first four; none should be
mistaken for the full research-grade versions.
