# CodeQL vs pqc-ast — Bot Duel fixture

A deliberately tricky showcase: weak crypto that is never named by a
literal identifier or string literal, so a scanner has to actually
resolve what the code builds at runtime.

## The fixture

`app.py` contains three indirect weak-crypto uses:

| Case | Trick | Real algorithm |
|---|---|---|
| `checksum()` | name built from byte codes `[115, 104, 97, 49]` via a local decoder helper, passed through a wrapper | SHA-1 |
| `legacy_fingerprint()` | `getattr(hashlib, _name([109, 100, 53]))` — no literal `md5` anywhere | MD5 |
| `make_signing_key()` | RSA module loaded by constructed name (`importlib.import_module("..." + _name([114, 115, 97]))`), key generation behind two wrappers, size written as `512 * 2` | RSA-1024 |

`clean.py` is the control: the same construction tricks folding to
SHA-256 and a harmless string. It must produce no weak or
quantum-vulnerable finding.

## What pqc-ast reports (verified locally)

```sh
pqc-ast scan examples/codeql-duel --fail-on never
```

```text
app.py
  20:24  [weak/high] SHA-1 (PQC101) — return hashlib.new(algo, data).hexdigest()
  31:23  [weak/high] MD5 (PQC102) — fn = getattr(hashlib, _name([109, 100, 53]))
  38:48  [quantum-vulnerable/critical] RSA [RSA-1024] (PQC001) — "cryptography.hazmat.primitives.asymmetric." + _name([114, 115, 97])

clean.py
  19:24  [strong/info] SHA-256 (PQC302) — return hashlib.new(algo, data).hexdigest()

Summary: 4 findings — 1 quantum-vulnerable, 2 weak, 0 post-quantum, 1 strong
```

This works because the scanner constant-folds string construction:
byte-code lists (`bytes([...]).decode()`), local byte-decoder helpers,
`chr()` chains, `"".join(...)`, hex/base64 decoding, string
concatenation, and simple arithmetic (`512 * 2` → RSA-1024), then
propagates the folded name to its usage site. Runtime-dependent names
(config, environment, network) are never guessed.

## What CodeQL reports

Unknown until the duel PR actually runs — see [DUEL.md](DUEL.md).
CodeQL's Python queries have real dataflow and may well catch some or
all of these; the point of the duel is to publish whatever both bots
actually say on the same PR, side by side, with no rigged claims.
If CodeQL catches everything too, that is the honest result and the
screenshot still shows two independent bots agreeing.

Note: this repo's CodeQL workflow currently analyses Rust only, so
the duel PR must add Python to the CodeQL language matrix (see
DUEL.md) or CodeQL will not look at this fixture at all.
