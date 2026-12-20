# Examples

## `vulnerable-app/` — a deliberately vulnerable mini-app

Four small files (Python, Go, JavaScript, Rust) using quantum-vulnerable
and weak crypto, so you can see exactly what `pqc-ast` reports:

```sh
pqc-ast scan examples/vulnerable-app
```

Real output (trimmed — migration hints shortened with `…`):

```text
pqc-ast scan of examples/vulnerable-app (4 files scanned, 0 skipped)

app.py
  4:55  [quantum-vulnerable/critical] RSA (PQC001) — from cryptography.hazmat.primitives.asymmetric import rsa, ec
      → Migrate RSA key establishment to ML-KEM (FIPS 203), …
  8:5  [quantum-vulnerable/critical] RSA (PQC001) — rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  14:20  [weak/high] MD5 (PQC102) — return hashlib.md5(data).hexdigest()
      → Replace MD5 with SHA-256 or SHA-384; …

index.js
  4:7  [quantum-vulnerable/high] ECDH (PQC003) — const ecdh = crypto.createECDH("prime256v1");
  7:33  [weak/high] MD5 (PQC102) — const hash = crypto.createHash("md5").update("hello").digest("hex");

lib.rs
  2:5  [quantum-vulnerable/critical] RSA (PQC001) — use rsa::RsaPrivateKey;
  3:5  [quantum-vulnerable/medium] X25519 (PQC004) — use x25519_dalek::StaticSecret;
      → X25519 alone is classical-only: combine it with ML-KEM-768 …

main.go
  4:2  [weak/high] DES (PQC104) — "crypto/des"
  5:2  [quantum-vulnerable/high] ECDSA (PQC002) — "crypto/ecdsa"
  8:2  [weak/high] SHA-1 (PQC101) — "crypto/sha1"

Summary: 20 findings — 14 quantum-vulnerable, 6 weak, 0 post-quantum, 0 strong
Quantum readiness: 0% of findings are post-quantum or strong classical
Migration priority (severity-weighted):
  RSA                 5 findings  score 50
  …
Crypto inventory: DES×2, EC (NIST curve)×3, ECDH×3, ECDSA×2, MD5×2, RSA×5, SHA-1×2, X25519×1
```

Exit code is `1` because quantum-vulnerable crypto was found
(`--fail-on vulnerable` is the default).

Try the other formats on the same sample:

```sh
# CBOM inventory (CycloneDX 1.6) — what a crypto audit asks for
pqc-ast scan examples/vulnerable-app --format cbom --output cbom.json

# SARIF for GitHub Code Scanning
pqc-ast scan examples/vulnerable-app --format sarif --output results.sarif

# Inventory-only run that never fails CI
pqc-ast scan examples/vulnerable-app --fail-on never

# Markdown report for a PR comment
pqc-ast scan examples/vulnerable-app --format markdown -o report.md

# Grandfather today's findings; CI then fails only on new crypto
pqc-ast scan . --write-baseline baseline.json
pqc-ast scan . --baseline baseline.json --fail-on weak
```

Note what is *not* flagged: comments mentioning crypto, and identifiers
that merely contain a rule name as a substring (segment-aware matching).
What *is* a known boundary: crypto hidden behind innocently-named
wrappers or chosen by runtime config — see *Honest limitations* in the
main README.
