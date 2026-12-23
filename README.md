# cryptomod

Finds the cryptography a quantum computer will break — RSA, elliptic curves,
Diffie-Hellman — and **fixes the part that is safe to fix automatically**.
Standard library only, no dependencies.

**[Try it in your browser](https://itzzdev09.github.io/crypto-codemod/)** — the real package, running locally in the page.

![cryptomod showing findings beside the source](docs/preview.png)

## Why

NIST's draft transition plan (IR 8547) deprecates RSA and ECC at common key
sizes after 2030 and disallows them after 2035. Traffic recorded today can be
decrypted later, so key exchange and encryption come first. Most tools stop at a
list. `cryptomod` also writes the patch.

It never swaps an RSA or ECDH call for ML-KEM, though. The API, key sizes,
stored data and the other end of the connection all change, so a blind swap
breaks things. Work is split into three tiers instead:

| Tier | What `fix` does | Behaviour change |
|---|---|---|
| **auto** | raises a TLS floor below 1.2; adds `X25519MLKEM768` to an explicit Go `CurvePreferences` list (Go 1.24+) | the peer must speak TLS 1.2 |
| **agility** | adds a `TODO(pqc)` comment: move the choice behind config, or review a version string | none |
| **guided** | adds a `TODO(pqc)` comment naming the target algorithm and what it affects | none |

## Install

```bash
pip install git+https://github.com/itzzdev09/crypto-codemod@v0.1.0
```

Python 3.11+.

## Use it

```bash
cryptomod scan src/                         # list usage; exit 1 if vulnerable
cryptomod fix src/                          # preview every change as a diff
cryptomod fix src/ --tier auto --apply      # apply only the safe rewrites
cryptomod fix src/ --apply --pr-body pr.md  # everything, plus a PR description
cryptomod cbom src/ -o cbom.json            # CycloneDX 1.6 CBOM
cryptomod score src/ --min 50               # agility score, as a CI floor
```

Adopting it on an existing codebase: record what is there and fail only on new
usage.

```bash
cryptomod scan src/ --write-baseline cryptomod.baseline.json
cryptomod scan src/ --baseline cryptomod.baseline.json
```

Exit codes: `0` clean, `1` findings or below the floor, `2` could not run.
`scan` also takes `--format json` and `--format sarif`. Silence a line with a
`cryptomod:ignore` comment on it or above it.

## What it recognises

Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++ (OpenSSL), C# and Rust:
the standard libraries plus common packages such as `cryptography`,
PyCryptodome, PyNaCl, JWT libraries, WebCrypto, RustCrypto and ring.

Python is parsed, so import aliases and multi-line calls resolve. Other
languages are matched with comments removed and calls allowed to span lines.
Vendored folders (`node_modules`, `vendor`, `target`, …) are skipped.

Signatures map to **ML-DSA**, key exchange and encryption to **ML-KEM**. A bare
`rsa.GenerateKey` could be either; it is resolved from how the same file uses the
key, and reported as `ML-KEM/ML-DSA` when the file does not say.

### Where auto stays out

A TLS version is only rewritten where it is clearly a minimum. The same constant
in a deny list, a comparison or a name table gets a comment, because changing it
there would be wrong. In Python, `SSLContext(PROTOCOL_TLSv1)` becomes
`PROTOCOL_TLS_SERVER` or `PROTOCOL_TLS_CLIENT` depending on the file; the client
form also turns on certificate checks. In Java, `SSLContext.getInstance` moves to
`"TLSv1.3"`, which needs Java 11 or 8u261. Your tests are the gate.

## Score

Each finding is weighted by effort (guided 3, agility 2, auto 1) and the score is
`round(100 / (1 + weighted / 10))`. A clean repo scores 100; ten weighted points
halve it. A ≥ 90, B ≥ 75, C ≥ 50, D ≥ 25, else F.

## CI

```yaml
- uses: itzzdev09/crypto-codemod@v0.1.0
  with:
    paths: "src"
    fail-on-vulnerable: "true"
    baseline: "cryptomod.baseline.json"
```

pre-commit:

```yaml
- repo: https://github.com/itzzdev09/crypto-codemod
  rev: v0.1.0
  hooks: [{ id: cryptomod-scan }]
```

To have it open a pull request, copy
[`examples/migration-pr.yml`](examples/migration-pr.yml).

## Limits

- Outside Python there is no type or data-flow analysis: algorithm names held in
  variables are missed, and unusual wrappers will be too.
- It reads source, not certificates, key files, server config or binaries.
- The agility tier writes a comment; it does not refactor for you.

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q
```

Apache-2.0.
