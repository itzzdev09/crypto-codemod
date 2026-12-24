# cryptomod

[![tests](https://github.com/itzzdev09/crypto-codemod/actions/workflows/tests.yml/badge.svg)](https://github.com/itzzdev09/crypto-codemod/actions/workflows/tests.yml)

Finds the RSA, elliptic-curve and Diffie-Hellman code a quantum computer will
break, in seven languages, and **patches the part that is safe to fix**.
Python 3.11+, no dependencies.

**[Try it in your browser](https://itzzdev09.github.io/crypto-codemod/)**: paste
code and see the findings and the patch. It runs the real package inside the
page, so your code is not uploaded.

![cryptomod showing findings beside the source](docs/preview.png)

## Quick start

```bash
pip install git+https://github.com/itzzdev09/crypto-codemod@v0.1.0
cryptomod scan src/
```

Each finding gives the place, the algorithm, what to move to and how much work
it is. Three of the 19 findings in [`examples/`](examples/):

```text
[QV] examples/sample.go:13 go RSA/encryption -> ML-KEM (guided): _, _ = rsa.EncryptOAEP(...)
[QV] examples/sample.go:14 go ECC/keygen -> ML-KEM/ML-DSA (agility): _ = elliptic.P256()
[  ] examples/sample.go:19 go TLS/transport -> TLS 1.2+ (auto): MinVersion:       tls.VersionTLS10,

19 finding(s), 15 quantum-vulnerable, 8 exposed to harvest-now-decrypt-later
```

`[QV]` means quantum-vulnerable. Then ask for the safe fixes:

```bash
cryptomod fix src/ --tier auto            # preview as a diff
cryptomod fix src/ --tier auto --apply    # write them
```

```diff
-		MinVersion:       tls.VersionTLS10,
-		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
+		MinVersion:       tls.VersionTLS12,
+		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
```

## Why now

NIST's draft transition plan,
[IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), deprecates RSA and ECC at
common key sizes after 2030 and disallows them after 2035. Encrypted traffic
recorded today can be decrypted later, so key exchange and encryption come first.

## What it changes, and what it won't

`cryptomod` never swaps an RSA or ECDH call for ML-KEM. The API, the key sizes,
your stored data and the other end of the connection all change too, so a blind
swap breaks things. Findings are split into three tiers instead:

| Tier | What `fix` does | Behaviour change |
|---|---|---|
| **auto** | raises a TLS minimum below 1.2; adds `X25519MLKEM768` to an explicit Go `CurvePreferences` list (Go 1.24+) | the peer must speak TLS 1.2 |
| **agility** | adds a `TODO(pqc)` comment: move the choice behind config, or review a version string | none |
| **guided** | adds a `TODO(pqc)` comment naming the target algorithm and what it affects | none |

Signatures map to **ML-DSA**, key exchange and encryption to **ML-KEM**. A bare
`rsa.GenerateKey` could be either. It is decided by how the same file uses the
key, and shown as `ML-KEM/ML-DSA` when the file does not say.

<details>
<summary>Details of the auto tier</summary>

A TLS version is rewritten only where it is clearly a minimum. The same constant
in a deny list, a comparison or a name table gets a comment, because changing it
there would be wrong.

- **Python**: `SSLContext(PROTOCOL_TLSv1)` becomes `PROTOCOL_TLS_SERVER` or
  `PROTOCOL_TLS_CLIENT` depending on the file. The client form also turns on
  certificate checks.
- **Java**: `SSLContext.getInstance` moves to `"TLSv1.3"`, which needs Java 11 or
  8u261.

Run your tests before you merge.

</details>

## Commands

| Command | What it does |
|---|---|
| `cryptomod scan PATH...` | list findings; `--format text`, `json` or `sarif` |
| `cryptomod fix PATH...` | show changes as a diff; `--apply` writes them, `-o` saves the patch, `--pr-body` writes a pull request description |
| `cryptomod cbom PATH... -o cbom.json` | write a [CycloneDX](https://cyclonedx.org/capabilities/cbom/) 1.6 CBOM, an inventory of the crypto you use |
| `cryptomod score PATH... --min 50` | score from 0 to 100, with an optional floor for CI |
| `cryptomod summary PATH...` | counts by algorithm and tier |

`scan` and `fix` take `--tier auto`, `agility` or `guided`.

Exit codes: `0` clean, `1` findings or below the floor, `2` could not run.

**Existing codebase?** Record what is already there and fail only on new usage:

```bash
cryptomod scan src/ --write-baseline cryptomod.baseline.json
cryptomod scan src/ --baseline cryptomod.baseline.json
```

**Accepted a finding?** Put a `cryptomod:ignore` comment on the line or above it.

## Languages

Python, Go, Java/Kotlin, JavaScript/TypeScript, C/C++ (OpenSSL), C# and Rust. It
knows the standard libraries plus common packages such as `cryptography`,
PyCryptodome, PyNaCl, JWT libraries, WebCrypto, RustCrypto and ring.

Python is parsed, so import aliases and multi-line calls resolve. The other
languages are matched by pattern, with comments removed and calls allowed to span
lines. Vendored folders (`node_modules`, `vendor`, `target` and similar) are
skipped.

## Run it in CI

```yaml
- uses: actions/checkout@v4
- uses: itzzdev09/crypto-codemod@v0.1.0
  with:
    paths: "src"
    fail-on-vulnerable: "true"
    baseline: "cryptomod.baseline.json"
```

| Input | Default | Meaning |
|---|---|---|
| `paths` | `.` | what to scan, separated by spaces |
| `fail-on-vulnerable` | `false` | fail when quantum-vulnerable code is found |
| `baseline` | none | with the above, fail only on new findings |
| `min-score` | none | fail below this score |
| `cbom` | `cryptomod.cbom.json` | where to write the CBOM |
| `sarif` | none | also write SARIF here, for GitHub code scanning |
| `python-version` | `3.12` | Python to run it with |

As a pre-commit hook:

```yaml
- repo: https://github.com/itzzdev09/crypto-codemod
  rev: v0.1.0
  hooks: [{ id: cryptomod-scan }]
```

To have it open a pull request with the fixes, copy
[`examples/migration-pr.yml`](examples/migration-pr.yml).

## How the score works

Each finding is weighted by effort: guided 3, agility 2, auto 1. The score is
`round(100 / (1 + weighted / 10))`, so a clean repo scores 100 and ten weighted
points halve it. A is 90 and up, B 75, C 50, D 25, and anything lower is F.

## Limits

- Outside Python there is no type or data-flow analysis. Algorithm names held in
  variables are missed, and unusual wrappers will be too.
- It reads source code, not certificates, key files, server config or binaries.
- The agility and guided tiers write comments. They do not refactor for you.

## Development

```bash
git clone https://github.com/itzzdev09/crypto-codemod && cd crypto-codemod
pip install -e ".[dev]"
python -m pytest -q
```

## Related

[modellock](https://github.com/itzzdev09/model-lockfile) pins and scans Hugging
Face models. [mcpfuzz](https://github.com/itzzdev09/mcp-fuzzer) fuzzes MCP servers.

## License

[Apache-2.0](LICENSE)
