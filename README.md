# cryptomod

A **crypto-agility codemod** — not just a scanner. It finds where classical
crypto (RSA/ECC/DH) is used, and where it *can*, rewrites the code and opens a
pull request toward hybrid post-quantum (ML-KEM).

## The problem

The hard part of the quantum migration isn't picking an algorithm — it's that
most codebases can't change crypto quickly or at all. Scanners that *list*
usage exist (pqc-check, post-quantum-ready, IBM CBOMkit); a tool that *fixes*
it does not. NIST IR 8547 proposes deprecating RSA/ECC key sizes after 2030 and
disallowing them after 2035, so the inventory-only tools leave the actual work
undone.

## Why a blind swap is wrong (and the design that follows)

RSA/ECDH cannot be dropped in for ML-KEM at the call site: the API shape is
different (encapsulate/decapsulate vs encrypt/sign), keys and ciphertexts are
far larger, and stored data, wire formats and the *peer* all change. So
`cryptomod` works in three tiers, from safe-to-automate to human-in-the-loop:

1. **Auto-fix** — enable hybrid `X25519MLKEM768` in TLS config where the
   runtime already supports it (Go 1.24+, OpenSSL 3.5), plus key-size bumps.
   Behavior-preserving; land automatically.
2. **Agility refactor** — move the algorithm choice behind config / a provider
   interface so a future swap is a one-line change. No behavior change; the
   project's own tests prove it.
3. **Guided PR** — for anything touching the protocol, open a PR with migration
   notes and `TODO`s, gated on the project's tests passing. Never silently
   rewrite a wire format.

## Architecture

```
cryptomod/
  scan.py       # [built] multi-language crypto-usage finder (RSA/ECC/DH, legacy TLS)
  cbom.py       # [built] CycloneDX 1.6 CBOM emit + summary for PR bodies
  rewrite.py    # [built] three-tier engine: auto rewrites, agility/guided annotations, git-applyable diff
  pr.py         # [built] PR body: applied vs needs-review, CBOM summary, test gate
  score.py      # [built] crypto-agility score (0-100) and grade
  cli.py        # [built] cryptomod scan | cbom | summary | score | fix
```

## Usage (find tier)

```bash
pip install -e .                 # no deps

cryptomod scan src/              # list usage; exit 1 if quantum-vulnerable (CI gate)
cryptomod scan src/ --tier auto  # only the safe-to-automate hits
cryptomod cbom src/ -o cbom.json # CycloneDX CBOM
cryptomod summary src/           # counts by algorithm and tier
cryptomod score src/ --min 50    # agility score; exit 1 below the floor
```

The score weights each finding by the effort its tier implies (guided 3,
agility 2, auto 1) and computes `round(100 / (1 + weighted / 10))`: a clean
repo scores 100 and ten weighted points halve it. Grades: A ≥ 90, B ≥ 75,
C ≥ 50, D ≥ 25, else F.

Each hit is classified by algorithm, use (key-exchange / signature /
encryption / transport), PQC target (**ML-KEM** for key establishment,
**ML-DSA** for signatures — so a blind "everything → ML-KEM" rewrite is never
suggested) and migration tier.

## Usage (fix tier)

```bash
cryptomod fix src/                         # unified diff to stdout (git-applyable)
cryptomod fix src/ -o pqc.patch            # write the patch to a file
cryptomod fix src/ --tier auto --apply     # only the safe TLS rewrites, in place
cryptomod fix src/ --apply --pr-body pr.md # everything + a PR description
```

What each tier does to your code:

| Tier | Edit | Behaviour change |
|---|---|---|
| auto | rewrites legacy TLS: Go `VersionTLS10/11` → `VersionTLS12`, Python `PROTOCOL_TLSv1(_1)` → `PROTOCOL_TLS_CLIENT`, Java `"TLSv1(.1)"` → `"TLSv1.3"` | raises the TLS floor; peers stuck on 1.0/1.1 break — the tests are the gate |
| agility | inserts `TODO(pqc)`: move algorithm choice behind config first | none |
| guided | inserts `TODO(pqc)`: migrate to ML-KEM (hybrid X25519MLKEM768) or ML-DSA; notes key-size / wire-format impact | none |

The engine never swaps an RSA/ECC/DH call automatically. Annotations are
ASCII-only and idempotent (re-running adds nothing), file line endings are
preserved, and the patch output applies cleanly with `git apply`.

## GitHub Action

[`action.yml`](action.yml) emits the CBOM, writes the score and findings to
the job summary, and gates on `fail-on-vulnerable` and/or `min-score`:

```yaml
- uses: itzzdev09/crypto-codemod@main
  with:
    paths: "src"
    min-score: "50"
- uses: actions/upload-artifact@v4
  with: { name: cbom, path: cryptomod.cbom.json }
```

Sample: [`.github/workflows/cryptomod.yml`](.github/workflows/cryptomod.yml).
The test suite runs on Python 3.11–3.13 via [`tests.yml`](.github/workflows/tests.yml).

## Limits

- Detection is line/regex based: calls split across lines, aliased imports and
  algorithm names held in variables are missed. Comments are stripped, strings
  are not parsed.
- Go, Java/Kotlin and Python only.
- The agility tier annotates; it does not refactor. Moving algorithm choice
  behind config automatically needs language-native tooling (go/analysis,
  OpenRewrite, libcst) and is out of scope for this stdlib-only tool.
- No algorithm call is ever swapped for ML-KEM / ML-DSA automatically — by design.

## License

Apache-2.0.
