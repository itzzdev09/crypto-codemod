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
  cli.py        # [built] cryptomod scan | cbom | summary | fix
  ast/          # [planned] language-native refactors for the agility tier
                #   go/analysis (Go) · OpenRewrite (Java) · libcst (Python)
  score.py      # [planned] crypto-agility score per repo
```

## Usage (find tier)

```bash
pip install -e .                 # no deps

cryptomod scan src/              # list usage; exit 1 if quantum-vulnerable (CI gate)
cryptomod scan src/ --tier auto  # only the safe-to-automate hits
cryptomod cbom src/ -o cbom.json # CycloneDX CBOM
cryptomod summary src/           # counts by algorithm and tier
```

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

## Language order

1. **Go** — `crypto/mlkem` is in the standard library already.
2. **Java** — JDK 24+ ML-KEM APIs.
3. **Python** — once a stable ML-KEM binding is the norm.

## Enhancements

- Show the **CBOM delta** in every PR (what algorithms changed, where).
- A **crypto-agility score** per repo, to rank migration effort.
- Let an LLM draft tier-3 patches, with the project's test suite as the gate.

## Status

Find and fix tiers built and tested across Go/Java/Python (22 tests): scan,
CBOM, tiered rewrite engine, PR body, CLI. Next: language-native AST refactors
so the agility tier can move algorithm choice behind config itself instead of
only annotating, and a GitHub Action that opens the PR.

## License

Apache-2.0.
