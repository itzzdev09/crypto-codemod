"""Build a pull-request body from a fix run.

The body separates what was changed automatically (auto tier) from what needs
a human (agility / guided annotations), includes the CBOM summary, and states
the gate: the PR should only merge if the project's own tests pass.
"""
from __future__ import annotations

from .cbom import summary
from .rewrite import FileResult
from .scan import CryptoFinding


def build_pr_body(findings: list[CryptoFinding], results: list[FileResult]) -> str:
    s = summary(findings)
    auto = [(r.path, c) for r in results for c in r.changes if c.kind == "rewrite"]
    review = [(r.path, c) for r in results for c in r.changes if c.kind == "annotate"]

    lines = [
        "## Post-quantum crypto migration (cryptomod)",
        "",
        f"Found **{s['quantum_vulnerable']}** quantum-vulnerable usages "
        f"across **{len({f.file for f in findings})}** file(s).",
        "",
        "| Tier | Count | What this PR does |",
        "|---|---|---|",
        f"| auto | {s.get('tier:auto', 0)} | rewritten (TLS floor raised, hybrid key exchange enabled) |",
        f"| agility | {s.get('tier:agility', 0)} | annotated: move algorithm behind config, or review |",
        f"| guided | {s.get('tier:guided', 0)} | annotated: needs a protocol-level migration |",
        "",
    ]
    if auto:
        lines += ["### Applied automatically", ""]
        lines += [f"- `{p}:{c.line}` — {c.detail}" for p, c in auto]
        lines.append("")
    if review:
        lines += ["### Needs review (`TODO(pqc)` added, code unchanged)", ""]
        lines += [f"- `{p}:{c.line}` [{c.tier}] — {c.detail}" for p, c in review]
        lines.append("")
    lines += [
        "### Gate",
        "",
        "Merge only if the project's test suite passes. Annotations change no "
        "behaviour; the auto-tier edits raise the minimum TLS version and may "
        "break peers that only speak TLS 1.0/1.1 — the tests are the check.",
        "",
        "Key-establishment targets ML-KEM (hybrid X25519MLKEM768); signature "
        "targets ML-DSA. No algorithm call was swapped automatically.",
    ]
    return "\n".join(lines) + "\n"
