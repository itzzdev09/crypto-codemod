"""Adopt the gate on an existing codebase: accept today's findings, fail on new ones.

A finding is identified by file, rule and the text of its line — not the line
number — so unrelated edits above it do not make it look new.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .scan import CryptoFinding


def _key(f: CryptoFinding) -> str:
    return f"{f.file.removeprefix('./')}|{f.rule}|{f.snippet}"


def write(path: str, findings: list[CryptoFinding]) -> None:
    counts = dict(sorted(Counter(map(_key, findings)).items()))
    Path(path).write_text(json.dumps({"version": 1, "findings": counts}, indent=2) + "\n",
                          encoding="utf-8", newline="\n")


def new_only(path: str, findings: list[CryptoFinding]) -> list[CryptoFinding]:
    left = Counter(json.loads(Path(path).read_text(encoding="utf-8"))["findings"])
    out = []
    for f in findings:
        if left[_key(f)] > 0:
            left[_key(f)] -= 1
        else:
            out.append(f)
    return out
