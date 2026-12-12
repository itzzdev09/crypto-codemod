"""The three-tier rewrite engine.

  auto     real, behaviour-preserving source edits — raise a legacy TLS floor
           to a modern version / negotiate-best. Safe to apply unattended.
  agility  insert a reviewable ``TODO(pqc)`` annotation suggesting the
           algorithm be moved behind config before any swap. No behaviour change.
  guided   insert a ``TODO(pqc)`` annotation for a protocol-touching change
           (RSA/ECC/DH key material). Never rewrites the call — a blind swap to
           ML-KEM would break key sizes, wire formats and the peer.

Everything is span/line based (stdlib only); annotations are idempotent, so
re-running never stacks duplicate comments. Output is a unified diff; the
caller decides whether to apply it (with the project's tests as the gate).
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

from .scan import CryptoFinding

_COMMENT = {"go": "//", "java": "//", "python": "#"}

# auto-tier, behaviour-preserving TLS fixes, per language
_AUTO_TLS: dict[str, list[tuple[str, str]]] = {
    "python": [(r"PROTOCOL_TLSv1_1", "PROTOCOL_TLS_CLIENT"),
               (r"PROTOCOL_TLSv1(?![_\d])", "PROTOCOL_TLS_CLIENT")],
    "go": [(r"VersionTLS11", "VersionTLS12"),
           (r"VersionTLS10", "VersionTLS12")],
    "java": [(r'"TLSv1\.1"', '"TLSv1.3"'),
             (r'"TLSv1"', '"TLSv1.3"')],
}

_HYBRID = "hybrid X25519MLKEM768"


@dataclass
class Change:
    line: int
    tier: str
    kind: str   # "rewrite" | "annotate"
    detail: str


@dataclass
class FileResult:
    path: str
    original: str
    updated: str
    changes: list[Change] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.original != self.updated

    def diff(self) -> str:
        from pathlib import PurePath
        p = PurePath(self.path).as_posix()  # git apply needs forward slashes
        out: list[str] = []
        for line in difflib.unified_diff(
            self.original.splitlines(keepends=True),
            self.updated.splitlines(keepends=True),
            fromfile=f"a/{p}", tofile=f"b/{p}",
        ):
            if line.endswith("\n"):
                out.append(line)
            else:  # difflib omits git's marker for a missing final newline
                out.append(line + "\n\\ No newline at end of file\n")
        return "".join(out)


def _auto_fix(line: str, lang: str) -> str | None:
    new = line
    for rx, repl in _AUTO_TLS.get(lang, []):
        new = re.sub(rx, repl, new)
    return new if new != line else None


def _annotation(line: str, f: CryptoFinding) -> str:
    indent = line[: len(line) - len(line.lstrip())]
    c = _COMMENT.get(f.lang, "#")
    extra = f" ({_HYBRID})" if f.use in ("key-exchange", "encryption") else ""
    if f.tier == "agility":
        action = f"move algorithm choice behind config, then migrate to {f.target}{extra}"
    else:
        action = f"migrate to {f.target}{extra}; changes key sizes / wire format"
    # ASCII only: this text lands in other people's source files, and some
    # toolchains (e.g. javac on a non-UTF-8 platform encoding) reject non-ASCII.
    return (f"{indent}{c} TODO(pqc): {f.algo} {f.use} is quantum-vulnerable - "
            f"{action}. cryptomod:{f.tier}")


def transform_source(
    text: str, lang: str, findings: list[CryptoFinding], tiers: set[str] | None = None,
) -> tuple[str, list[Change]]:
    tiers = tiers or {"auto", "agility", "guided"}
    lines = text.split("\n")
    autofix: dict[int, str] = {}
    annos: dict[int, tuple[str, CryptoFinding]] = {}

    for f in findings:
        if f.tier not in tiers:
            continue
        idx = f.line - 1
        if idx < 0 or idx >= len(lines):
            continue
        if f.tier == "auto":
            nl = _auto_fix(lines[idx], lang)
            if nl is not None:
                autofix[idx] = nl
        else:
            annos[idx] = (_annotation(lines[idx], f), f)

    changes: list[Change] = []
    out: list[str] = []
    for i, line in enumerate(lines):
        if i in annos:
            comment, f = annos[i]
            already = i > 0 and "cryptomod:" in lines[i - 1]
            if not already:
                out.append(comment)
                changes.append(Change(f.line, f.tier, "annotate",
                                      f"{f.algo} {f.use} -> {f.target}"))
        if i in autofix:
            out.append(autofix[i])
            changes.append(Change(i + 1, "auto", "rewrite", "TLS version raised"))
        else:
            out.append(line)
    return "\n".join(out), changes


def transform_file(
    path: str, lang: str, findings: list[CryptoFinding], tiers: set[str] | None = None,
) -> FileResult:
    # newline="" keeps the file's own line endings; we normalise to \n for the
    # transform and restore CRLF afterwards so --apply never churns endings.
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        raw = fh.read()
    eol = "\r\n" if "\r\n" in raw else "\n"
    updated, changes = transform_source(raw.replace("\r\n", "\n"), lang, findings, tiers)
    if eol != "\n":
        updated = updated.replace("\n", eol)
    return FileResult(path=path, original=raw, updated=updated, changes=changes)


def write_result(result: FileResult) -> None:
    with open(result.path, "w", encoding="utf-8", newline="") as fh:
        fh.write(result.updated)
