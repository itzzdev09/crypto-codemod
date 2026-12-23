"""The three-tier rewrite engine.

  auto     real source edits with a known-safe form: raise a TLS floor, or add
           the hybrid X25519MLKEM768 group to an explicit Go curve list
  agility  insert a ``TODO(pqc)`` comment: put the choice behind config first
  guided   insert a ``TODO(pqc)`` comment for a change that touches key
           material. The call is never rewritten — a blind swap to ML-KEM would
           break key sizes, wire formats and the peer.

Edits are byte spans recorded by the scanner, so nothing else in the file
moves: line endings and encoding are preserved. Comments are idempotent and
are never placed inside a multi-line string or after a line continuation.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from pathlib import PurePath

from .scan import HYBRID, CryptoFinding, _lex, read_source

TIERS = ("auto", "agility", "guided")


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
    encoding: str = "utf-8"

    @property
    def changed(self) -> bool:
        return self.original != self.updated

    def diff(self) -> str:
        p = PurePath(self.path).as_posix()  # git apply needs forward slashes
        split = re.compile(r"[^\n]*\n|[^\n]+$").findall  # only \n ends a diff line
        out: list[str] = []
        for line in difflib.unified_diff(split(self.original), split(self.updated),
                                         fromfile=f"a/{p}", tofile=f"b/{p}"):
            if line.endswith("\n"):
                out.append(line)
            else:  # difflib omits git's marker for a missing final newline
                out.append(line + "\n\\ No newline at end of file\n")
        return "".join(out)


def _annotation(f: CryptoFinding) -> str:
    # ASCII only: this text lands in other people's source files, and some
    # toolchains (e.g. javac on a non-UTF-8 platform encoding) reject non-ASCII.
    if f.algo == "TLS":
        body = "legacy TLS version - raise to TLS 1.2 or later if this is a floor"
    else:
        use = "key generation" if f.use == "keygen" else f.use
        target = f.target
        if f.harvestable and HYBRID not in target:
            target += f" (hybrid {HYBRID})"
        if f.note:
            action = f.note
        elif f.tier == "agility":
            action = f"move algorithm choice behind config, then migrate to {target}"
        else:
            action = f"migrate to {target}; changes key sizes / wire format"
        body = f"{f.algo} {use} is quantum-vulnerable - {action}"
    text = f"TODO(pqc): {body}. cryptomod:{f.tier}"
    if f.lang == "python":
        return f"# {text}"
    return f"/* {text} */" if f.lang == "c" else f"// {text}"


def transform_source(
    text: str, lang: str, findings: list[CryptoFinding], tiers: set[str] | None = None,
) -> tuple[str, list[Change]]:
    tiers = tiers or set(TIERS)
    edits: list[tuple[int, int, str]] = []
    changes: list[Change] = []
    _, strings = _lex(text, lang)
    noted: set[int] = set()

    for f in findings:
        if f.tier not in tiers:
            continue
        if f.tier == "auto":
            if f.edit:
                edits.append(f.edit)
                changes.append(Change(f.line, "auto", "rewrite",
                                      "TLS version raised" if f.algo == "TLS"
                                      else f"hybrid {HYBRID} key exchange enabled"))
            continue

        at = text.rfind("\n", 0, f.start) + 1
        while True:  # climb out of multi-line strings and line continuations
            inside = next((s for s, e in strings if s < at < e), None)
            if inside is not None:
                at = text.rfind("\n", 0, inside) + 1
            elif at and text[:at].rstrip("\r\n").endswith("\\"):
                at = text.rfind("\n", 0, at - 1) + 1
            else:
                break
        above = text[text.rfind("\n", 0, max(at - 1, 0)) + 1:at]
        if at in noted or (at and "cryptomod:" in above):
            continue
        noted.add(at)
        indent = re.compile(r"\ufeff?[ \t]*").match(text, at).group()
        eol = "\r\n" if "\r\n" in text[at:at + 5000] or "\r\n" in above else "\n"
        pos = at + indent.count("\ufeff")
        edits.append((pos, pos, f"{indent.lstrip(chr(0xFEFF))}{_annotation(f)}{eol}"))
        changes.append(Change(f.line, f.tier, "annotate", f"{f.algo} {f.use} -> {f.target}"))

    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text, changes


def transform_file(
    path: str, lang: str, findings: list[CryptoFinding], tiers: set[str] | None = None,
) -> FileResult:
    raw, encoding = read_source(path)
    updated, changes = transform_source(raw, lang, findings, tiers)
    return FileResult(path, raw, updated, changes, encoding)


def write_result(result: FileResult) -> None:
    with open(result.path, "wb") as fh:
        fh.write(result.updated.encode(result.encoding))
