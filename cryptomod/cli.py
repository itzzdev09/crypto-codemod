"""cryptomod CLI.

    cryptomod scan src/                  # list quantum-vulnerable crypto usage
    cryptomod scan src/ --write-baseline cryptomod.baseline.json
    cryptomod scan src/ --baseline cryptomod.baseline.json   # fail on new only
    cryptomod cbom src/ -o cbom.json     # emit a CycloneDX CBOM
    cryptomod summary src/               # counts by algorithm and migration tier
    cryptomod score src/ --min 50        # agility score; exit 1 below the floor
    cryptomod fix src/                   # tiered rewrite as a unified diff
    cryptomod fix src/ --apply --pr-body pr.md

Exit codes: 0 clean, 1 findings / below the floor, 2 could not run.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, baseline, sarif
from . import cbom as cbom_mod
from . import rewrite as rewrite_mod
from . import scan as scan_mod
from . import score as score_mod
from .pr import build_pr_body


def _collect(paths: list[str]) -> list[scan_mod.CryptoFinding]:
    seen, out = set(), []
    for p in paths:
        for f in scan_mod.scan_path(p):  # overlapping paths must not double count
            key = (f.file, f.start, f.algo, f.edit)
            if key not in seen:
                seen.add(key)
                out.append(f)
    return out


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = _collect(args.paths)
    if args.write_baseline:
        baseline.write(args.write_baseline, findings)
        print(f"wrote {args.write_baseline}: {len(findings)} accepted finding(s)")
        return 0
    if args.baseline:
        findings = baseline.new_only(args.baseline, findings)
    if args.tier:
        findings = [f for f in findings if f.tier == args.tier]
    if args.format == "json":
        print(json.dumps([f.as_dict() for f in findings], indent=2))
    elif args.format == "sarif":
        print(sarif.dumps([{
            "rule": f.rule, "file": f.file, "line": f.line,
            "level": "error" if f.harvestable else "warning",
            "message": (f"Legacy TLS version; raise the floor to {f.target}." if f.algo == "TLS" else
                        f"{f.algo} {f.use} is quantum-vulnerable; migrate to {f.target}.")
            + (f" {f.note}." if f.note else "")} for f in findings]))
    else:
        for f in findings:
            mark = "QV" if f.quantum_vulnerable else "  "
            print(f"[{mark}] {f.file}:{f.line} {f.lang} {f.algo}/{f.use} "
                  f"-> {f.target} ({f.tier}): {f.snippet}")
        s = cbom_mod.summary(findings)
        print(f"\n{s['total']} finding(s), {s['quantum_vulnerable']} quantum-vulnerable, "
              f"{s['harvest_now_decrypt_later']} exposed to harvest-now-decrypt-later")
    return 1 if any(f.quantum_vulnerable for f in findings) else 0


def _cmd_cbom(args: argparse.Namespace) -> int:
    out = cbom_mod.dumps(_collect(args.paths))
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8", newline="\n")
    else:
        print(out, end="")
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    findings = _collect(args.paths)
    tiers = set(args.tier) if args.tier else None
    by_file: dict[tuple[str, str], list] = {}
    for f in findings:
        by_file.setdefault((f.file, f.lang), []).append(f)

    results = []
    for (path, lang), fs in sorted(by_file.items()):
        r = rewrite_mod.transform_file(path, lang, fs, tiers)
        if r.changed:
            results.append(r)

    if args.apply:
        for r in results:
            rewrite_mod.write_result(r)
    else:
        # bytes, not text: a patch must match each file's own encoding and must
        # not have its \n turned into \r\n by Windows
        patch = b"".join(r.diff().encode(r.encoding) for r in results)
        if args.output:
            Path(args.output).write_bytes(patch)
        elif hasattr(sys.stdout, "buffer"):
            sys.stdout.flush()
            sys.stdout.buffer.write(patch)
        else:
            sys.stdout.write(patch.decode("utf-8", "replace"))

    if args.pr_body:
        Path(args.pr_body).write_text(build_pr_body(findings, results),
                                      encoding="utf-8", newline="\n")

    n_rw = sum(c.kind == "rewrite" for r in results for c in r.changes)
    n_an = sum(c.kind == "annotate" for r in results for c in r.changes)
    verb = "applied to" if args.apply else "proposed for"
    print(f"{n_rw} rewrite(s), {n_an} annotation(s) {verb} {len(results)} file(s)",
          file=sys.stderr)
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    s = score_mod.score(_collect(args.paths))
    print(json.dumps(s.as_dict(), indent=2))
    if args.min is not None and s.score < args.min:
        print(f"score {s.score} is below --min {args.min}", file=sys.stderr)
        return 1
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    print(json.dumps(cbom_mod.summary(_collect(args.paths)), indent=2))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptomod",
        description="Find and migrate quantum-vulnerable crypto (RSA/ECC/DH, legacy TLS).",
        epilog="exit codes: 0 clean, 1 findings / below the floor, 2 could not run")
    parser.add_argument("--version", action="version", version=f"cryptomod {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, help_):
        p = sub.add_parser(name, help=help_)
        p.add_argument("paths", nargs="+")
        p.set_defaults(fn=fn)
        return p

    s = cmd("scan", _cmd_scan, "list crypto usage; exit 1 if quantum-vulnerable")
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--tier", choices=rewrite_mod.TIERS)
    s.add_argument("--baseline", metavar="PATH", help="ignore findings recorded in PATH")
    s.add_argument("--write-baseline", metavar="PATH", help="record current findings and exit")

    c = cmd("cbom", _cmd_cbom, "emit a CycloneDX CBOM")
    c.add_argument("-o", "--output")

    x = cmd("fix", _cmd_fix, "tiered rewrite: diff by default, --apply to write")
    x.add_argument("--apply", action="store_true", help="write changes to files")
    x.add_argument("--tier", action="append", choices=rewrite_mod.TIERS,
                   help="limit to tier(s) (repeatable); default all")
    x.add_argument("-o", "--output", metavar="PATH",
                   help="write the patch to PATH (diff mode) instead of stdout")
    x.add_argument("--pr-body", metavar="PATH", help="write a PR description to PATH")

    sc = cmd("score", _cmd_score, "crypto-agility score (0-100) and grade")
    sc.add_argument("--min", type=int, help="exit 1 if the score is below this")

    cmd("summary", _cmd_summary, "counts by algorithm and migration tier")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:  # legacy Windows code pages cannot print every snippet
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
