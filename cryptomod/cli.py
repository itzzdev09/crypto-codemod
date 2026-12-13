"""cryptomod CLI: scan | cbom | summary | fix.

    cryptomod scan src/                  # list quantum-vulnerable crypto usage
    cryptomod cbom src/ -o cbom.json     # emit a CycloneDX CBOM
    cryptomod summary src/               # counts by algorithm and migration tier
    cryptomod score src/ --min 50        # agility score; exit 1 below the floor
    cryptomod fix src/                   # tiered rewrite as a unified diff
    cryptomod fix src/ --apply --pr-body pr.md
"""
from __future__ import annotations

import argparse
import json
import sys

from . import cbom as cbom_mod
from . import rewrite as rewrite_mod
from . import scan as scan_mod
from . import score as score_mod
from .pr import build_pr_body


def _collect(paths: list[str]):
    out = []
    for p in paths:
        out += scan_mod.scan_path(p)
    return out


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = _collect(args.paths)
    if args.tier:
        findings = [f for f in findings if f.tier == args.tier]
    if args.format == "json":
        print(json.dumps([{**f.__dict__, "quantum_vulnerable": f.quantum_vulnerable}
                          for f in findings], indent=2))
    else:
        for f in findings:
            mark = "QV" if f.quantum_vulnerable else "  "
            print(f"[{mark}] {f.file}:{f.line} {f.lang} {f.algo}/{f.use} "
                  f"-> {f.target} ({f.tier}): {f.snippet}")
        s = cbom_mod.summary(findings)
        print(f"\n{s['total']} finding(s), {s['quantum_vulnerable']} quantum-vulnerable")
    return 1 if any(f.quantum_vulnerable for f in findings) else 0


def _cmd_cbom(args: argparse.Namespace) -> int:
    out = cbom_mod.dumps(_collect(args.paths))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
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
        patch = "".join(r.diff() for r in results)
        if args.output:
            # newline="" writes the patch byte-exact (no CRLF translation)
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(patch)
        else:
            try:  # Windows stdout would turn \n into \r\n and break git apply
                sys.stdout.reconfigure(newline="\n")
            except (AttributeError, ValueError):
                pass
            sys.stdout.write(patch)

    if args.pr_body:
        with open(args.pr_body, "w", encoding="utf-8") as fh:
            fh.write(build_pr_body(findings, results))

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cryptomod",
        description="Find quantum-vulnerable crypto (RSA/ECC/DH, legacy TLS).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="list crypto usage; exit 1 if quantum-vulnerable")
    s.add_argument("paths", nargs="+")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--tier", choices=("auto", "agility", "guided"))
    s.set_defaults(fn=_cmd_scan)

    c = sub.add_parser("cbom", help="emit a CycloneDX CBOM")
    c.add_argument("paths", nargs="+")
    c.add_argument("-o", "--output")
    c.set_defaults(fn=_cmd_cbom)

    x = sub.add_parser("fix", help="tiered rewrite: diff by default, --apply to write")
    x.add_argument("paths", nargs="+")
    x.add_argument("--apply", action="store_true", help="write changes to files")
    x.add_argument("--tier", action="append", choices=("auto", "agility", "guided"),
                   help="limit to tier(s) (repeatable); default all")
    x.add_argument("-o", "--output", metavar="PATH",
                   help="write the patch to PATH (diff mode) instead of stdout")
    x.add_argument("--pr-body", metavar="PATH", help="write a PR description to PATH")
    x.set_defaults(fn=_cmd_fix)

    sc = sub.add_parser("score", help="crypto-agility score (0-100) and grade")
    sc.add_argument("paths", nargs="+")
    sc.add_argument("--min", type=int, help="exit 1 if the score is below this")
    sc.set_defaults(fn=_cmd_score)

    g = sub.add_parser("summary", help="counts by algorithm and migration tier")
    g.add_argument("paths", nargs="+")
    g.set_defaults(fn=_cmd_summary)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
