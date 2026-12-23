"""What the demo page calls. Also used by build.py, so the results shipped with
the page come from the same code that runs in the browser."""
import json

from cryptomod import cbom, rewrite, scan, score

NAMES = {"python": "app.py", "go": "server.go", "java": "Client.java", "js": "auth.ts",
         "c": "tls.c", "csharp": "Keys.cs", "rust": "keys.rs"}


def check(code: str, lang: str) -> str:
    name = NAMES[lang]
    found = scan.scan_source(code, lang, name, go=(1, 24))
    updated, changes = rewrite.transform_source(code, lang, found)
    s = score.score(found)
    return json.dumps({
        "findings": [f.as_dict() for f in found],
        "patch": rewrite.FileResult(name, code, updated, changes).diff(),
        "cbom": cbom.dumps(found),
        "score": s.score, "grade": s.grade,
        "rewrites": sum(c.kind == "rewrite" for c in changes),
        "notes": sum(c.kind == "annotate" for c in changes),
    })
