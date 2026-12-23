"""Build the parts of the demo page that come from the package.

    python docs/build.py            then serve docs/ with any static server

Writes package.zip (the source the page runs) and samples.json (real results
for the examples, so the page is useful before Python has been fetched).
"""
import json
import sys
import zipfile
from pathlib import Path

DOCS = Path(__file__).resolve().parent
ROOT = DOCS.parent
sys.path[:0] = [str(ROOT), str(DOCS)]

import bridge  # noqa: E402

SAMPLES = {"go": "sample.go", "python": "sample.py", "js": "sample.ts", "java": "Sample.java"}

with zipfile.ZipFile(DOCS / "package.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted((ROOT / "cryptomod").glob("*.py")):
        z.write(f, f"cryptomod/{f.name}")
    z.write(DOCS / "bridge.py", "bridge.py")

out = {}
for lang, name in SAMPLES.items():
    code = (ROOT / "examples" / name).read_text(encoding="utf-8").strip() + "\n"
    out[lang] = {"code": code, "result": json.loads(bridge.check(code, lang))}
(DOCS / "samples.json").write_text(json.dumps(out), encoding="utf-8")
print("built package.zip and samples.json")
