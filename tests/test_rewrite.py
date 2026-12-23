import shutil
from pathlib import Path

from cryptomod import rewrite, scan
from cryptomod.cli import main as cli_main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _fix(code: str, lang: str, tiers=None) -> tuple[str, list]:
    return rewrite.transform_source(code, lang, scan.scan_source(code, lang), tiers)


# -- auto tier: real, behaviour-preserving rewrites ----------------------
def test_auto_python_tls():
    out, ch = _fix("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\n", "python")
    assert "PROTOCOL_TLS_CLIENT" in out and "TLSv1_1" not in out
    assert [c.kind for c in ch] == ["rewrite"]


def test_auto_go_tls():
    out, _ = _fix("c := &tls.Config{MinVersion: tls.VersionTLS10}\n", "go")
    assert "tls.VersionTLS12" in out and "VersionTLS10" not in out


def test_auto_java_tls():
    out, _ = _fix('SSLContext.getInstance("TLSv1.1");\n', "java")
    assert '"TLSv1.3"' in out and '"TLSv1.1"' not in out


# -- guided / agility: annotate, never rewrite the call ------------------
def test_guided_annotation_python_keeps_code_and_indent():
    code = "def f():\n    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    out, ch = _fix(code, "python")
    lines = out.split("\n")
    assert lines[1].startswith("    # TODO(pqc): RSA key generation")
    assert lines[1].endswith("cryptomod:guided")
    assert "ML-KEM/ML-DSA" in lines[1]   # the file does not say which it is
    assert lines[2] == "    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
    assert [c.kind for c in ch] == ["annotate"]


def test_signature_targets_ml_dsa_not_kem():
    out, _ = _fix("k = ec.generate_private_key(c)\nk.sign(m, ec.ECDSA(h))\n", "python")
    assert "ML-DSA" in out and "X25519MLKEM768" not in out


def test_go_uses_slash_comments():
    out, _ = _fix("k, _ := rsa.GenerateKey(rand.Reader, 2048)\n", "go")
    assert out.startswith("// TODO(pqc):")


def test_annotations_are_ascii():
    for code, lang in [("k, _ := rsa.GenerateKey(r, 2048)\n", "go"),
                       ('KeyPairGenerator.getInstance("RSA");\n', "java"),
                       ("c := elliptic.P256()\n", "go")]:
        out, _ = _fix(code, lang)
        assert out.isascii()


def test_diff_marks_missing_final_newline(tmp_path):
    p = tmp_path / "x.go"
    p.write_bytes(b"c.MinVersion = tls.VersionTLS10")  # no trailing newline
    r = rewrite.transform_file(str(p), "go", scan.scan_path(p))
    d = r.diff()
    assert "\\ No newline at end of file" in d
    assert "-c.MinVersion = tls.VersionTLS10\n" in d and "+c.MinVersion = tls.VersionTLS12\n" in d


def test_patch_output_has_no_crlf(tmp_path):
    work = tmp_path / "src"
    shutil.copytree(EXAMPLES, work)
    patch = tmp_path / "p.patch"
    cli_main(["fix", str(work), "-o", str(patch)])
    data = patch.read_bytes()
    assert data and b"\r" not in data


def test_diff_headers_are_posix(tmp_path):
    p = tmp_path / "x.go"
    p.write_text("c := tls.VersionTLS10\n", encoding="utf-8")
    r = rewrite.transform_file(str(p), "go", scan.scan_path(p))
    header = r.diff().splitlines()[0]
    assert header.startswith("--- a/") and "\\" not in header


def test_agility_annotation_says_config_first():
    out, _ = _fix("c := elliptic.P256()\n", "go")
    assert "behind config" in out and "cryptomod:agility" in out


# -- idempotency ---------------------------------------------------------
def test_second_run_is_a_noop():
    code = (EXAMPLES / "sample.py").read_text(encoding="utf-8")
    once, ch1 = _fix(code, "python")
    twice, ch2 = _fix(once, "python")
    assert ch1 and ch2 == [] and once == twice


def test_tier_filter_auto_only():
    code = (EXAMPLES / "sample.go").read_text(encoding="utf-8")
    out, ch = _fix(code, "go", tiers={"auto"})
    assert all(c.kind == "rewrite" for c in ch)
    assert "TODO(pqc)" not in out


# -- file io -------------------------------------------------------------
def test_crlf_preserved(tmp_path):
    p = tmp_path / "x.go"
    p.write_bytes(b"package main\r\nc.MinVersion = tls.VersionTLS11\r\n")
    fs = scan.scan_path(p)
    r = rewrite.transform_file(str(p), "go", fs)
    rewrite.write_result(r)
    data = p.read_bytes()
    assert b"VersionTLS12" in data
    assert b"\r\n" in data and b"\n" not in data.replace(b"\r\n", b"")


def test_cli_fix_apply_end_to_end(tmp_path, capsys):
    work = tmp_path / "src"
    shutil.copytree(EXAMPLES, work)
    pr = tmp_path / "pr.md"
    assert cli_main(["fix", str(work), "--apply", "--pr-body", str(pr)]) == 0

    after = scan.scan_path(work)
    assert not [f for f in after if f.tier == "auto"]        # legacy TLS gone
    assert [f for f in after if f.quantum_vulnerable]         # calls untouched
    for f in work.glob("*.[!m]*"):   # everything but go.mod
        assert "TODO(pqc)" in f.read_text(encoding="utf-8")

    body = pr.read_text(encoding="utf-8")
    assert "| auto |" in body and "Needs review" in body and "### Gate" in body

    # applying again changes nothing
    snapshot = {f.name: f.read_text(encoding="utf-8") for f in work.iterdir()}
    cli_main(["fix", str(work), "--apply"])
    assert snapshot == {f.name: f.read_text(encoding="utf-8") for f in work.iterdir()}
