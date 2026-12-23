"""What must be found, what must be left alone, and edits that must stay valid."""
import ast
import json
import re
from pathlib import Path

import pytest

from cryptomod import cbom, rewrite, scan
from cryptomod.cli import main


def hits(code, lang, **kw):
    return [(f.algo, f.use, f.tier) for f in scan.scan_source(code, lang, **kw)]


def fix(code, lang, **kw):
    return rewrite.transform_source(code, lang, scan.scan_source(code, lang, **kw))[0]


# -- detection -----------------------------------------------------------
@pytest.mark.parametrize("lang,code,expect", [
    ("python", "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
               "k = r.generate_private_key(\n    65537,\n    2048)\n", ("RSA", "keygen", "guided")),
    ("python", "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
               "X25519PrivateKey.generate()\n", ("ECC", "key-exchange", "guided")),
    ("python", "from Crypto.PublicKey import RSA\nRSA.generate(2048)\n", ("RSA", "keygen", "guided")),
    ("python", "jwt.encode(p, k, algorithm='RS256')\n", ("RSA", "signature", "agility")),
    ("python", "jwt.decode(t, k, algorithms=['HS256', 'ES256'])\n", ("ECC", "signature", "agility")),
    ("python", "print 'py2'\nk = rsa.generate_private_key(1, 2)\n", ("RSA", "keygen", "guided")),
    ("go", "k := ed25519.Sign(p, m)\n", ("ECC", "signature", "guided")),
    ("go", "c := ecdh.X25519()\n", ("ECC", "key-exchange", "guided")),
    ("java", 'Signature.getInstance("SHA256withRSA");\n', ("RSA", "signature", "guided")),
    ("java", 'SignatureAlgorithm a = new RsaAlg("SHA256withRSA", 256);\n', ("RSA", "signature", "guided")),
    ("java", "Jwts.builder().signWith(key, Jwts.SIG.ES256);\n", ("ECC", "signature", "agility")),
    ("go", "t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)\n", ("RSA", "signature", "agility")),
    ("java", 'KeyAgreement.getInstance(\n    "ECDH");\n', ("ECC", "key-exchange", "guided")),
    ("js", "crypto.generateKeyPairSync('rsa', {})\n", ("RSA", "keygen", "guided")),
    ("js", 'subtle.generateKey({ name: "ECDH", namedCurve: "P-256" })\n',
     ("ECC", "key-exchange", "guided")),
    ("js", "jwt.sign(p, k, { algorithm: 'ES256' })\n", ("ECC", "signature", "agility")),
    ("c", "RSA *r = RSA_generate_key(2048, 3, 0, 0);\n", ("RSA", "keygen", "guided")),
    ("c", 'SSL_CTX_set1_groups_list(ctx, "X25519:P-256");\n', ("ECC", "key-exchange", "agility")),
    ("csharp", "using var e = ECDiffieHellman.Create();\n", ("ECC", "key-exchange", "guided")),
    ("rust", "let k = RsaPrivateKey::new(&mut rng, 2048)?;\n", ("RSA", "keygen", "guided")),
    ("rust", "use x25519_dalek::EphemeralSecret;\n", ("ECC", "key-exchange", "guided")),
])
def test_found(lang, code, expect):
    assert expect in hits(code, lang)


@pytest.mark.parametrize("lang,code", [
    ("go", "/* rsa.GenerateKey(r, 2048)\n   ecdsa.Sign(x) */\n"),
    ("java", '/** Use {@code KeyPairGenerator.getInstance("RSA")}. */\n'),
    ("python", '"""rsa.generate_private_key(1, 2)"""\n'),
    ("python", "s = 'rsa.generate_private_key'\n"),
    ("js", "// createECDH('p256')\n"),
    ("js", "jwt.sign(p, k, { algorithm: 'HS256' })\n"),
    ("java", 'MessageDigest.getInstance("SHA-256");\n'),
    ("c", 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");\n'),
    ("go", "k := rsa.GenerateKey(r, 2048) // cryptomod:ignore test key\n"),
    ("python", "# cryptomod:ignore\nk = rsa.generate_private_key(1, 2)\n"),
])
def test_left_alone(lang, code):
    assert hits(code, lang) == []


def test_url_in_a_string_does_not_hide_the_rest_of_the_line():
    assert hits('u := "https://x"; k := rsa.SignPSS(a)\n', "go") == [("RSA", "signature", "guided")]


def test_key_purpose_comes_from_the_file():
    gen = "k := rsa.GenerateKey(r, 2048)\n"
    use = lambda extra: scan.scan_source(gen + extra, "go")[0]  # noqa: E731
    assert use("").target == "ML-KEM/ML-DSA"
    assert use("rsa.SignPSS(k)\n").target == "ML-DSA"
    assert use("rsa.EncryptOAEP(k)\n").target == "ML-KEM"
    assert use("rsa.SignPSS(k)\nrsa.EncryptOAEP(k)\n").target == "ML-KEM/ML-DSA"


def test_tls_groups_do_not_decide_what_a_key_is_for():
    code = "c.CurvePreferences = []tls.CurveID{tls.X25519}\nk := elliptic.P256()\n"
    assert scan.scan_source(code, "go")[1].use == "keygen"


def test_import_is_only_reported_without_a_use():
    imp = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    assert [f.line for f in scan.scan_source(imp + "def f(k: rsa.RSAPublicKey): ...\n", "python")] == [1]
    assert [f.line for f in scan.scan_source(imp + "rsa.generate_private_key(1, 2)\n", "python")] == [2]


def test_no_rule_is_skipped_by_the_quick_filter(monkeypatch):
    src = (Path(__file__).parent / "test_accuracy.py").read_text(encoding="utf-8")
    codes = [ast.literal_eval(m) for m in re.findall(r"""("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')""", src)]
    langs = [*scan.RULES, "python"]
    quick = [hits(c, x) for c in codes for x in langs]
    monkeypatch.setattr(scan, "_HINTS", ("",))
    assert quick == [hits(c, x) for c in codes for x in langs]


# -- auto tier: only where the rewrite is right --------------------------
@pytest.mark.parametrize("lang,code", [
    ("go", 'var names = map[uint16]string{tls.VersionTLS10: "1.0", tls.VersionTLS12: "1.2"}\n'),
    ("go", "switch v {\ncase tls.VersionTLS11:\n}\n"),
    ("java", 'Set<String> disabled = Set.of("TLSv1", "TLSv1.1");\n'),
    ("java", 'if (p.equals("TLSv1")) reject();\n'),
    ("python", "if v == ssl.TLSVersion.TLSv1: reject()\n"),
    ("js", "const banned = ['TLSv1', 'TLSv1.1'];\n"),
])
def test_version_mentions_that_are_not_a_floor_keep_their_code(lang, code):
    out = fix(code, lang)
    assert "\n".join(x for x in out.split("\n") if "TODO(pqc)" not in x) == code
    assert all(t == "agility" for _, _, t in hits(code, lang))


@pytest.mark.parametrize("lang,code,expect", [
    ("python", "c.minimum_version = ssl.TLSVersion.TLSv1\n", "c.minimum_version = ssl.TLSVersion.TLSv1_2\n"),
    ("python", "c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nc.wrap_socket(s, server_side=True)\n",
     "c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.wrap_socket(s, server_side=True)\n"),
    ("java", 's.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2"});\n',
     's.setEnabledProtocols(new String[] {"TLSv1.2"});\n'),
    ("js", "tls.connect({ minVersion: 'TLSv1' })\n", "tls.connect({ minVersion: 'TLSv1.2' })\n"),
    ("c", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);\n",
     "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n"),
    ("rust", "b.min_protocol_version(Some(Protocol::Tlsv10));\n",
     "b.min_protocol_version(Some(Protocol::Tlsv12));\n"),
])
def test_floor_is_raised(lang, code, expect):
    assert fix(code, lang) == expect


def test_go_hybrid_key_exchange_needs_go_1_24():
    code = "c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
    out = fix(code, "go", go=(1, 24))
    assert "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}" in out
    assert hits(out, "go", go=(1, 24)) == []
    old = fix(code, "go", go=(1, 21))
    assert "once go.mod says go 1.24" in old and old.endswith(code)


def test_go_version_is_read_from_the_nearest_go_mod(tmp_path):
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.25.1\n")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.go").write_text(
        "var c = tls.Config{CurvePreferences: []tls.CurveID{\n\ttls.X25519,\n}}\n")
    assert [f.tier for f in scan.scan_path(tmp_path)] == ["auto"]
    main(["fix", str(tmp_path), "--apply"])
    assert "{\n\ttls.X25519MLKEM768,\n\ttls.X25519,\n}" in (tmp_path / "pkg" / "a.go").read_text()


# -- comments land where they cannot change the program ------------------
def test_comment_is_not_inserted_into_a_template_literal():
    code = "const q = `\n  line\n  ${createECDH('p256')}\n`;\n"
    assert fix(code, "js").endswith(code)


def test_comment_is_not_inserted_after_a_continuation():
    code = "x = 1 + \\\n    len(rsa.newkeys(512))\n"
    out = fix(code, "python")
    assert out.endswith(code) and ast.parse(out)
    assert fix("#define K \\\n  RSA_generate_key(1)\n", "c").startswith("/* TODO(pqc)")


def test_non_utf8_file_round_trips(tmp_path):
    p = tmp_path / "a.java"
    p.write_bytes(b'// caf\xe9\nSSLContext.getInstance("TLSv1");\n')
    main(["fix", str(tmp_path), "--apply"])
    assert p.read_bytes() == b'// caf\xe9\nSSLContext.getInstance("TLSv1.3");\n'


# -- cli contract --------------------------------------------------------
def test_missing_path_is_an_error_not_a_pass(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_vendored_code_is_skipped(tmp_path):
    for d in ("node_modules", "vendor"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "a.js").write_text("createECDH('p256')")
    assert scan.scan_path(tmp_path) == []


def test_baseline_only_fails_on_new_findings(tmp_path, capsys):
    src, base = tmp_path / "a.go", str(tmp_path / "b.json")
    src.write_text("k := rsa.GenerateKey(r, 2048)\n")
    main(["scan", str(src), "--write-baseline", base])
    src.write_text("\n\n// moved\nk := rsa.GenerateKey(r, 2048)\n")
    assert main(["scan", str(src), "--baseline", base]) == 0
    src.write_text(src.read_text() + "s := ecdsa.Sign(k)\n")
    capsys.readouterr()
    assert main(["scan", str(src), "--baseline", base, "--format", "json"]) == 1
    assert [f["algo"] for f in json.loads(capsys.readouterr().out)] == ["ECC"]


def test_sarif(tmp_path, capsys):
    (tmp_path / "a.go").write_text("\nc := ecdh.X25519()\n")
    main(["scan", str(tmp_path), "--format", "sarif"])
    r, = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert (r["ruleId"], r["level"]) == ("ecc-key-exchange", "error")
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 2


def test_cbom_marks_what_to_migrate_first():
    c = cbom.to_cbom(scan.scan_source("ecdh.X25519()\necdsa.Sign(k)\n", "go"))["components"]
    prop = "cryptomod:harvest-now-decrypt-later"
    assert [next(p["value"] for p in x["properties"] if p["name"] == prop) for x in c] == ["true", "false"]
    assert not re.search(r'"oid": ""', cbom.dumps([]))
