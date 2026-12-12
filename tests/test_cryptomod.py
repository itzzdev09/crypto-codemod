from pathlib import Path

from cryptomod import cbom, scan

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


# -- scan ----------------------------------------------------------------
def test_scan_go_classifies_rsa_ecc_tls():
    f = scan.scan_path(EXAMPLES / "sample.go")
    algos = {x.algo for x in f}
    assert {"RSA", "ECC", "TLS"} <= algos
    rsa = next(x for x in f if x.algo == "RSA")
    assert rsa.target == "ML-KEM" and rsa.tier == "guided"
    tls = next(x for x in f if x.algo == "TLS")
    assert tls.tier == "auto" and not tls.quantum_vulnerable


def test_scan_python_detects_dh_and_signature_target():
    f = scan.scan_path(EXAMPLES / "sample.py")
    dh = [x for x in f if x.algo == "DH"]
    assert dh and dh[0].target == "ML-KEM"
    ec = [x for x in f if x.algo == "ECC"]
    assert ec and ec[0].target == "ML-DSA"   # signature -> ML-DSA, not ML-KEM


def test_scan_java_getinstance():
    f = scan.scan_path(EXAMPLES / "Sample.java")
    assert any(x.algo == "RSA" for x in f)
    assert any(x.algo == "ECC" for x in f)


def test_comments_are_ignored():
    # a commented-out call should not be flagged
    code = "// rsa.GenerateKey(rand.Reader, 2048)\nx := 1\n"
    assert scan.scan_source(code, "go", "t.go") == []


def test_quantum_vulnerable_excludes_tls():
    code = 'proto := tls.VersionTLS10\n'
    f = scan.scan_source(code, "go")
    assert f and f[0].algo == "TLS" and f[0].quantum_vulnerable is False


# -- cbom ----------------------------------------------------------------
def test_cbom_emits_crypto_assets():
    findings = scan.scan_path(EXAMPLES)
    doc = cbom.to_cbom(findings)
    assert doc["specVersion"] == "1.6"
    comps = doc["components"]
    assert comps and all(c["type"] == "cryptographic-asset" for c in comps)
    # TLS (not quantum-vulnerable) is excluded from CBOM crypto assets
    assert len(comps) == len([f for f in findings if f.quantum_vulnerable])
    c0 = comps[0]
    assert c0["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert any(p["name"] == "cryptomod:pqc-target" for p in c0["properties"])


def test_summary_counts():
    s = cbom.summary(scan.scan_path(EXAMPLES))
    assert s["quantum_vulnerable"] >= 6
    assert s.get("algo:RSA", 0) >= 2
    assert s.get("tier:auto", 0) >= 2   # the legacy-TLS hits
