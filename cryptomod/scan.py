"""Find quantum-vulnerable crypto usage across Go, Java and Python.

This is the "find" tier — language-agnostic line/regex rules that locate
RSA / ECC / DH key agreement and legacy TLS, classify each hit, and assign a
migration tier (see ../README.md):

  auto     behaviour-preserving (legacy TLS version, hybrid KEM toggle)
  agility  move the algorithm behind config before swapping
  guided   touches key material / wire format — human-in-the-loop PR

Key-establishment uses map to ML-KEM; signatures map to ML-DSA (flagged so a
blind "everything -> ML-KEM" rewrite is never suggested).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_EXT_LANG = {".go": "go", ".java": "java", ".kt": "java",
             ".py": "python", ".pyi": "python"}


@dataclass(frozen=True)
class Rule:
    lang: str
    pattern: re.Pattern
    algo: str          # RSA | ECC | DH | TLS
    use: str           # key-exchange | signature | encryption | transport
    target: str        # ML-KEM | ML-DSA | hybrid-X25519MLKEM768 | -
    tier: str          # auto | agility | guided


def _r(lang, rx, algo, use, target, tier):
    return Rule(lang, re.compile(rx), algo, use, target, tier)


RULES: list[Rule] = [
    # -- Go --------------------------------------------------------------
    _r("go", r"\bcrypto/rsa\b", "RSA", "encryption", "ML-KEM", "guided"),
    _r("go", r"\brsa\.GenerateKey\b", "RSA", "encryption", "ML-KEM", "guided"),
    _r("go", r"\bcrypto/ecdsa\b", "ECC", "signature", "ML-DSA", "guided"),
    _r("go", r"\bcrypto/ecdh\b", "ECC", "key-exchange", "ML-KEM", "guided"),
    _r("go", r"\belliptic\.(P224|P256|P384|P521)\b", "ECC", "key-exchange", "ML-KEM", "agility"),
    _r("go", r"\btls\.VersionTLS1[01]\b", "TLS", "transport", "-", "auto"),
    # -- Java ------------------------------------------------------------
    _r("java", r'getInstance\(\s*"RSA', "RSA", "encryption", "ML-KEM", "guided"),
    _r("java", r'getInstance\(\s*"(EC|ECDSA)"', "ECC", "signature", "ML-DSA", "guided"),
    _r("java", r'getInstance\(\s*"(DH|DiffieHellman)"', "DH", "key-exchange", "ML-KEM", "guided"),
    _r("java", r'getInstance\(\s*"ECDH"', "ECC", "key-exchange", "ML-KEM", "guided"),
    _r("java", r'"TLSv1(\.1)?"', "TLS", "transport", "-", "auto"),
    # -- Python ----------------------------------------------------------
    _r("python", r"\b(from|import)\b.*\brsa\b", "RSA", "encryption", "ML-KEM", "guided"),
    _r("python", r"\brsa\.generate_private_key\b", "RSA", "encryption", "ML-KEM", "guided"),
    _r("python", r"\bec\.(generate_private_key|SECP\d+R1|ECDSA)\b", "ECC", "signature", "ML-DSA", "guided"),
    _r("python", r"\bec\.ECDH\b", "ECC", "key-exchange", "ML-KEM", "guided"),
    _r("python", r"\bdh\.(generate_parameters|DHParameterNumbers)\b", "DH", "key-exchange", "ML-KEM", "guided"),
    _r("python", r"\bPROTOCOL_TLSv1(_1)?\b", "TLS", "transport", "-", "auto"),
]

_RULES_BY_LANG: dict[str, list[Rule]] = {}
for _rule in RULES:
    _RULES_BY_LANG.setdefault(_rule.lang, []).append(_rule)


@dataclass
class CryptoFinding:
    file: str
    line: int
    lang: str
    algo: str
    use: str
    target: str
    tier: str
    snippet: str

    @property
    def quantum_vulnerable(self) -> bool:
        return self.algo in ("RSA", "ECC", "DH")


def scan_source(code: str, lang: str, file: str = "<string>") -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    rules = _RULES_BY_LANG.get(lang, [])
    for i, raw in enumerate(code.splitlines(), 1):
        line = raw.split("//")[0] if lang in ("go", "java") else raw.split("#")[0]
        for rule in rules:
            if rule.pattern.search(line):
                out.append(CryptoFinding(file, i, lang, rule.algo, rule.use,
                                         rule.target, rule.tier, raw.strip()[:120]))
    return out


def scan_path(root: str | Path) -> list[CryptoFinding]:
    root = Path(root)
    if root.is_file():
        files = [root]
    else:
        files = [p for p in sorted(root.rglob("*")) if p.suffix.lower() in _EXT_LANG]
    out: list[CryptoFinding] = []
    for f in files:
        lang = _EXT_LANG.get(f.suffix.lower())
        if not lang:
            continue
        out += scan_source(f.read_text(encoding="utf-8", errors="replace"), lang, str(f))
    return out
