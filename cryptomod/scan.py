"""Find quantum-vulnerable crypto and legacy TLS in source code.

Languages: Python (via ``ast``, so aliases and multi-line calls resolve), and
Go, Java/Kotlin, JavaScript/TypeScript, C/C++, C# and Rust (rules over source
with comments removed, so calls may span lines).

Each hit gets a migration tier (see ../README.md):

  auto     a config edit with a known-safe rewrite (TLS floor, hybrid KEX)
  agility  move the choice behind config first, or review a version string
  guided   touches key material / wire format — a human has to plan it

Key establishment maps to ML-KEM and signatures to ML-DSA. Key generation
alone does not say which it is for; it is resolved from how the same file uses
that algorithm, and left as "keygen" when the file does not say.
"""
from __future__ import annotations

import ast
import re
import warnings
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ._walk import source_files

EXT_LANG = {
    ".go": "go", ".java": "java", ".kt": "java", ".kts": "java",
    ".py": "python", ".pyi": "python",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
    ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c",
    ".cs": "csharp", ".rs": "rust",
}
_MAX_BYTES = 2 << 20  # generated / minified bundles are not worth reading
IGNORE = "cryptomod:ignore"

_TARGET = {"key-exchange": "ML-KEM", "encryption": "ML-KEM", "signature": "ML-DSA",
           "keygen": "ML-KEM/ML-DSA", "transport": "TLS 1.2+"}
HYBRID = "X25519MLKEM768"


@dataclass(frozen=True)
class Rule:
    pattern: re.Pattern
    algo: str                 # RSA | ECC | DH | DSA | TLS
    use: str                  # key-exchange | signature | encryption | keygen | transport
    tier: str                 # auto | agility | guided
    fix: str | None = None    # auto tier: replaces the group named "v"
    fallback: bool = False    # an import: only reported if nothing else is
    target: str | None = None  # default: by use


def _r(rx: str, algo: str, use: str, tier: str = "guided", fix: str | None = None,
       fallback: bool = False, target: str | None = None) -> Rule:
    return Rule(re.compile(rx), algo, use, tier, fix, fallback, target)


_Q = r"""["'`]"""
RULES: dict[str, list[Rule]] = {
    "go": [
        _r(r"\brsa\.Generate(MultiPrime)?Key\b", "RSA", "keygen"),
        _r(r"\brsa\.(En|De)crypt(OAEP|PKCS1v15)\w*", "RSA", "encryption"),
        _r(r"\brsa\.(Sign|Verify)(PSS|PKCS1v15)\b", "RSA", "signature"),
        _r(r"\becdsa\.(Sign|Verify)(ASN1)?\b", "ECC", "signature"),
        _r(r"\becdsa\.GenerateKey\b", "ECC", "signature"),
        _r(r"\becdh\.(P256|P384|P521|X25519)\(", "ECC", "key-exchange"),
        _r(r"\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\b", "ECC", "key-exchange"),
        _r(r"\bed25519\.(GenerateKey|Sign|Verify|NewKeyFromSeed)\b", "ECC", "signature"),
        _r(r"\bdsa\.(GenerateKey|Sign|Verify)\(", "DSA", "signature"),
        _r(r"\bSigningMethod(RS|PS)(256|384|512)\b", "RSA", "signature", "agility"),
        _r(r"\bSigningMethod(ES(256|384|512)|EdDSA)\b", "ECC", "signature", "agility"),
        _r(r"\belliptic\.P(224|256|384|521)\b", "ECC", "keygen", "agility"),
        _r(r"\bMinVersion\s*[:=]\s*tls\.(?P<v>VersionTLS1[01]|VersionSSL30)\b",
           "TLS", "transport", "auto", "VersionTLS12"),
        _r(r"\btls\.(VersionTLS1[01]|VersionSSL30)\b", "TLS", "transport", "agility"),
        _r(r'"crypto/rsa"', "RSA", "keygen", fallback=True),
        _r(r'"crypto/(ecdsa|ed25519)"', "ECC", "signature", fallback=True),
        _r(r'"crypto/ecdh"', "ECC", "key-exchange", fallback=True),
    ],
    "java": [
        _r(r'Cipher\s*\.\s*getInstance\(\s*"RSA', "RSA", "encryption"),
        _r(r'"(\w+with(RSA|RSAandMGF1)|RSASSA-PSS)"', "RSA", "signature"),
        _r(r'"RSA/(ECB|None)/\w+', "RSA", "encryption"),
        _r(r'"\w+withECDSA(inP1363Format)?"', "ECC", "signature"),
        _r(r"\b(SignatureAlgorithm|SIG|Algorithm)\.(RS|PS|RSA)(256|384|512)\b", "RSA", "signature", "agility"),
        _r(r"\b(SignatureAlgorithm|SIG|Algorithm)\.(ES|ECDSA)(256|384|512)\b", "ECC", "signature", "agility"),
        _r(r'getInstance\(\s*"RSA"', "RSA", "keygen"),
        _r(r'getInstance\(\s*"(ECDSA|EdDSA|Ed25519|Ed448)"',
           "ECC", "signature"),
        _r(r'getInstance\(\s*"(ECDH|XDH|X25519|X448)"', "ECC", "key-exchange"),
        _r(r'getInstance\(\s*"EC"', "ECC", "keygen"),
        _r(r'getInstance\(\s*"(DH|DiffieHellman)"', "DH", "key-exchange"),
        _r(r'getInstance\(\s*"(\w+with)?DSA"', "DSA", "signature"),
        _r(r'SSLContext\s*\.\s*getInstance\(\s*"(?P<v>TLSv1(\.1)?|SSLv3)"',
           "TLS", "transport", "auto", "TLSv1.3"),
        _r(r'"(TLSv1(\.1)?|SSLv3)"', "TLS", "transport", "agility"),
    ],
    "js": [
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}rsa(-pss)?{_Q}", "RSA", "keygen"),
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}ec{_Q}", "ECC", "keygen"),
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}ed(25519|448){_Q}", "ECC", "signature"),
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}x(25519|448){_Q}", "ECC", "key-exchange"),
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}dsa{_Q}", "DSA", "signature"),
        _r(rf"\bgenerateKeyPair(Sync)?\(\s*{_Q}dh{_Q}", "DH", "key-exchange"),
        _r(r"\bcreateECDH\(", "ECC", "key-exchange"),
        _r(r"\b(createDiffieHellman(Group)?|getDiffieHellman)\(", "DH", "key-exchange"),
        _r(rf"\bcreate(Sign|Verify)\(\s*{_Q}RSA-", "RSA", "signature"),
        _r(r"\b(publicEncrypt|privateDecrypt)\(", "RSA", "encryption"),
        _r(rf"\bname\s*:\s*{_Q}RSA-OAEP{_Q}", "RSA", "encryption"),
        _r(rf"\bname\s*:\s*{_Q}(RSASSA-PKCS1-v1_5|RSA-PSS){_Q}", "RSA", "signature"),
        _r(rf"\bname\s*:\s*{_Q}(ECDSA|Ed25519){_Q}", "ECC", "signature"),
        _r(rf"\bname\s*:\s*{_Q}(ECDH|X25519){_Q}", "ECC", "key-exchange"),
        _r(r"\bnew\s+NodeRSA\(", "RSA", "keygen"),
        _r(rf"\balgorithms?\s*:\s*\[?\s*{_Q}(RS|PS)(256|384|512){_Q}", "RSA", "signature", "agility"),
        _r(rf"\balgorithms?\s*:\s*\[?\s*{_Q}(ES(256|384|512)K?|EdDSA){_Q}",
           "ECC", "signature", "agility"),
        _r(rf"\bminVersion\s*:\s*{_Q}(?P<v>TLSv1(\.1)?){_Q}", "TLS", "transport", "auto", "TLSv1.2"),
        _r(rf"{_Q}(TLSv1(_1)?_(client_|server_)?method|SSLv3_method|TLSv1(\.1)?){_Q}",
           "TLS", "transport", "agility"),
    ],
    "c": [
        _r(r"\b(RSA_generate_key(_ex)?|EVP_RSA_gen)\s*\(", "RSA", "keygen"),
        _r(r"\bRSA_(public|private)_(en|de)crypt\s*\(", "RSA", "encryption"),
        _r(r"\bRSA_(sign|verify)\s*\(", "RSA", "signature"),
        _r(r"\bEVP_PKEY_RSA(_PSS)?\b", "RSA", "keygen", "agility"),
        _r(r"\b(ECDSA_(do_)?(sign|verify)(_ex)?|ED25519_(sign|verify))\s*\(", "ECC", "signature"),
        _r(r"\bECDH_compute_key\s*\(", "ECC", "key-exchange"),
        _r(r"\b(EC_KEY_new_by_curve_name|EC_KEY_generate_key|EVP_EC_gen)\s*\(", "ECC", "keygen"),
        _r(r"\bEVP_PKEY_(X25519|X448)\b", "ECC", "key-exchange", "agility"),
        _r(r"\bEVP_PKEY_ED(25519|448)\b", "ECC", "signature", "agility"),
        _r(r"\bEVP_PKEY_EC\b", "ECC", "keygen", "agility"),
        _r(r"\b(DH_generate_(parameters(_ex)?|key)|DH_compute_key)\s*\(", "DH", "key-exchange"),
        _r(r"\bDSA_(generate_(parameters(_ex)?|key)|do_sign|sign)\s*\(", "DSA", "signature"),
        _r(r'\bSSL_(CTX_)?set1_(groups|curves)_list\s*\([^,;]+,\s*"(?![^"]*MLKEM)[^"]*"',
           "ECC", "key-exchange", "agility", target=HYBRID),
        _r(r"\bSSL_(CTX_)?set_min_proto_version\s*\([^,;]+,\s*"
           r"(?P<v>SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\b",
           "TLS", "transport", "auto", "TLS1_2_VERSION"),
        _r(r"\b(TLSv1(_1)?|SSLv3)_(client_|server_)?method\s*\(", "TLS", "transport", "agility"),
    ],
    "csharp": [
        _r(r"\b(RSA\.Create|new\s+RSA(CryptoServiceProvider|Cng|OpenSsl))\s*\(", "RSA", "keygen"),
        _r(r"\bRSAEncryptionPadding\.\w+", "RSA", "encryption"),
        _r(r"\bRSASignaturePadding\.\w+", "RSA", "signature"),
        _r(r"\b(ECDsa\.Create|new\s+ECDsa(Cng|OpenSsl))\s*\(", "ECC", "signature"),
        _r(r"\b(ECDiffieHellman\.Create|new\s+ECDiffieHellman(Cng|OpenSsl))\s*\(",
           "ECC", "key-exchange"),
        _r(r"\b(DSA\.Create|new\s+DSACryptoServiceProvider)\s*\(", "DSA", "signature"),
        _r(r"\b(SslProtocols\.(Tls11|Tls|Ssl3|Ssl2)|SecurityProtocolType\.(Tls11|Tls|Ssl3))\b",
           "TLS", "transport", "agility"),
    ],
    "rust": [
        _r(r"\bRsaPrivateKey::new\w*\(", "RSA", "keygen"),
        _r(r"\bRsa::generate\w*\(", "RSA", "keygen"),
        _r(r"\bOaep::new\w*\b", "RSA", "encryption"),
        _r(r"\b(p256|p384|p521|k256)::ecdsa\b", "ECC", "signature"),
        _r(r"\b(p256|p384|p521|k256)::ecdh\b", "ECC", "key-exchange"),
        _r(r"\bx25519_dalek\b", "ECC", "key-exchange"),
        _r(r"\bed25519_dalek\b", "ECC", "signature"),
        _r(r"\bEcKey::generate\(", "ECC", "keygen"),
        _r(r"\bagreement::(X25519|ECDH_P(256|384))\b", "ECC", "key-exchange"),
        _r(r"\bsignature::(Ed25519KeyPair|EcdsaKeyPair)\b", "ECC", "signature"),
        _r(r"\bsignature::RsaKeyPair\b", "RSA", "signature"),
        _r(r"\bmin_protocol_version\(\s*Some\(\s*(\w+::)*Protocol::(?P<v>Tlsv10|Tlsv11|Sslv3)\b",
           "TLS", "transport", "auto", "Tlsv12"),
    ],
}

# Python rules match the fully resolved dotted name of an expression.
_PY = [_r(rx, *rest) for rx, *rest in (
    (r"(^|\.)rsa\.generate_private_key$", "RSA", "keygen"),
    (r"(^|\.)PublicKey\.RSA\.(generate|construct)$", "RSA", "keygen"),
    (r"^RSA\.(generate|construct)$", "RSA", "keygen"),
    (r"^rsa\.newkeys$", "RSA", "keygen"),
    (r"(^|\.)RSAKey\.generate$", "RSA", "keygen"),
    (r"(^|\.)padding\.OAEP$", "RSA", "encryption"),
    (r"(^|\.)Cipher\.PKCS1_(OAEP|v1_5)\.new$", "RSA", "encryption"),
    (r"(^|\.)padding\.PSS$", "RSA", "signature"),
    (r"(^|\.)Signature\.(pss|pkcs1_15)\.new$", "RSA", "signature"),
    (r"(^|\.)ec\.ECDSA$", "ECC", "signature"),
    (r"(^|\.)ec\.ECDH$", "ECC", "key-exchange"),
    (r"(^|\.)ec\.(generate|derive)_private_key$", "ECC", "keygen"),
    (r"(^|\.)PublicKey\.ECC\.generate$", "ECC", "keygen"),
    (r"(^|\.)ec\.(SECP|SECT|Brainpool)\w+$", "ECC", "keygen"),
    (r"(^|\.)(x25519\.X25519|x448\.X448)PrivateKey\.\w+$", "ECC", "key-exchange"),
    (r"(^|\.)(ed25519\.Ed25519|ed448\.Ed448)PrivateKey\.\w+$", "ECC", "signature"),
    (r"^nacl\.signing\.SigningKey(\.\w+)?$", "ECC", "signature"),
    (r"^nacl\.public\.(PrivateKey(\.\w+)?|Box|SealedBox)$", "ECC", "key-exchange"),
    (r"^ecdsa\.(\w+\.)*SigningKey\.\w+$", "ECC", "signature"),
    (r"(^|\.)dh\.(generate_parameters|DHParameterNumbers)$", "DH", "key-exchange"),
    (r"(^|\.)(dsa\.generate_private_key|PublicKey\.DSA\.generate)$", "DSA", "signature"),
)]
_PY_IMPORT = re.compile(r"^(cryptography\.hazmat\.primitives\.asymmetric|Crypto(dome)?\.PublicKey)"
                        r"\.(?P<m>rsa|ec|dh|dsa|ed25519|ed448|x25519|x448|RSA|ECC|DSA)(\.|$)")
_PY_IMPORT_USE = {"rsa": ("RSA", "keygen"), "ec": ("ECC", "keygen"), "ecc": ("ECC", "keygen"),
                  "dh": ("DH", "key-exchange"), "dsa": ("DSA", "signature"),
                  "ed25519": ("ECC", "signature"), "ed448": ("ECC", "signature"),
                  "x25519": ("ECC", "key-exchange"), "x448": ("ECC", "key-exchange")}
_PY_OLD_PROTO = re.compile(r"(^|\.)PROTOCOL_(TLSv1|TLSv1_1|SSLv3|SSLv2)$")
_PY_OLD_VERSION = re.compile(r"(^|\.)TLSVersion\.(TLSv1|TLSv1_1|SSLv3)$")
_JOSE = re.compile(r"^((?P<rsa>[RP]S(256|384|512))|ES(256|384|512)K?|EdDSA)$")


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
    col: int = 1
    note: str = ""
    start: int = field(default=0, repr=False)
    edit: tuple[int, int, str] | None = field(default=None, repr=False)

    @property
    def quantum_vulnerable(self) -> bool:
        return self.algo != "TLS"

    @property
    def harvestable(self) -> bool:
        """Recorded traffic / ciphertext can be decrypted later: migrate first."""
        return self.use in ("key-exchange", "encryption")

    @property
    def rule(self) -> str:
        return f"{self.algo}-{self.use}".lower()

    def as_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "col": self.col, "lang": self.lang,
                "algo": self.algo, "use": self.use, "target": self.target, "tier": self.tier,
                "quantum_vulnerable": self.quantum_vulnerable,
                "harvest_now_decrypt_later": self.harvestable,
                "note": self.note, "snippet": self.snippet}


# -- comments and strings ------------------------------------------------
_STR = r'"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\''
_LEX = {
    "python": re.compile(rf'(?P<block>("""|\'\'\')(?:(?!\2)[^\\]|\\.)*(?:\2|\Z))|(?P<str>{_STR})'
                         r"|(?P<comment>#[^\r\n]*)", re.S),
    "c-like": re.compile(rf"(?P<str>{_STR})|(?P<block>`(?:\\.|[^`\\])*`)"
                         r"|(?P<comment>//[^\r\n]*|/\*.*?(?:\*/|\Z))", re.S),
    "no-backtick": re.compile(rf"(?P<str>{_STR})|(?P<block>(?!))"
                              r"|(?P<comment>//[^\r\n]*|/\*.*?(?:\*/|\Z))", re.S),
}


def _lex(text: str, lang: str) -> tuple[str, list[tuple[int, int]]]:
    """Blank out comments (same length). Also returns multi-line string spans,
    where a comment must never be inserted."""
    rx = _LEX["python" if lang == "python" else "c-like" if lang in ("js", "go") else "no-backtick"]
    spans: list[tuple[int, int]] = []

    def sub(m: re.Match) -> str:
        s = m.group()
        if m["comment"] is None:
            if m["block"] is not None and "\n" in s:
                spans.append(m.span())
            if lang != "python" or m["block"] is None:
                return s
        return re.sub(r"[^\r\n]", " ", s)

    return rx.sub(sub, text), spans


# Every rule needs at least one of these, so most files are skipped unparsed.
_HINTS = ("rsa", "dsa", "ecd", "ecc", "ec.", "ec_", "eckey", "ec\"", "ec'", "ec`", "elliptic",
          "25519", "448", "tls", "ssl", "diffie", "dh.", "dh_", "dh\"", "dh'", "dh`", "import ec",
          "import dh", "algorithm", "nacl", "k256", "p256", "p384", "p521", "signingmethod",
          "sig.", "oaep", "pkcs1", "ellipticcurve")


# -- scanning ------------------------------------------------------------
class _File:
    """Collects findings for one source text."""

    def __init__(self, text: str, lang: str, file: str):
        self.text, self.lang, self.file = text, lang, file
        self.starts = [0] + [m.end() for m in re.finditer(r"\r\n|\r|\n", text)]
        self.found: list[CryptoFinding] = []
        self.fallback: list[CryptoFinding] = []

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self.starts)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if self.starts[mid] <= offset else (lo, mid)
        return lo + 1

    def line_text(self, line: int) -> str:
        end = self.starts[line] if line < len(self.starts) else len(self.text)
        return self.text[self.starts[line - 1]:end].rstrip("\r\n")

    def add(self, start: int, algo: str, use: str, tier: str, edit=None,
            note: str = "", target: str | None = None, fallback: bool = False) -> None:
        line = self.line_of(start)
        f = CryptoFinding(self.file, line, self.lang, algo, use, target or _TARGET[use], tier,
                          self.line_text(line).strip()[:120], start - self.starts[line - 1] + 1,
                          note, start, edit)
        (self.fallback if fallback else self.found).append(f)

    def finish(self) -> list[CryptoFinding]:
        algos = {f.algo for f in self.found}
        found = self.found + [f for f in self.fallback if f.algo not in algos]

        # What a key is for, judged by how this file uses the algorithm. A TLS
        # group list says nothing about keys the program itself generates.
        uses = defaultdict(set)
        for f in found:
            if f.use != "keygen" and f.target != HYBRID:
                uses[f.algo].add(f.use)
        for f in found:
            if f.use == "keygen" and len(uses[f.algo]) == 1:
                f.use = next(iter(uses[f.algo]))
                f.target = _TARGET[f.use]

        rank = {"auto": 0, "guided": 1, "agility": 2}
        found.sort(key=lambda f: (f.line, rank[f.tier], f.start))
        out: list[CryptoFinding] = []
        taken: set[tuple[int, str]] = set()
        for f in found:
            above = self.line_text(f.line - 1) if f.line > 1 else ""
            if IGNORE in self.line_text(f.line) or IGNORE in above:
                continue
            if f.edit is None and (f.line, f.algo) in taken:
                continue  # one report per line and algorithm
            taken.add((f.line, f.algo))
            out.append(f)
        return out


def _scan_rules(src: _File, masked: str) -> None:
    for rule in RULES[src.lang]:
        for m in rule.pattern.finditer(masked):
            edit = (*m.span("v"), rule.fix) if rule.fix else None
            src.add(m.start(), rule.algo, rule.use, rule.tier, edit,
                    target=rule.target, fallback=rule.fallback)


_GO_CURVES = re.compile(r"\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{(?P<v>\s*)(?P<body>[^{}]*)\}")
_JAVA_PROTOCOLS = re.compile(r'\.setEnabledProtocols\(\s*new\s+String\s*\[\s*\]\s*\{(?P<v>[^{}]*)\}')
_LEGACY_JAVA = {"SSLv2Hello", "SSLv3", "TLSv1", "TLSv1.1"}


def _scan_go_curves(src: _File, masked: str, go: tuple[int, int] | None) -> None:
    """An explicit CurvePreferences list without the hybrid group turns off the
    post-quantum key exchange Go 1.24+ would otherwise negotiate by default."""
    for m in _GO_CURVES.finditer(masked):
        if HYBRID in m["body"] or not m["body"].strip():
            continue
        at = m.end("v")
        if go and go >= (1, 24):
            sep = m["v"] if "\n" in m["v"] else " "
            src.add(m.start(), "ECC", "key-exchange", "auto",
                    (at, at, f"tls.{HYBRID},{sep}"), target=HYBRID,
                    note="explicit list disables the hybrid key exchange")
        else:
            src.add(m.start(), "ECC", "key-exchange", "agility", target=HYBRID,
                    note=f"add tls.{HYBRID} once go.mod says go 1.24 or later")


def _scan_java_protocols(src: _File, masked: str) -> None:
    for m in _JAVA_PROTOCOLS.finditer(masked):
        items = [s.strip() for s in m["v"].split(",") if s.strip()]
        if not all(re.fullmatch(r'"[\w.]+"', s) for s in items):
            continue
        keep = [s for s in items if s.strip('"') not in _LEGACY_JAVA]
        if len(keep) < len(items):
            src.add(m.start("v"), "TLS", "transport", "auto",
                    (*m.span("v"), ", ".join(keep or ['"TLSv1.2"'])))


def _scan_python(src: _File) -> bool:
    text = src.text
    bom = text.startswith("\ufeff")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text[bom:])
    except (SyntaxError, ValueError, RecursionError):
        return False

    def at(line: int, col: int) -> int:  # ast columns are utf-8 byte offsets
        start = src.starts[line - 1] + (bom and line == 1)
        return start + len(src.line_text(line)[bom and line == 1:].encode("utf-8")[:col]
                           .decode("utf-8", "replace"))

    alias: dict[str, str] = {}
    imports: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                imports.append((a.name, node))
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                alias[a.asname or a.name] = f"{node.module}.{a.name}"
                imports.append((f"{node.module}.{a.name}", node))

    def dotted(node: ast.AST) -> str | None:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        return ".".join([alias.get(node.id, node.id), *reversed(parts)])

    def legacy(node: ast.AST, new: str | None) -> None:
        """Report an old TLS constant; rewrite its last component if safe."""
        end = at(node.end_lineno, node.end_col_offset)
        edit = None
        if new and isinstance(node, ast.Attribute):
            edit = (end - len(node.attr), end, new)
        src.add(at(node.lineno, node.col_offset), "TLS", "transport",
                "auto" if edit else "agility", edit,
                "PROTOCOL_TLS_CLIENT also verifies the certificate and host name"
                if new == "PROTOCOL_TLS_CLIENT" else "")

    server, client = "server_side=True" in text, "server_hostname" in text
    context = None if server and client else \
        "PROTOCOL_TLS_SERVER" if server else "PROTOCOL_TLS_CLIENT"
    handled: set[int] = set()

    for node in ast.walk(tree):  # breadth first: parents claim children
        if isinstance(node, ast.Call):
            func = dotted(node.func) or ""
            if func.endswith("SSLContext") and node.args \
                    and _PY_OLD_PROTO.search(dotted(node.args[0]) or ""):
                legacy(node.args[0], context)
                handled.add(id(node.args[0]))
            for kw in node.keywords:
                if kw.arg in ("algorithm", "algorithms"):
                    for c in ast.walk(kw.value):
                        if isinstance(c, ast.Constant) and isinstance(c.value, str) \
                                and (j := _JOSE.match(c.value)):
                            src.add(at(c.lineno, c.col_offset), "RSA" if j["rsa"] else "ECC",
                                    "signature", "agility")
        elif isinstance(node, ast.Assign) and _PY_OLD_VERSION.search(dotted(node.value) or ""):
            floor = any(getattr(t, "attr", None) == "minimum_version" for t in node.targets)
            legacy(node.value, "TLSv1_2" if floor else None)
            handled.add(id(node.value))
        if isinstance(node, (ast.Attribute, ast.Name)) and id(node) not in handled:
            if isinstance(node, ast.Attribute):
                handled.add(id(node.value))
            name = dotted(node)
            if not name:
                continue
            if _PY_OLD_PROTO.search(name) or _PY_OLD_VERSION.search(name):
                legacy(node, None)
            for rule in _PY:
                if rule.pattern.search(name):
                    src.add(at(node.lineno, node.col_offset), rule.algo, rule.use, rule.tier)
                    break
        elif isinstance(node, ast.Attribute):
            handled.add(id(node.value))

    for name, node in imports:
        if m := _PY_IMPORT.match(name):
            src.add(at(node.lineno, node.col_offset), *_PY_IMPORT_USE[m["m"].lower()],
                    "guided", fallback=True)
    return True


def _scan_python_text(src: _File, masked: str) -> None:
    """For files Python 3 cannot parse: match dotted names as written."""
    for m in re.finditer(r"[A-Za-z_]\w*(?:\.\w+)+", masked):
        if _PY_OLD_PROTO.search(m.group()):
            src.add(m.start(), "TLS", "transport", "agility")
        for rule in _PY:
            if rule.pattern.search(m.group()):
                src.add(m.start(), rule.algo, rule.use, rule.tier)
                break


def scan_source(code: str, lang: str, file: str = "<string>",
                go: tuple[int, int] | None = None) -> list[CryptoFinding]:
    """``go``: the module's Go version, which decides if hybrid KEX can be set."""
    if lang not in RULES and lang != "python":
        return []
    low = code.lower()
    if not any(h in low for h in _HINTS):
        return []
    src = _File(code, lang, file)
    if lang == "python":
        if not _scan_python(src):
            _scan_python_text(src, _lex(code, lang)[0])
    else:
        masked, _ = _lex(code, lang)
        if lang == "go":
            _scan_go_curves(src, masked, go)
        elif lang == "java":
            _scan_java_protocols(src, masked)
        _scan_rules(src, masked)
    return src.finish()


def read_source(path: str | Path) -> tuple[str, str]:
    """(text, encoding) that writes back byte for byte."""
    data = Path(path).read_bytes()
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def _go_version(path: Path, cache: dict[Path, tuple[int, int] | None]) -> tuple[int, int] | None:
    folder = path.resolve().parent
    if folder not in cache:
        cache[folder] = None
        for d in (folder, *folder.parents):
            if (d / "go.mod").is_file():
                m = re.search(r"^go\s+(\d+)\.(\d+)", (d / "go.mod").read_text("utf-8", "replace"), re.M)
                cache[folder] = (int(m[1]), int(m[2])) if m else None
                break
    return cache[folder]


def scan_path(root: str | Path) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    versions: dict[Path, tuple[int, int] | None] = {}
    for f in source_files(root, set(EXT_LANG)):
        lang = EXT_LANG.get(f.suffix.lower())
        if not lang or f.stat().st_size > _MAX_BYTES or f.name.endswith(".min.js"):
            continue
        go = _go_version(f, versions) if lang == "go" else None
        out += scan_source(read_source(f)[0], lang, f.as_posix(), go)
    return out
