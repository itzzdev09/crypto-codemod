"""Emit a CycloneDX 1.6 CBOM (Cryptography Bill of Materials) from findings.

Each quantum-vulnerable usage becomes a ``cryptographic-asset`` component with
``cryptoProperties`` (algorithm, primitive, NIST quantum-security level 0 for
classical asymmetric) plus a property recording the suggested PQC target and
migration tier.
"""
from __future__ import annotations

import datetime as _dt
import json
import uuid
from collections import Counter

from . import __version__
from .scan import CryptoFinding

_PRIMITIVE = {"key-exchange": "key-agree", "encryption": "pke",
              "signature": "signature", "keygen": "unknown"}


def to_cbom(findings: list[CryptoFinding]) -> dict:
    components = []
    for i, f in enumerate(findings):
        if not f.quantum_vulnerable:
            continue
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{i}",
            "name": f"{f.algo} ({f.use})",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": _PRIMITIVE.get(f.use, "unknown"),
                    "nistQuantumSecurityLevel": 0,
                },
            },
            "evidence": {"occurrences": [{"location": f.file, "line": f.line}]},
            "properties": [
                {"name": "cryptomod:pqc-target", "value": f.target},
                {"name": "cryptomod:tier", "value": f.tier},
                {"name": "cryptomod:language", "value": f.lang},
                {"name": "cryptomod:harvest-now-decrypt-later",
                 "value": str(f.harvestable).lower()},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _dt.datetime.now(_dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [
                {"type": "application", "name": "cryptomod", "version": __version__}
            ]},
        },
        "components": components,
    }


def dumps(findings: list[CryptoFinding]) -> str:
    return json.dumps(to_cbom(findings), indent=2) + "\n"


def summary(findings: list[CryptoFinding]) -> dict[str, int]:
    """Counts for a PR body / CI summary."""
    vuln = [f for f in findings if f.quantum_vulnerable]
    by_algo = Counter(f.algo for f in vuln)
    by_tier = Counter(f.tier for f in findings)
    return {"total": len(findings), "quantum_vulnerable": len(vuln),
            "harvest_now_decrypt_later": sum(f.harvestable for f in vuln),
            **{f"algo:{k}": v for k, v in by_algo.items()},
            **{f"tier:{k}": v for k, v in by_tier.items()}}
