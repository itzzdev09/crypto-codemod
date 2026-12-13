"""Crypto-agility score: one number for "how much migration work is here".

Each finding is weighted by how much human effort its tier implies:

  guided  3   protocol-touching (key material, wire format)
  agility 2   algorithm must first be moved behind config
  auto    1   legacy TLS, rewritten automatically

    score = round(100 / (1 + weighted / 10))

so a clean repo scores 100, ten weighted points halve it, and the score never
reaches 0. Grades: A >= 90, B >= 75, C >= 50, D >= 25, else F. The formula is
deliberately simple and published so teams can reason about it.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .scan import CryptoFinding

WEIGHTS = {"guided": 3, "agility": 2, "auto": 1}
_GRADES = ((90, "A"), (75, "B"), (50, "C"), (25, "D"))


@dataclass
class Score:
    score: int
    grade: str
    weighted: int
    files: int
    by_tier: dict[str, int]

    def as_dict(self) -> dict:
        return {"score": self.score, "grade": self.grade, "weighted": self.weighted,
                "files_affected": self.files, "by_tier": self.by_tier}


def grade_for(score: int) -> str:
    for floor, g in _GRADES:
        if score >= floor:
            return g
    return "F"


def score(findings: list[CryptoFinding]) -> Score:
    by_tier = Counter(f.tier for f in findings)
    weighted = sum(WEIGHTS.get(t, 1) * n for t, n in by_tier.items())
    value = round(100 / (1 + weighted / 10))
    return Score(value, grade_for(value), weighted,
                 len({f.file for f in findings}), dict(sorted(by_tier.items())))
