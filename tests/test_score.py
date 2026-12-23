from pathlib import Path

from cryptomod import scan, score
from cryptomod.cli import main as cli_main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_clean_repo_scores_100_A():
    s = score.score([])
    assert (s.score, s.grade, s.weighted, s.files) == (100, "A", 0, 0)


def test_weights_and_formula():
    code = ("k, _ := rsa.GenerateKey(r, 2048)\n"    # guided  3
            "c := elliptic.P256()\n"                  # agility 2
            "c.MinVersion = tls.VersionTLS10\n")          # auto    1
    s = score.score(scan.scan_source(code, "go", "x.go"))
    assert s.weighted == 6
    assert s.score == round(100 / 1.6) == 62 and s.grade == "C"
    assert s.by_tier == {"agility": 1, "auto": 1, "guided": 1}


def test_grade_boundaries():
    assert [score.grade_for(v) for v in (90, 89, 75, 50, 25, 24)] == ["A", "B", "B", "C", "D", "F"]


def test_examples_score_is_low():
    s = score.score(scan.scan_path(EXAMPLES))
    assert s.files == 4 and s.grade in ("D", "F")


def test_cli_min_gate(capsys):
    assert cli_main(["score", str(EXAMPLES), "--min", "1"]) == 0
    assert cli_main(["score", str(EXAMPLES), "--min", "99"]) == 1
