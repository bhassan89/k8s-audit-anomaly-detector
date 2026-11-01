import json

import pytest

from k8saudit import __version__
from k8saudit.cli import main


@pytest.fixture
def attack(fixtures):
    return str(fixtures / "attack_chain.jsonl")


@pytest.fixture
def benign(fixtures):
    return str(fixtures / "benign_day.jsonl")


def test_detect_table(attack, capsys):
    assert main(["detect", attack]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0].split()[:4] == ["SEVERITY", "RULE", "TIME", "USER"]
    assert "KA040" in out


def test_detect_clean(benign, capsys):
    assert main(["detect", benign, "--fail-on", "low"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no findings" in captured.err


def test_fail_on(attack):
    assert main(["detect", attack, "--fail-on", "critical"]) == 3


def test_fail_on_respects_disable(attack):
    args = ["detect", attack, "--fail-on", "low", "--min-severity", "medium"]
    assert main(args) == 3
    disable = "KA001,KA002,KA003,KA004,KA010,KA011,KA020,KA030,KA031,KA040,KA041,KA050,KA060,KA061"
    assert main(args + ["--disable", disable]) == 0


def test_json(attack, capsys):
    main(["detect", attack, "-o", "json", "--min-severity", "high"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["input"]["events"] > 100
    assert doc["summary"]["critical"] >= 1
    assert doc["summary"]["medium"] == 0
    assert all(f["severity"] in ("high", "critical") for f in doc["findings"])
    f = doc["findings"][0]
    assert set(f) >= {"rule", "severity", "time", "user", "detail", "audit_ids"}


def test_baseline_build_and_detect(fixtures, attack, tmp_path, capsys):
    out = tmp_path / "baseline.json"
    assert main(["baseline", "build", str(fixtures / "training.jsonl"), "-o", str(out)]) == 0
    assert "baseline:" in capsys.readouterr().err
    assert main(["baseline", "show", str(out)]) == 0
    assert "alice@example.com" in capsys.readouterr().out

    main(["detect", attack, "--baseline", str(out), "-o", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["baseline"]["users"] == 6
    assert {"AN001", "AN010"} <= {f["rule"] for f in doc["findings"]}


def test_since_until(attack, capsys):
    main(["detect", attack, "-o", "json", "--until", "2026-10-09T21:00:00Z"])
    assert json.loads(capsys.readouterr().out)["findings"] == []
    main(["detect", attack, "-o", "json", "--since", "2026-10-09T21:20:00Z"])
    rules = {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "KA040" in rules and "KA010" not in rules


def test_sensitive_namespace_flag(attack, capsys):
    main(["detect", attack, "-o", "json", "--sensitive-namespace", "team-a"])
    rules = {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "KA002" in rules  # alice's exec in team-a


def test_trust_flag(attack, capsys):
    main(["detect", attack, "-o", "json", "--trust", "system:serviceaccount:team-a:*"])
    rules = {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "KA020" not in rules and "KA031" not in rules


def test_skipped_records_warned(tmp_path, capsys):
    p = tmp_path / "x.jsonl"
    p.write_text("garbage\n")
    assert main(["detect", str(p)]) == 0
    assert "skipped 1 record" in capsys.readouterr().err


def test_missing_file(capsys):
    assert main(["detect", "/nonexistent/audit.log"]) == 1
    assert "k8saudit:" in capsys.readouterr().err


def test_bad_severity():
    with pytest.raises(SystemExit) as e:
        main(["detect", "x", "--fail-on", "urgent"])
    assert e.value.code == 2


def test_rules_and_version(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "KA001" in out and "AN010" in out
    assert main(["version"]) == 0
    assert __version__ in capsys.readouterr().out
