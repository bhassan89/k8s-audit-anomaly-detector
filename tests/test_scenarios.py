"""End to end over the generated fixtures. See scripts/make_fixtures.py."""

import filecmp
import importlib.util
from pathlib import Path

import pytest

from k8saudit import events, rules
from k8saudit.config import Config

RULE_IDS = sorted(rules.RULES)


@pytest.fixture(scope="module")
def loaded():
    fx = Path(__file__).parent / "fixtures"
    return {
        name: events.load([str(fx / f"{name}.jsonl")])
        for name in ("training", "benign_day", "attack_chain")
    }


def test_benign_day_is_clean(loaded):
    assert rules.run(loaded["benign_day"], Config()) == []


@pytest.mark.parametrize("rule", RULE_IDS)
def test_attack_chain_triggers(loaded, rule):
    found = {f.rule for f in rules.run(loaded["attack_chain"], Config())}
    assert rule in found


def test_exec_sessions_not_double_counted(loaded):
    # each exec is logged at ResponseStarted and ResponseComplete
    found = rules.run(loaded["attack_chain"], Config())
    execs = [f for f in found if f.rule in ("KA001", "KA002", "KA003")]
    assert len(execs) == len({f.audit_ids[0] for f in execs}) == 4


def test_morning_before_attack_is_clean(loaded):
    morning = [e for e in loaded["attack_chain"] if e.time.hour < 21]
    assert rules.run(morning, Config()) == []


def test_fixtures_are_reproducible(tmp_path):
    script = Path(__file__).parent.parent / "scripts" / "make_fixtures.py"
    spec = importlib.util.spec_from_file_location("make_fixtures", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.OUT = tmp_path / "tests" / "fixtures"
    mod.main()
    committed = Path(__file__).parent / "fixtures"
    for f in sorted(mod.OUT.iterdir()):
        assert filecmp.cmp(f, committed / f.name, shallow=False), f.name
