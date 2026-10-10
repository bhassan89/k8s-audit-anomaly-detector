"""End to end over the generated fixtures. See scripts/make_fixtures.py."""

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


def test_morning_before_attack_is_clean(loaded):
    morning = [e for e in loaded["attack_chain"] if e.time.hour < 21]
    assert rules.run(morning, Config()) == []
