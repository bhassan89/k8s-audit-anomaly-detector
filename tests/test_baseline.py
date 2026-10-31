import json
import math

import pytest

from k8saudit import baseline
from k8saudit.baseline import Baseline
from k8saudit.findings import Severity

from conftest import ev

HOUR = 3600


def training():
    """alice: 2 requests an hour for 10 hours, then idle for 10."""
    out = []
    for h in range(10):
        for m in (5, 35):
            out.append(ev(verb="list", resource="pods", namespace="team-a", at=h * HOUR + m * 60))
    out.append(ev(verb="get", resource="pods", namespace="team-a", at=19 * HOUR))
    out.append(ev(verb="get", resource="pods", user="system:node:n1", at=19 * HOUR))
    return out


def test_build_profile(cfg):
    base = baseline.build(training(), cfg)
    assert set(base.users) == {"alice@example.com"}
    p = base.users["alice@example.com"]
    assert p.events == 21
    assert p.actions == {"list pods", "get pods"}
    assert p.namespaces == {"team-a"}
    assert p.source_ips == {"10.0.0.1"}
    assert base.buckets == 20
    assert p.mean == pytest.approx(21 / 20)
    # 10 buckets of 2, 1 of 1, 9 empty
    var = (10 * (2 - 1.05) ** 2 + (1 - 1.05) ** 2 + 9 * 1.05**2) / 20
    assert p.stdev == pytest.approx(math.sqrt(var))


def test_build_rejects_empty(cfg):
    with pytest.raises(ValueError):
        baseline.build([], cfg)


def test_roundtrip(tmp_path, cfg):
    base = baseline.build(training(), cfg, bucket_minutes=30)
    path = tmp_path / "b.json"
    base.save(str(path))
    loaded = Baseline.load(str(path))
    assert loaded.bucket_seconds == 1800
    assert loaded.users["alice@example.com"].actions == base.users["alice@example.com"].actions
    assert json.loads(path.read_text())["version"] == 1


@pytest.mark.parametrize(
    "doc",
    [
        {"version": 99},
        {"version": 1, "start": "x", "end": "y", "bucket_seconds": 60},
        {"version": 1, "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:00:00Z"},
    ],
)
def test_load_rejects_bad_files(tmp_path, doc):
    path = tmp_path / "b.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        Baseline.load(str(path))


def test_load_rejects_non_json(tmp_path):
    path = tmp_path / "b.json"
    path.write_text("{nope")
    with pytest.raises(ValueError):
        Baseline.load(str(path))


@pytest.fixture
def base(cfg):
    return baseline.build(training(), cfg)


def rules_of(findings):
    return sorted(f.rule for f in findings)


def test_known_behaviour_is_quiet(base, cfg):
    events = [
        ev(verb="list", resource="pods", namespace="team-a", at=30 * HOUR + i) for i in range(3)
    ]
    assert baseline.detect(events, base, cfg) == []


def test_new_user(base, cfg):
    events = [ev(user="mallory", at=30 * HOUR + i) for i in range(4)]
    [f] = baseline.detect(events, base, cfg)
    assert f.rule == "AN001"
    assert f.count == 4


def test_new_source_ip(base, cfg):
    [f] = baseline.detect(
        [ev(verb="list", resource="pods", namespace="team-a", ip="198.51.100.7")], base, cfg
    )
    assert (f.rule, f.severity) == ("AN002", Severity.MEDIUM)
    assert "198.51.100.7" in f.detail


def test_new_namespace(base, cfg):
    found = baseline.detect([ev(verb="list", resource="pods", namespace="team-b")], base, cfg)
    assert [(f.rule, f.severity) for f in found] == [("AN003", Severity.LOW)]


def test_new_sensitive_namespace(base, cfg):
    found = baseline.detect([ev(verb="list", resource="pods", namespace="kube-system")], base, cfg)
    assert [(f.rule, f.severity) for f in found] == [("AN003", Severity.MEDIUM)]


def test_new_action(base, cfg):
    found = baseline.detect([ev(verb="delete", resource="pods", namespace="team-a")], base, cfg)
    assert [(f.rule, f.severity) for f in found] == [("AN004", Severity.LOW)]


def test_new_sensitive_action(base, cfg):
    e = ev(verb="create", resource="pods", sub="exec", namespace="team-a", code=101)
    found = baseline.detect([e], base, cfg)
    assert [(f.rule, f.severity) for f in found] == [("AN004", Severity.MEDIUM)]
    assert "create pods/exec" in found[0].detail


def test_first_seen_grouped(base, cfg):
    events = [ev(verb="delete", resource="pods", namespace="team-a", at=i) for i in range(5)]
    [f] = baseline.detect(events, base, cfg)
    assert f.count == 5
    assert "(5 requests)" in f.detail


def test_rate_spike(base, cfg):
    events = [
        ev(verb="list", resource="pods", namespace="team-a", at=40 * HOUR + i) for i in range(30)
    ]
    [f] = baseline.detect(events, base, cfg)
    assert f.rule == "AN010"
    assert f.count == 30
    assert "z=" in f.detail


def test_no_spike_below_min_count(base, cfg):
    events = [
        ev(verb="list", resource="pods", namespace="team-a", at=40 * HOUR + i) for i in range(10)
    ]
    assert baseline.detect(events, base, cfg) == []


def test_no_spike_when_spread_over_buckets(base, cfg):
    events = [
        ev(verb="list", resource="pods", namespace="team-a", at=40 * HOUR + i * 600)
        for i in range(30)
    ]
    assert baseline.detect(events, base, cfg) == []


def test_trusted_and_unauthenticated_skipped(base, cfg):
    events = [ev(user="system:node:n9"), ev(user="", code=401)]
    assert baseline.detect(events, base, cfg) == []


def test_disabled_rules(base, cfg):
    cfg.disabled = frozenset({"AN001"})
    assert baseline.detect([ev(user="mallory")], base, cfg) == []
