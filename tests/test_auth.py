from datetime import timedelta

from k8saudit.rules import auth
from k8saudit.rules._util import bursts

from conftest import T0, ev


def run(events, cfg):
    return list(auth.check(events, cfg))


def times(*seconds):
    return [T0 + timedelta(seconds=s) for s in seconds]


def test_bursts_basic():
    w = timedelta(seconds=10)
    assert bursts(times(0, 1, 2), w, 3) == [(0, 2)]
    assert bursts(times(0, 1), w, 3) == []
    assert bursts(times(0, 20, 40), w, 2) == []


def test_bursts_merge_overlapping_windows():
    w = timedelta(seconds=10)
    assert bursts(times(0, 5, 10, 15, 20, 25), w, 3) == [(0, 5)]


def test_bursts_separate():
    w = timedelta(seconds=10)
    assert bursts(times(0, 1, 2, 100, 101, 102), w, 3) == [(0, 2), (3, 5)]


def test_bursts_threshold_one():
    assert bursts(times(0, 100), timedelta(seconds=1), 0) == [(0, 0), (1, 1)]


def failed_logins(n, ip="198.51.100.1", spacing=3):
    return [ev(user="", code=401, ip=ip, at=i * spacing) for i in range(n)]


def test_authn_failure_burst(cfg):
    [f] = run(failed_logins(10), cfg)
    assert f.rule == "KA060"
    assert f.source_ip == "198.51.100.1"
    assert "10 401s" in f.detail


def test_authn_failures_below_threshold(cfg):
    assert run(failed_logins(9), cfg) == []


def test_authn_failures_from_many_ips(cfg):
    events = [e for i in range(5) for e in failed_logins(3, ip=f"10.9.9.{i}")]
    assert run(events, cfg) == []


def test_forbidden_burst(cfg):
    events = [
        ev(verb="list", resource="secrets", namespace=f"n{i}", code=403, at=i) for i in range(20)
    ]
    [f] = run(events, cfg)
    assert f.rule == "KA061"
    assert f.user == "alice@example.com"
    assert "list secrets" in f.detail


def test_forbidden_by_decision_annotation(cfg):
    events = [ev(code=404, decision="forbid", at=i) for i in range(20)]
    assert [f.rule for f in run(events, cfg)] == ["KA061"]


def test_forbidden_below_threshold(cfg):
    events = [ev(code=403, at=i) for i in range(19)]
    assert run(events, cfg) == []


def test_forbidden_anonymous_and_trusted_skipped(cfg):
    events = [ev(code=403, user="system:anonymous", at=i) for i in range(30)]
    events += [ev(code=403, user="system:node:n1", at=i) for i in range(30)]
    assert run(events, cfg) == []


def test_window_configurable(cfg):
    events = [ev(code=403, at=i * 60) for i in range(20)]
    assert run(events, cfg) == []
    cfg.window = timedelta(minutes=30)
    assert len(run(events, cfg)) == 1
