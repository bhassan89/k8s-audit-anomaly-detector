from k8saudit.findings import Severity
from k8saudit.rules import anonymous

from conftest import ev

ANON = {"user": "system:anonymous", "groups": ("system:unauthenticated",), "ip": "203.0.113.9"}


def run(events, cfg):
    return list(anonymous.check(events, cfg))


def test_allowed_anonymous_request(cfg):
    events = [ev(verb="list", namespace="legacy", **ANON, at=i) for i in range(3)]
    [f] = run(events, cfg)
    assert (f.rule, f.severity) == ("KA010", Severity.CRITICAL)
    assert f.count == 3
    assert "(3 times)" in f.detail


def test_group_alone_marks_anonymous(cfg):
    e = ev(user="", groups=("system:unauthenticated",), namespace="legacy")
    assert run([e], cfg)[0].rule == "KA010"


def test_public_paths_ignored(cfg):
    events = [
        ev(resource=None, uri=p, **ANON)
        for p in ("/healthz", "/readyz", "/livez/etcd", "/version", "/openid/v1/jwks", "/healthz/")
    ]
    assert run(events, cfg) == []


def test_probe_burst(cfg):
    events = [ev(verb="list", namespace=f"ns{i}", code=403, **ANON, at=i * 10) for i in range(6)]
    [f] = run(events, cfg)
    assert (f.rule, f.severity) == ("KA011", Severity.MEDIUM)
    assert f.count == 6
    assert f.source_ip == "203.0.113.9"


def test_probe_below_threshold(cfg):
    events = [ev(verb="list", code=403, **ANON, at=i * 10) for i in range(4)]
    assert run(events, cfg) == []


def test_probe_spread_out(cfg):
    events = [ev(verb="list", code=403, **ANON, at=i * 600) for i in range(10)]
    assert run(events, cfg) == []


def test_probes_from_different_ips_not_combined(cfg):
    events = [
        ev(verb="list", code=403, user="system:anonymous", ip=f"203.0.113.{i}", at=i)
        for i in range(8)
    ]
    assert run(events, cfg) == []


def test_authenticated_users_ignored(cfg):
    events = [ev(verb="list", namespace="legacy", at=i) for i in range(3)]
    events += [ev(verb="list", code=403, at=i) for i in range(10)]
    assert run(events, cfg) == []
