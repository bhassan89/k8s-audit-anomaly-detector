from k8saudit.rules import secrets

from conftest import ev

SA = "system:serviceaccount:team-a:builder"


def run(events, cfg):
    return list(secrets.check(events, cfg))


def test_cluster_wide_list(cfg):
    [f] = run([ev(verb="list", resource="secrets", namespace="", user=SA)], cfg)
    assert f.rule == "KA030"
    assert "all namespaces" in f.detail


def test_watch_cluster_wide(cfg):
    [f] = run([ev(verb="watch", resource="secrets", namespace="", user=SA)], cfg)
    assert f.rule == "KA030"


def test_namespaced_list_is_not_cluster_wide(cfg):
    assert run([ev(verb="list", resource="secrets", namespace="team-a", user=SA)], cfg) == []


def test_controller_manager_trusted(cfg):
    e = ev(verb="list", resource="secrets", namespace="", user="system:kube-controller-manager")
    assert run([e], cfg) == []


def test_denied_list(cfg):
    assert run([ev(verb="list", resource="secrets", namespace="", user=SA, code=403)], cfg) == []


def gets(n, spacing=5, user=SA, **kw):
    return [
        ev(
            verb="get",
            resource="secrets",
            namespace=f"ns{i % 3}",
            name=f"s{i}",
            user=user,
            at=i * spacing,
            **kw,
        )
        for i in range(n)
    ]


def test_read_burst(cfg):
    [f] = run(gets(12), cfg)
    assert f.rule == "KA031"
    assert f.count == 12
    assert f.end_time is not None
    assert "ns0,ns1,ns2" in f.detail


def test_read_burst_below_threshold(cfg):
    assert run(gets(9), cfg) == []


def test_reads_spread_out(cfg):
    assert run(gets(30, spacing=120), cfg) == []


def test_two_bursts(cfg):
    events = gets(10) + [
        ev(verb="get", resource="secrets", namespace="x", name=f"t{i}", user=SA, at=3600 + i)
        for i in range(10)
    ]
    found = run(events, cfg)
    assert [f.count for f in found] == [10, 10]


def test_threshold_configurable(cfg):
    cfg.secret_read_threshold = 3
    assert len(run(gets(3), cfg)) == 1


def test_other_users_not_combined(cfg):
    events = gets(6, user="a") + gets(6, user="b")
    assert run(events, cfg) == []


def test_configmaps_not_counted(cfg):
    events = [ev(verb="get", resource="configmaps", name=f"c{i}", at=i) for i in range(20)]
    assert run(events, cfg) == []
