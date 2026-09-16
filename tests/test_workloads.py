import copy

import pytest

from k8saudit.findings import Severity
from k8saudit.rules import workloads

from conftest import ev

POD = {
    "kind": "Pod",
    "metadata": {"name": "p", "namespace": "team-a"},
    "spec": {"containers": [{"name": "app", "image": "nginx"}]},
}


def pod_with(**spec):
    p = copy.deepcopy(POD)
    p["spec"].update(spec)
    return p


def container_sc(sc):
    p = copy.deepcopy(POD)
    p["spec"]["containers"][0]["securityContext"] = sc
    return p


def create(obj, resource="pods", user="alice@example.com", code=201, verb="create", **kw):
    return ev(verb=verb, user=user, resource=resource, namespace="team-a", code=code, obj=obj, **kw)


def run(events, cfg):
    return list(workloads.check(events, cfg))


@pytest.mark.parametrize(
    "obj,sev,reason",
    [
        (container_sc({"privileged": True}), Severity.CRITICAL, "privileged container app"),
        (pod_with(hostPID=True), Severity.CRITICAL, "hostPID"),
        (pod_with(hostNetwork=True), Severity.HIGH, "hostNetwork"),
        (pod_with(hostIPC=True), Severity.HIGH, "hostIPC"),
        (
            pod_with(volumes=[{"name": "r", "hostPath": {"path": "/"}}]),
            Severity.CRITICAL,
            "hostPath /",
        ),
        (
            pod_with(volumes=[{"name": "s", "hostPath": {"path": "/var/run/docker.sock"}}]),
            Severity.CRITICAL,
            "hostPath /var/run/docker.sock",
        ),
        (
            pod_with(volumes=[{"name": "d", "hostPath": {"path": "/data/cache"}}]),
            Severity.HIGH,
            "hostPath /data/cache",
        ),
        (
            container_sc({"capabilities": {"add": ["SYS_ADMIN"]}}),
            Severity.CRITICAL,
            "adds SYS_ADMIN",
        ),
        (
            container_sc({"capabilities": {"add": ["cap_net_admin"]}}),
            Severity.HIGH,
            "adds NET_ADMIN",
        ),
    ],
)
def test_privileged_pod(cfg, obj, sev, reason):
    [f] = run([create(obj)], cfg)
    assert f.rule == "KA020"
    assert f.severity == sev
    assert reason in f.detail


def test_benign_pod(cfg):
    obj = container_sc({"capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]}})
    obj["spec"]["volumes"] = [{"name": "tmp", "emptyDir": {}}]
    assert run([create(obj)], cfg) == []


def test_init_container_counts(cfg):
    obj = pod_with(initContainers=[{"name": "init", "securityContext": {"privileged": True}}])
    [f] = run([create(obj)], cfg)
    assert "privileged container init" in f.detail


def test_deployment_template(cfg):
    obj = {
        "kind": "Deployment",
        "metadata": {"name": "agent"},
        "spec": {"template": {"spec": pod_with(hostPID=True)["spec"]}},
    }
    [f] = run([create(obj, resource="deployments", group="apps")], cfg)
    assert "create deployments team-a/agent: hostPID" in f.detail


def test_cronjob_template(cfg):
    spec = container_sc({"privileged": True})["spec"]
    obj = {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}}}
    assert len(run([create(obj, resource="cronjobs", group="batch")], cfg)) == 1


def test_generate_name(cfg):
    obj = pod_with(hostPID=True)
    obj["metadata"] = {"generateName": "debug-"}
    [f] = run([create(obj)], cfg)
    assert "team-a/debug-*" in f.detail


def test_ephemeral_container(cfg):
    obj = copy.deepcopy(POD)
    obj["spec"]["ephemeralContainers"] = [
        {"name": "debugger", "securityContext": {"privileged": True}}
    ]
    e = create(obj, verb="update", sub="ephemeralcontainers", name="p", code=200)
    [f] = run([e], cfg)
    assert "pods/ephemeralcontainers" in f.detail


@pytest.mark.parametrize(
    "kw",
    [
        {"code": 403},
        {"code": 422},
        {"user": "system:serviceaccount:kube-system:daemon-set-controller"},
        {"user": "system:node:ip-10-0-1-10.ec2.internal"},
        {"verb": "patch"},
        {"verb": "get", "code": 200},
    ],
)
def test_not_reported(cfg, kw):
    assert run([create(container_sc({"privileged": True}), **kw)], cfg) == []


def test_no_request_body(cfg):
    assert run([create(None)], cfg) == []


def test_untrusting_controllers(cfg):
    cfg.trusted_users = ()
    e = create(container_sc({"privileged": True}), user="system:node:n1")
    assert len(run([e], cfg)) == 1
