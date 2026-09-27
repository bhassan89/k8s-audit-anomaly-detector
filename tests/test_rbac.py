import pytest

from k8saudit.findings import Severity
from k8saudit.rules import rbac

from conftest import ev

RBAC = "rbac.authorization.k8s.io"


def binding(role="cluster-admin", kind="ClusterRole", subjects=None, name="b"):
    return {
        "metadata": {"name": name},
        "roleRef": {"apiGroup": RBAC, "kind": kind, "name": role},
        "subjects": subjects or [{"kind": "User", "name": "mallory"}],
    }


def bind(obj, resource="clusterrolebindings", namespace="", code=201, verb="create", **kw):
    return ev(
        verb=verb, resource=resource, namespace=namespace, group=RBAC, code=code, obj=obj, **kw
    )


def run(events, cfg):
    return list(rbac.check(events, cfg))


def test_cluster_admin_cluster_binding(cfg):
    [f] = run([bind(binding())], cfg)
    assert (f.rule, f.severity) == ("KA040", Severity.CRITICAL)
    assert "ClusterRoleBinding/b -> ClusterRole/cluster-admin for User:mallory" in f.detail


def test_cluster_admin_namespaced_binding(cfg):
    [f] = run([bind(binding(), resource="rolebindings", namespace="team-a")], cfg)
    assert (f.rule, f.severity) == ("KA040", Severity.HIGH)
    assert "RoleBinding/team-a/b" in f.detail


def test_update_counts(cfg):
    assert len(run([bind(binding(), verb="update", code=200)], cfg)) == 1


@pytest.mark.parametrize(
    "obj,kw",
    [
        (binding(role="view"), {}),
        (
            binding(kind="Role", role="cluster-admin"),
            {"resource": "rolebindings", "namespace": "x"},
        ),
        (binding(), {"code": 403}),
        (binding(), {"verb": "delete", "code": 200}),
        (None, {}),
    ],
)
def test_not_cluster_admin(cfg, obj, kw):
    assert run([bind(obj, **kw)], cfg) == []


@pytest.mark.parametrize(
    "subject,sev",
    [
        ({"kind": "User", "name": "system:anonymous"}, Severity.CRITICAL),
        ({"kind": "Group", "name": "system:unauthenticated"}, Severity.CRITICAL),
        ({"kind": "Group", "name": "system:authenticated"}, Severity.HIGH),
    ],
)
def test_public_binding(cfg, subject, sev):
    [f] = run([bind(binding(role="view", subjects=[subject]))], cfg)
    assert (f.rule, f.severity) == ("KA041", sev)


def test_public_cluster_admin_gives_both(cfg):
    obj = binding(subjects=[{"kind": "Group", "name": "system:unauthenticated"}])
    assert sorted(f.rule for f in run([bind(obj)], cfg)) == ["KA040", "KA041"]


def token(user="alice@example.com", namespace="team-a", code=201, verb="create", **kw):
    return ev(
        verb=verb,
        resource="serviceaccounts",
        namespace=namespace,
        name="builder",
        sub="token",
        user=user,
        code=code,
        **kw,
    )


def test_token_by_user(cfg):
    obj = {"spec": {"audiences": ["vault"], "expirationSeconds": 3600}}
    [f] = run([token(obj=obj)], cfg)
    assert (f.rule, f.severity) == ("KA050", Severity.HIGH)
    assert "team-a/builder expiry=3600s audiences=vault" in f.detail


def test_token_in_kube_system(cfg):
    [f] = run([token(namespace="kube-system")], cfg)
    assert f.severity == Severity.CRITICAL


@pytest.mark.parametrize(
    "kw",
    [
        {"user": "system:node:ip-10-0-1-10.ec2.internal"},
        {"code": 403},
        {"verb": "get"},
    ],
)
def test_token_not_reported(cfg, kw):
    assert run([token(**kw)], cfg) == []


def test_serviceaccount_create_is_not_token(cfg):
    e = ev(verb="create", resource="serviceaccounts", namespace="team-a", code=201)
    assert run([e], cfg) == []
