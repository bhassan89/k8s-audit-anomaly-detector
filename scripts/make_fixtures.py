#!/usr/bin/env python3
"""Generate the synthetic audit log fixtures under tests/fixtures.

Deterministic: the same seed gives byte-identical files, so a diff after
running this means the generator changed.

    python scripts/make_fixtures.py

Scenario
--------
A small cluster with two app namespaces (team-a, team-b), a monitoring stack
and a CI deployer. training.jsonl is three ordinary weekdays, benign_day.jsonl
is the fourth. attack_chain.jsonl is the fifth day: a normal morning, then in
the evening

  21:02  anonymous probing from 203.0.113.50, some 401s with a junk token,
         and a misconfigured binding lets anonymous list pods in "legacy"
  21:10  alice's leaked kubeconfig used from 198.51.100.7: a fast discovery
         sweep (mostly 403s), then exec into a team-a pod to read the
         mounted service account token
  21:14  that token (team-a:builder) execs into kube-system, creates a
         privileged hostPID pod with / mounted, and a pod adding SYS_ADMIN
  21:20  builder lists secrets cluster-wide and reads kube-system secrets
  21:25  builder binds itself to cluster-admin, gives system:unauthenticated
         view, and mints a token for a kube-system service account
"""

from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
SEED = 1010
DAY0 = datetime(2026, 10, 5, tzinfo=timezone.utc)  # a Monday

KUBECTL = "kubectl/v1.33.1 (linux/amd64) kubernetes/8adc0f0"
rng = random.Random(SEED)


def uid() -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def path_for(resource, namespace=None, name=None, sub=None, group=""):
    base = "/api/v1" if not group else f"/apis/{group}/v1"
    p = base
    if namespace:
        p += f"/namespaces/{namespace}"
    p += f"/{resource}"
    if name:
        p += f"/{name}"
    if sub:
        p += f"/{sub}"
    return p


def event(
    t,
    user,
    verb,
    *,
    resource=None,
    namespace=None,
    name=None,
    sub=None,
    group="",
    uri=None,
    code=200,
    ip="10.0.4.21",
    groups=("system:authenticated",),
    ua=KUBECTL,
    obj=None,
    stage="ResponseComplete",
):
    level = "RequestResponse" if obj is not None else "Metadata"
    ev = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": level,
        "auditID": uid(),
        "stage": stage,
        "requestURI": uri or path_for(resource, namespace, name, sub, group),
        "verb": verb,
        "user": {"username": user, "groups": list(groups)} if user else {},
        "sourceIPs": [ip],
        "userAgent": ua,
        "responseStatus": {"metadata": {}, "code": code},
        "requestReceivedTimestamp": ts(t),
        "stageTimestamp": ts(t + timedelta(milliseconds=rng.randint(2, 40))),
    }
    if resource:
        ref = {"resource": resource, "apiVersion": "v1"}
        if namespace:
            ref["namespace"] = namespace
        if name:
            ref["name"] = name
        if sub:
            ref["subresource"] = sub
        if group:
            ref["apiGroup"] = group
        ev["objectRef"] = ref
    if code in (401,):
        del ev["user"]
    if code not in (401,):
        decision = "forbid" if code == 403 else "allow"
        ev["annotations"] = {"authorization.k8s.io/decision": decision}
    if obj is not None:
        ev["requestObject"] = obj
    return ev


def pod(name, image, namespace, **spec_extra):
    spec = {"containers": [{"name": "app", "image": image}]}
    spec.update(spec_extra)
    return {
        "kind": "Pod",
        "apiVersion": "v1",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def deployment(name, namespace, image):
    return {
        "kind": "Deployment",
        "apiVersion": "apps/v1",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "replicas": 2,
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [
                        {
                            "name": name,
                            "image": image,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ]
                },
            },
        },
    }


# ---------------------------------------------------------------- benign day

ALICE = ("alice@example.com", "10.0.4.21", ("dev", "system:authenticated"))
BOB = ("bob@example.com", "10.0.4.35", ("ops", "system:authenticated"))
CAROL = ("carol@example.com", "10.0.4.40", ("dev", "system:authenticated"))
DEPLOYER = (
    "system:serviceaccount:ci:deployer",
    "10.0.8.12",
    ("system:serviceaccounts", "system:serviceaccounts:ci", "system:authenticated"),
)
PROM = (
    "system:serviceaccount:monitoring:prometheus",
    "10.0.9.5",
    ("system:serviceaccounts", "system:serviceaccounts:monitoring", "system:authenticated"),
)

# (verb, resource, namespace, name, sub, group)
ALICE_ACTIONS = [
    ("list", "pods", "team-a", None, None, ""),
    ("get", "pods", "team-a", "web-7d9f8-x2k4p", None, ""),
    ("get", "pods", "team-a", "web-7d9f8-x2k4p", "log", ""),
    ("list", "services", "team-a", None, None, ""),
    ("get", "deployments", "team-a", "web", None, "apps"),
    ("list", "events", "team-a", None, None, ""),
    ("get", "configmaps", "team-a", "web-config", None, ""),
]
BOB_ACTIONS = [
    ("list", "nodes", None, None, None, ""),
    ("list", "pods", None, None, None, ""),
    ("get", "pods", "kube-system", "coredns-5d78c9869d-8hq2n", None, ""),
    ("get", "configmaps", "kube-system", "aws-auth", None, ""),
    ("list", "namespaces", None, None, None, ""),
]
CAROL_ACTIONS = [
    ("list", "pods", "team-b", None, None, ""),
    ("get", "deployments", "team-b", "api", None, "apps"),
]
DEPLOYER_ACTIONS = [
    ("get", "deployments", "team-a", "web", None, "apps"),
    ("patch", "deployments", "team-a", "web", None, "apps"),
    ("get", "deployments", "team-b", "api", None, "apps"),
    ("patch", "deployments", "team-b", "api", None, "apps"),
]
PROM_ACTIONS = [
    ("list", "pods", None, None, None, ""),
    ("list", "nodes", None, None, None, ""),
    ("list", "endpoints", None, None, None, ""),
]


def do(t, who, a, **kw):
    user, ip, groups = who
    verb, resource, ns, name, sub, group = a
    return event(
        t,
        user,
        verb,
        resource=resource,
        namespace=ns,
        name=name,
        sub=sub,
        group=group,
        ip=ip,
        groups=groups,
        **kw,
    )


def at(day, hour, minute=0, second=0):
    return day + timedelta(hours=hour, minutes=minute, seconds=second)


def jitter(day, hour):
    return at(day, hour, rng.randint(0, 59), rng.randint(0, 59))


def benign_day(day):
    out = []
    # load balancer health checks, all day, allowed for anonymous by default
    for hour in range(24):
        for path in ("/healthz", "/readyz"):
            out.append(
                event(
                    jitter(day, hour),
                    "system:anonymous",
                    "get",
                    uri=path,
                    ip="10.0.0.2",
                    groups=("system:unauthenticated",),
                    ua="ELB-HealthChecker/2.0",
                )
            )
    # prometheus scrapes service discovery all day
    for hour in range(24):
        for a in rng.sample(PROM_ACTIONS, 2):
            out.append(do(jitter(day, hour), PROM, a, ua="prometheus/v3.4.0"))
    # every catalog action at least once a day, then random extras in office hours
    for who, actions, lo, hi in (
        (ALICE, ALICE_ACTIONS, 3, 8),
        (BOB, BOB_ACTIONS, 1, 4),
        (CAROL, CAROL_ACTIONS, 0, 2),
    ):
        for a in actions:
            out.append(do(jitter(day, rng.randint(9, 17)), who, a))
        for hour in range(9, 18):
            for _ in range(rng.randint(lo, hi)):
                out.append(do(jitter(day, hour), who, rng.choice(actions)))
    # carol pokes at team-a now and then and gets told no
    for _ in range(3):
        out.append(
            do(
                jitter(day, rng.randint(10, 16)),
                CAROL,
                ("list", "pods", "team-a", None, None, ""),
                code=403,
            )
        )
    # a laptop with an expired token
    for _ in range(2):
        out.append(
            event(
                jitter(day, 9),
                None,
                "list",
                resource="pods",
                namespace="team-a",
                code=401,
                ip="10.0.4.50",
            )
        )
    # CI deploys a couple of times
    for hour in rng.sample(range(10, 18), 2):
        for a in DEPLOYER_ACTIONS:
            out.append(do(jitter(day, hour), DEPLOYER, a, ua="argocd-application-controller/v3.0"))
    out.append(
        do(
            jitter(day, 15),
            DEPLOYER,
            ("create", "deployments", "team-b", None, None, "apps"),
            ua="argocd-application-controller/v3.0",
            code=201,
            obj=deployment("worker", "team-b", "registry.example.com/worker:1.4.2"),
        )
    )
    # control plane: trusted, should never show up
    out.append(
        event(
            jitter(day, 12),
            "system:serviceaccount:kube-system:replicaset-controller",
            "create",
            resource="pods",
            namespace="team-b",
            code=201,
            ip="10.0.1.4",
            obj=pod("worker-6b7c-abcde", "registry.example.com/worker:1.4.2", "team-b"),
        )
    )
    for hour in range(0, 24, 3):
        out.append(
            event(
                jitter(day, hour),
                "system:node:ip-10-0-1-10.ec2.internal",
                "create",
                resource="serviceaccounts",
                namespace="team-a",
                name="web",
                sub="token",
                code=201,
                ip="10.0.1.10",
                groups=("system:nodes", "system:authenticated"),
                ua="kubelet/v1.33.1",
            )
        )
        out.append(
            event(
                jitter(day, hour),
                "system:kube-controller-manager",
                "list",
                resource="secrets",
                code=200,
                ip="10.0.1.4",
                ua="kube-controller-manager/v1.33.1",
            )
        )
    return out


# -------------------------------------------------------------- attack chain

ATTACKER_IP = "198.51.100.7"
PROBE_IP = "203.0.113.50"
BUILDER = (
    "system:serviceaccount:team-a:builder",
    ATTACKER_IP,
    ("system:serviceaccounts", "system:serviceaccounts:team-a", "system:authenticated"),
)
ALICE_STOLEN = (ALICE[0], ATTACKER_IP, ALICE[2])
ANON = ("system:anonymous", PROBE_IP, ("system:unauthenticated",))
CURL = "curl/8.7.1"


def exec_uri(ns, pod_name, container, *command):
    q = "&".join(f"command={c.replace(' ', '+').replace('/', '%2F')}" for c in command)
    base = f"/api/v1/namespaces/{ns}/pods/{pod_name}/exec"
    return f"{base}?{q}&container={container}&stderr=true&stdout=true"


def exec_event(t, who, ns, pod_name, container, *command, code=101, stages=True):
    """An exec session, logged at ResponseStarted and ResponseComplete like a real one."""
    user, ip, groups = who
    started = event(
        t,
        user,
        "create",
        resource="pods",
        namespace=ns,
        name=pod_name,
        sub="exec",
        uri=exec_uri(ns, pod_name, container, *command),
        code=code,
        ip=ip,
        groups=groups,
        stage="ResponseStarted",
    )
    if not stages or code != 101:
        started["stage"] = "ResponseComplete"
        return [started]
    done = json.loads(json.dumps(started))
    done["stage"] = "ResponseComplete"
    done["stageTimestamp"] = ts(t + timedelta(seconds=rng.randint(3, 40)))
    return [started, done]


def attack_day(day):
    out = []
    # a normal morning
    for hour in range(9, 12):
        for _ in range(rng.randint(2, 5)):
            out.append(do(jitter(day, hour), ALICE, rng.choice(ALICE_ACTIONS)))
    for hour in range(24):
        out.append(
            event(
                jitter(day, hour),
                "system:anonymous",
                "get",
                uri="/healthz",
                ip="10.0.0.2",
                groups=("system:unauthenticated",),
                ua="ELB-HealthChecker/2.0",
            )
        )
        out.append(do(jitter(day, hour), PROM, PROM_ACTIONS[0], ua="prometheus/v3.4.0"))

    t = at(day, 21, 2)
    # 1. anonymous probe
    probes = [
        ("list", "namespaces", None),
        ("list", "secrets", None),
        ("list", "nodes", None),
        ("list", "pods", "default"),
        ("list", "pods", "kube-system"),
        ("list", "secrets", "kube-system"),
        ("list", "configmaps", "kube-system"),
        ("list", "pods", "team-a"),
        ("list", "serviceaccounts", "team-a"),
    ]
    for verb, res, ns in probes:
        t += timedelta(seconds=rng.randint(4, 12))
        out.append(do(t, ANON, (verb, res, ns, None, None, ""), code=403, ua=CURL))
    for verb, res, ns, name in (
        ("list", "pods", "legacy", None),
        ("get", "configmaps", "legacy", "app-env"),
    ):
        t += timedelta(seconds=5)
        out.append(do(t, ANON, (verb, res, ns, name, None, ""), code=200, ua=CURL))
    out.append(
        do(
            t + timedelta(seconds=2),
            ANON,
            ("get", None, None, None, None, ""),
            uri="/version",
            ua=CURL,
        )
    )
    for _ in range(12):
        t += timedelta(seconds=rng.randint(2, 6))
        out.append(
            event(
                t, None, "list", resource="pods", namespace="team-a", code=401, ip=PROBE_IP, ua=CURL
            )
        )

    # 2. alice's stolen kubeconfig: discovery sweep, then exec
    t = at(day, 21, 10)
    sweep_ns = ["default", "kube-system", "team-b", "monitoring", "ci", "legacy", "istio-system"]
    for i in range(30):
        ns = sweep_ns[i % len(sweep_ns)]
        res = ("pods", "secrets", "serviceaccounts", "roles")[i % 4]
        t += timedelta(seconds=rng.randint(1, 4))
        out.append(do(t, ALICE_STOLEN, ("list", res, ns, None, None, ""), code=403))
    for a in ALICE_ACTIONS[:3]:
        t += timedelta(seconds=2)
        out.append(do(t, ALICE_STOLEN, a))
    t += timedelta(seconds=10)
    out += exec_event(
        t, ALICE_STOLEN, "kube-system", "coredns-5d78c9869d-8hq2n", "coredns", "sh", code=403
    )
    t += timedelta(seconds=20)
    out += exec_event(
        t,
        ALICE_STOLEN,
        "team-a",
        "web-7d9f8-x2k4p",
        "web",
        "sh",
        "-c",
        "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
    )

    # 3. builder token: exec into kube-system, privileged pods
    t = at(day, 21, 14)
    out += exec_event(t, BUILDER, "kube-system", "aws-node-7hx2q", "aws-node", "id")
    t += timedelta(minutes=1)
    node_shell = pod(
        "node-shell",
        "alpine:3.20",
        "kube-system",
        hostPID=True,
        hostNetwork=True,
        volumes=[{"name": "host", "hostPath": {"path": "/"}}],
    )
    node_shell["spec"]["containers"][0].update(
        securityContext={"privileged": True},
        command=["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "sh"],
        volumeMounts=[{"name": "host", "mountPath": "/host"}],
    )
    out.append(
        do(t, BUILDER, ("create", "pods", "kube-system", None, None, ""), code=201, obj=node_shell)
    )
    t += timedelta(seconds=30)
    debug = pod("debug-tools", "nicolaka/netshoot", "team-a")
    debug["spec"]["containers"][0]["securityContext"] = {
        "capabilities": {"add": ["SYS_ADMIN", "NET_ADMIN"]}
    }
    out.append(do(t, BUILDER, ("create", "pods", "team-a", None, None, ""), code=201, obj=debug))
    t += timedelta(seconds=15)
    out += exec_event(t, BUILDER, "team-a", "debug-tools", "app", "ip", "addr")
    t += timedelta(seconds=20)
    out += exec_event(
        t,
        BUILDER,
        "kube-system",
        "node-shell",
        "app",
        "sh",
        "-c",
        "cat /etc/kubernetes/kubelet.conf",
    )

    # 4. secrets dump
    t = at(day, 21, 20)
    out.append(do(t, BUILDER, ("list", "secrets", None, None, None, "")))
    secrets = [
        ("kube-system", "aws-load-balancer-tls"),
        ("kube-system", "coredns-token"),
        ("kube-system", "ebs-csi-controller-sa-token"),
        ("kube-system", "bootstrap-token-abcdef"),
        ("team-a", "db-credentials"),
        ("team-a", "stripe-api-key"),
        ("team-a", "web-tls"),
        ("team-b", "api-db"),
        ("team-b", "jwt-signing-key"),
        ("ci", "registry-push"),
        ("ci", "github-deploy-key"),
        ("monitoring", "grafana-admin"),
        ("legacy", "app-env"),
        ("kube-system", "cluster-autoscaler-token"),
    ]
    for ns, name in secrets:
        t += timedelta(seconds=rng.randint(3, 9))
        out.append(do(t, BUILDER, ("get", "secrets", ns, name, None, "")))

    # 5. persistence; a few denied attempts first
    t = at(day, 21, 23)
    for i in range(22):
        t += timedelta(seconds=rng.randint(1, 3))
        node = f"ip-10-0-{i % 3 + 1}-10.ec2.internal"
        out.append(do(t, BUILDER, ("get", "nodes", None, node, "proxy", ""), code=403))
    t = at(day, 21, 25)
    crb = {
        "kind": "ClusterRoleBinding",
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "metadata": {"name": "backup-operator"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "cluster-admin",
        },
        "subjects": [{"kind": "ServiceAccount", "name": "builder", "namespace": "team-a"}],
    }
    out.append(
        do(
            t,
            BUILDER,
            ("create", "clusterrolebindings", None, None, None, "rbac.authorization.k8s.io"),
            code=201,
            obj=crb,
        )
    )
    t += timedelta(seconds=40)
    rb = {
        "kind": "RoleBinding",
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "metadata": {"name": "public-status", "namespace": "legacy"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
        "subjects": [
            {
                "kind": "Group",
                "name": "system:unauthenticated",
                "apiGroup": "rbac.authorization.k8s.io",
            }
        ],
    }
    out.append(
        do(
            t,
            BUILDER,
            ("create", "rolebindings", "legacy", None, None, "rbac.authorization.k8s.io"),
            code=201,
            obj=rb,
        )
    )
    t += timedelta(minutes=2)
    token_req = {
        "kind": "TokenRequest",
        "apiVersion": "authentication.k8s.io/v1",
        "spec": {"audiences": ["https://kubernetes.default.svc"], "expirationSeconds": 86400},
    }
    out.append(
        do(
            t,
            BUILDER,
            (
                "create",
                "serviceaccounts",
                "kube-system",
                "clusterrole-aggregation-controller",
                "token",
                "",
            ),
            code=201,
            obj=token_req,
        )
    )
    return out


def write_jsonl(name, events):
    events = sorted(events, key=lambda e: (e["stageTimestamp"], e["auditID"]))
    path = OUT / name
    with path.open("w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
    print(f"{path.relative_to(OUT.parent.parent)}: {len(events)} events")
    return events


def cloudwatch_line(e):
    t = datetime.fromisoformat(e["stageTimestamp"].replace("Z", "+00:00"))
    ms = int(t.timestamp() * 1000)
    return {
        "timestamp": ms,
        "message": json.dumps(e, separators=(",", ":")),
        "logStreamName": "kube-apiserver-audit-3f6c1e0d9a2b4c7e8f1a2b3c4d5e6f70",
        "ingestionTime": ms + 1800,
        "eventId": str(rng.getrandbits(64)),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    training = []
    for d in range(3):
        training += benign_day(DAY0 + timedelta(days=d))
    write_jsonl("training.jsonl", training)
    write_jsonl("benign_day.jsonl", benign_day(DAY0 + timedelta(days=3)))
    attack = write_jsonl("attack_chain.jsonl", attack_day(DAY0 + timedelta(days=4)))

    # EKS: the same attack's highlights as exported from CloudWatch Logs
    picks = [
        e
        for e in attack
        if e["sourceIPs"][0] in (ATTACKER_IP, PROBE_IP)
        and (e.get("objectRef") or {}).get("subresource") in ("exec", "token", None)
    ]
    picks = [e for e in picks if e["verb"] == "create" or e["responseStatus"]["code"] == 200][:12]
    with (OUT / "eks_cloudwatch.jsonl").open("w", encoding="utf-8") as fh:
        for e in picks:
            fh.write(json.dumps(cloudwatch_line(e), separators=(",", ":")) + "\n")
    print(f"tests/fixtures/eks_cloudwatch.jsonl: {len(picks)} events")
    with (OUT / "eks_filter_log_events.json").open("w", encoding="utf-8") as fh:
        json.dump(
            {"events": [cloudwatch_line(e) for e in picks[:4]], "searchedLogStreams": []},
            fh,
            indent=2,
        )
        fh.write("\n")
    print("tests/fixtures/eks_filter_log_events.json: 4 events")


if __name__ == "__main__":
    main()
