"""Bindings and service account tokens: how a foothold becomes persistent."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity

CLUSTER_ADMIN_BINDING = Rule("KA040", Severity.CRITICAL, "binding to cluster-admin")
PUBLIC_BINDING = Rule("KA041", Severity.CRITICAL, "binding to anonymous or all users")
SA_TOKEN = Rule("KA050", Severity.HIGH, "service account token requested")
RULES = [CLUSTER_ADMIN_BINDING, PUBLIC_BINDING, SA_TOKEN]

RBAC_GROUP = "rbac.authorization.k8s.io"
BINDINGS = ("clusterrolebindings", "rolebindings")

# subject (kind, name) -> severity
PUBLIC_SUBJECTS = {
    ("User", "system:anonymous"): Severity.CRITICAL,
    ("Group", "system:unauthenticated"): Severity.CRITICAL,
    ("Group", "system:authenticated"): Severity.HIGH,
}


def subject_str(s: dict[str, Any]) -> str:
    kind = s.get("kind", "?")
    name = s.get("name", "?")
    if kind == "ServiceAccount":
        return f"ServiceAccount:{s.get('namespace', '?')}/{name}"
    return f"{kind}:{name}"


def _binding_name(ev: Event, obj: dict[str, Any]) -> str:
    name = ev.name or (obj.get("metadata") or {}).get("name", "")
    kind = "ClusterRoleBinding" if ev.resource == "clusterrolebindings" else "RoleBinding"
    return f"{kind}/{ev.namespace}/{name}" if ev.namespace else f"{kind}/{name}"


def check_bindings(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    for ev in events:
        if ev.api_group != RBAC_GROUP or ev.resource not in BINDINGS or ev.subresource:
            continue
        if ev.verb not in ("create", "update") or not ev.succeeded:
            continue
        obj = ev.request_object
        if not obj:
            continue
        ref = obj.get("roleRef") or {}
        role = f"{ref.get('kind', '?')}/{ref.get('name', '?')}"
        subjects = [s for s in obj.get("subjects") or [] if isinstance(s, dict)]
        who = ", ".join(subject_str(s) for s in subjects) or "no subjects"
        binding = _binding_name(ev, obj)

        if ref.get("kind") == "ClusterRole" and ref.get("name") == "cluster-admin":
            sev = Severity.CRITICAL if ev.resource == "clusterrolebindings" else Severity.HIGH
            yield Finding.of(
                CLUSTER_ADMIN_BINDING, ev, f"{ev.verb} {binding} -> {role} for {who}", sev
            )

        public = [
            (PUBLIC_SUBJECTS[(s.get("kind"), s.get("name"))], subject_str(s))
            for s in subjects
            if (s.get("kind"), s.get("name")) in PUBLIC_SUBJECTS
        ]
        if public:
            sev = max(p[0] for p in public)
            names = ", ".join(p[1] for p in public)
            yield Finding.of(PUBLIC_BINDING, ev, f"{ev.verb} {binding} -> {role} for {names}", sev)


def check_tokens(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    for ev in events:
        if ev.resource != "serviceaccounts" or ev.subresource != "token":
            continue
        if ev.verb != "create" or not ev.authorized or cfg.trusted(ev.user):
            continue
        detail = f"token for ServiceAccount {ev.namespace}/{ev.name}"
        spec = (ev.request_object or {}).get("spec") or {}
        if spec.get("expirationSeconds"):
            detail += f" expiry={spec['expirationSeconds']}s"
        if spec.get("audiences"):
            detail += " audiences=" + ",".join(map(str, spec["audiences"]))
        sev = Severity.CRITICAL if ev.namespace in cfg.sensitive_namespaces else None
        yield Finding.of(SA_TOKEN, ev, detail, sev)


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    events = list(events)
    yield from check_bindings(events, cfg)
    yield from check_tokens(events, cfg)
