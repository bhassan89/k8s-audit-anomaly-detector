"""Pods and pod controllers created with host access or extra privileges.

Needs the request body, so the audit policy must log pods and workload
controllers at Request or RequestResponse level. At Metadata level these
events carry no requestObject and are skipped.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable
from typing import Any

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity

PRIVILEGED = Rule("KA020", Severity.HIGH, "privileged workload created")
RULES = [PRIVILEGED]

# Where the pod spec sits in each kind's request body.
POD_SPEC_PATH: dict[str, tuple[str, ...]] = {
    "pods": ("spec",),
    "deployments": ("spec", "template", "spec"),
    "replicasets": ("spec", "template", "spec"),
    "statefulsets": ("spec", "template", "spec"),
    "daemonsets": ("spec", "template", "spec"),
    "jobs": ("spec", "template", "spec"),
    "cronjobs": ("spec", "jobTemplate", "spec", "template", "spec"),
    "replicationcontrollers": ("spec", "template", "spec"),
}

# Capabilities that amount to root on the node, or close to it.
CRITICAL_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE"}
DANGEROUS_CAPS = CRITICAL_CAPS | {
    "SYS_PTRACE",
    "SYS_RAWIO",
    "SYS_BOOT",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "NET_ADMIN",
    "BPF",
    "PERFMON",
}

# hostPath mounts that give access to the node's credentials, runtime or
# every other pod's data.
SENSITIVE_HOST_PATHS = (
    "/etc",
    "/proc",
    "/root",
    "/home",
    "/dev",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/run",
    "/run",
)


def pod_spec(obj: dict[str, Any], resource: str) -> dict[str, Any] | None:
    cur: Any = obj
    for key in POD_SPEC_PATH.get(resource, ()):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur if isinstance(cur, dict) else None


def _host_path_severity(path: str) -> Severity:
    p = posixpath.normpath(path or "/")
    if p == "/" or any(p == s or p.startswith(s + "/") for s in SENSITIVE_HOST_PATHS):
        return Severity.CRITICAL
    return Severity.HIGH


def inspect(spec: dict[str, Any]) -> list[tuple[Severity, str]]:
    """Reasons this pod spec is privileged, most severe first."""
    reasons: list[tuple[Severity, str]] = []
    if spec.get("hostPID") is True:
        reasons.append((Severity.CRITICAL, "hostPID"))
    if spec.get("hostNetwork") is True:
        reasons.append((Severity.HIGH, "hostNetwork"))
    if spec.get("hostIPC") is True:
        reasons.append((Severity.HIGH, "hostIPC"))

    for vol in spec.get("volumes") or []:
        hp = (vol or {}).get("hostPath")
        if isinstance(hp, dict):
            path = str(hp.get("path", ""))
            reasons.append((_host_path_severity(path), f"hostPath {path}"))

    containers = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        containers.extend(c for c in spec.get(key) or [] if isinstance(c, dict))
    for c in containers:
        name = c.get("name", "?")
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            reasons.append((Severity.CRITICAL, f"privileged container {name}"))
        added = ((sc.get("capabilities") or {}).get("add")) or []
        caps = sorted({str(a).upper().removeprefix("CAP_") for a in added} & DANGEROUS_CAPS)
        if caps:
            sev = Severity.CRITICAL if set(caps) & CRITICAL_CAPS else Severity.HIGH
            reasons.append((sev, f"container {name} adds {','.join(caps)}"))

    reasons.sort(key=lambda r: -int(r[0]))
    return reasons


def _object_name(ev: Event, obj: dict[str, Any]) -> str:
    meta = obj.get("metadata") or {}
    name = ev.name or meta.get("name") or ""
    if not name and meta.get("generateName"):
        name = meta["generateName"] + "*"
    return f"{ev.namespace}/{name}" if ev.namespace else name


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    for ev in events:
        if ev.resource not in POD_SPEC_PATH or ev.request_object is None:
            continue
        if ev.subresource == "ephemeralcontainers":
            if ev.verb not in ("update", "patch"):
                continue
        elif ev.subresource or ev.verb not in ("create", "update"):
            continue
        if not ev.succeeded or cfg.trusted(ev.user):
            continue
        spec = pod_spec(ev.request_object, ev.resource)
        if spec is None:
            continue
        reasons = inspect(spec)
        if not reasons:
            continue
        kind = ev.full_resource
        detail = f"{ev.verb} {kind} {_object_name(ev, ev.request_object)}: " + ", ".join(
            r for _, r in reasons
        )
        yield Finding.of(PRIVILEGED, ev, detail, reasons[0][0])
