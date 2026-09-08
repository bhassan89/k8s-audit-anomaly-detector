"""Detection settings."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from fnmatch import fnmatchcase

# Control plane identities. They read secrets, create pods and request
# service account tokens all day as part of normal operation. Glob patterns.
DEFAULT_TRUSTED = (
    "system:kube-controller-manager",
    "system:kube-scheduler",
    "system:kube-proxy",
    "system:apiserver",
    "system:node:*",
    "system:serviceaccount:kube-system:*",
    "eks:*",
)


@dataclass
class Config:
    window: timedelta = timedelta(minutes=5)
    secret_read_threshold: int = 10
    anon_denied_threshold: int = 5
    auth_failure_threshold: int = 10
    forbidden_threshold: int = 20
    sensitive_namespaces: frozenset[str] = frozenset({"kube-system"})
    trusted_users: tuple[str, ...] = DEFAULT_TRUSTED
    disabled: frozenset[str] = frozenset()
    # anomaly layer
    z_threshold: float = 4.0
    spike_min_count: int = 20

    def trusted(self, user: str) -> bool:
        return any(fnmatchcase(user, p) for p in self.trusted_users)
