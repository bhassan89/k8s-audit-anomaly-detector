"""Detection rules. Each module has RULES (metadata) and check(events, cfg)."""

from __future__ import annotations

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule
from k8saudit.rules import anonymous, auth, rbac, secrets, sessions, workloads

MODULES = (sessions, anonymous, workloads, secrets, rbac, auth)

RULES: dict[str, Rule] = {r.id: r for m in MODULES for r in m.RULES}


def run(events: list[Event], cfg: Config) -> list[Finding]:
    out: list[Finding] = []
    for m in MODULES:
        out.extend(f for f in m.check(events, cfg) if f.rule not in cfg.disabled)
    return sorted(out, key=Finding.sort_key)
