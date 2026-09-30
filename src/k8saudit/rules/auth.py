"""Bursts of failed authentication and authorization."""

from __future__ import annotations

from collections.abc import Iterable

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity
from k8saudit.rules._util import denied, grouped_bursts, is_anonymous, minutes, top

AUTHN_FAILURES = Rule("KA060", Severity.HIGH, "authentication failure burst")
FORBIDDEN_BURST = Rule("KA061", Severity.MEDIUM, "authorization denial burst")
RULES = [AUTHN_FAILURES, FORBIDDEN_BURST]


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    unauthenticated: list[Event] = []
    forbidden: list[Event] = []
    for ev in events:
        if ev.code == 401:
            unauthenticated.append(ev)
        elif denied(ev) and not is_anonymous(ev) and not cfg.trusted(ev.user):
            # anonymous denials are KA011
            forbidden.append(ev)

    # A failed login has no user, so group by where it came from.
    for ip, evs in grouped_bursts(
        unauthenticated, lambda e: e.source_ip, cfg.window, cfg.auth_failure_threshold
    ):
        agents = top((e.user_agent for e in evs), 3)
        f = Finding.of_many(
            AUTHN_FAILURES,
            evs,
            f"{len(evs)} 401s from {ip} in {minutes(evs[-1].time - evs[0].time)}, "
            f"user agents: {agents or '-'}",
        )
        yield f

    for _user, evs in grouped_bursts(
        forbidden, lambda e: e.user, cfg.window, cfg.forbidden_threshold
    ):
        what = top((f"{e.verb} {e.full_resource or e.target}" for e in evs), 5)
        yield Finding.of_many(
            FORBIDDEN_BURST,
            evs,
            f"{len(evs)} 403s in {minutes(evs[-1].time - evs[0].time)}: {what}",
        )
