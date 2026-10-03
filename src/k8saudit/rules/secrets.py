"""Secret enumeration."""

from __future__ import annotations

from collections.abc import Iterable

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity
from k8saudit.rules._util import grouped_bursts, minutes, top

SECRETS_CLUSTER_LIST = Rule("KA030", Severity.HIGH, "secrets listed cluster-wide")
SECRETS_BURST = Rule("KA031", Severity.HIGH, "secret read burst")
RULES = [SECRETS_CLUSTER_LIST, SECRETS_BURST]

READ_VERBS = ("get", "list", "watch")


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    reads: list[Event] = []
    for ev in events:
        if ev.resource != "secrets" or ev.subresource or ev.verb not in READ_VERBS:
            continue
        if not ev.authorized or cfg.trusted(ev.user):
            continue
        reads.append(ev)
        if ev.verb in ("list", "watch") and not ev.namespace:
            # list returns every secret's data, not just names
            yield Finding.of(SECRETS_CLUSTER_LIST, ev, f"{ev.verb} secrets in all namespaces")

    for _user, evs in grouped_bursts(
        reads, lambda e: e.user, cfg.window, cfg.secret_read_threshold
    ):
        span = minutes(evs[-1].time - evs[0].time)
        namespaces = top((e.namespace or "*" for e in evs), 8)
        names = top((e.target for e in evs if e.name), 5)
        detail = f"{len(evs)} secret reads in {span}, namespaces: {namespaces}"
        if names:
            detail += f", e.g. {names}"
        yield Finding.of_many(SECRETS_BURST, evs, detail)
