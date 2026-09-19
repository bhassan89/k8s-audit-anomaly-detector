"""Requests from unauthenticated callers."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity
from k8saudit.rules._util import denied, grouped_bursts, is_anonymous, minutes, top

ANON_ALLOWED = Rule("KA010", Severity.CRITICAL, "anonymous request allowed")
ANON_PROBE = Rule("KA011", Severity.MEDIUM, "anonymous probing")
RULES = [ANON_ALLOWED, ANON_PROBE]

# Allowed for anonymous by the default system:public-info-viewer and
# system:service-account-issuer-discovery bindings. Load balancers hit
# these all day.
PUBLIC_PATHS = (
    "/healthz",
    "/livez",
    "/readyz",
    "/version",
    "/.well-known/openid-configuration",
    "/openid/v1/jwks",
)


def is_public_path(uri: str) -> bool:
    path = urlsplit(uri).path.rstrip("/") or "/"
    return any(path == p or path.startswith(p + "/") for p in PUBLIC_PATHS)


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    allowed: dict[tuple[str, str, str], Finding] = {}
    probes: list[Event] = []
    for ev in events:
        if not is_anonymous(ev):
            continue
        if ev.authorized:
            if is_public_path(ev.request_uri):
                continue
            key = (ev.source_ip, ev.verb, ev.request_uri.split("?", 1)[0])
            if key in allowed:
                allowed[key].add(ev)
            else:
                allowed[key] = Finding.of(ANON_ALLOWED, ev, f"{ev.verb} {key[2]} code={ev.code}")
        elif denied(ev):
            probes.append(ev)

    for f in allowed.values():
        if f.count > 1:
            f.detail += f" ({f.count} times)"
        yield f

    for ip, evs in grouped_bursts(
        probes, lambda e: e.source_ip, cfg.window, cfg.anon_denied_threshold
    ):
        paths = top(e.request_uri.split("?", 1)[0] for e in evs)
        span = minutes(evs[-1].time - evs[0].time)
        detail = f"{len(evs)} denied anonymous requests from {ip} in {span}: {paths}"
        yield Finding.of_many(ANON_PROBE, evs, detail)
