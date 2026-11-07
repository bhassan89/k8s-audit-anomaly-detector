"""Per-user baselines and the anomaly checks that use them.

A baseline is built from a training window of audit logs that is assumed to
be clean. For each user it records what they did (verb + resource), where
(namespaces), from where (source IPs), and how many requests they make per
time bucket. Detection then flags anything first seen after training, and
buckets whose request count is far above that user's normal rate.
"""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from k8saudit.config import Config
from k8saudit.events import Event, parse_time
from k8saudit.findings import Finding, Rule, Severity, fmt_time

FORMAT_VERSION = 1

NEW_USER = Rule("AN001", Severity.MEDIUM, "user not in baseline")
NEW_SOURCE_IP = Rule("AN002", Severity.MEDIUM, "first-seen source IP for user")
NEW_NAMESPACE = Rule("AN003", Severity.LOW, "first-seen namespace for user")
NEW_ACTION = Rule("AN004", Severity.LOW, "first-seen action for user")
RATE_SPIKE = Rule("AN010", Severity.MEDIUM, "request rate spike")
RULES = [NEW_USER, NEW_SOURCE_IP, NEW_NAMESPACE, NEW_ACTION, RATE_SPIKE]

# First use of these by a known user is worth more than a new "list pods".
SENSITIVE_RESOURCES = frozenset(
    {
        "secrets",
        "pods/exec",
        "pods/attach",
        "pods/ephemeralcontainers",
        "nodes/proxy",
        "serviceaccounts/token",
        "clusterrolebindings",
        "rolebindings",
        "clusterroles",
        "roles",
        "certificatesigningrequests/approval",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
    }
)


def action(ev: Event) -> str:
    """verb plus resource, or verb plus path for non-resource URLs."""
    what = ev.full_resource or ev.request_uri.split("?", 1)[0]
    return f"{ev.verb} {what}"


def bucket_of(t: datetime, size: int) -> int:
    return int(t.timestamp()) // size


@dataclass
class Profile:
    events: int = 0
    actions: set[str] = field(default_factory=set)
    namespaces: set[str] = field(default_factory=set)
    source_ips: set[str] = field(default_factory=set)
    mean: float = 0.0
    stdev: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "events": self.events,
            "actions": sorted(self.actions),
            "namespaces": sorted(self.namespaces),
            "source_ips": sorted(self.source_ips),
            "rate": {"mean": round(self.mean, 4), "stdev": round(self.stdev, 4)},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Profile:
        rate = d.get("rate") or {}
        return cls(
            events=int(d.get("events", 0)),
            actions=set(d.get("actions") or ()),
            namespaces=set(d.get("namespaces") or ()),
            source_ips=set(d.get("source_ips") or ()),
            mean=float(rate.get("mean", 0.0)),
            stdev=float(rate.get("stdev", 0.0)),
        )


@dataclass
class Baseline:
    start: datetime
    end: datetime
    bucket_seconds: int
    users: dict[str, Profile]

    @property
    def buckets(self) -> int:
        return (
            bucket_of(self.end, self.bucket_seconds)
            - bucket_of(self.start, self.bucket_seconds)
            + 1
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": FORMAT_VERSION,
            "start": fmt_time(self.start),
            "end": fmt_time(self.end),
            "bucket_seconds": self.bucket_seconds,
            "users": {u: p.to_dict() for u, p in sorted(self.users.items())},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Baseline:
        if not isinstance(d, dict) or d.get("version") != FORMAT_VERSION:
            raise ValueError(f"not a k8saudit baseline (want version {FORMAT_VERSION})")
        start, end = parse_time(d.get("start")), parse_time(d.get("end"))
        if start is None or end is None:
            raise ValueError("baseline has no start/end")
        size = int(d.get("bucket_seconds", 0))
        if size <= 0:
            raise ValueError("baseline bucket_seconds must be positive")
        users = {u: Profile.from_dict(p) for u, p in (d.get("users") or {}).items()}
        return cls(start=start, end=end, bucket_seconds=size, users=users)

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
            fh.write("\n")

    @classmethod
    def load(cls, path: str) -> Baseline:
        with open(path, encoding="utf-8") as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}: {e}") from None
        return cls.from_dict(data)


def build(events: list[Event], cfg: Config, bucket_minutes: int = 60) -> Baseline:
    """Build a baseline from training events (sorted by time)."""
    if not events:
        raise ValueError("no events to build a baseline from")
    if bucket_minutes <= 0:
        raise ValueError("bucket size must be positive")
    size = bucket_minutes * 60
    first = bucket_of(events[0].time, size)
    n = bucket_of(events[-1].time, size) - first + 1

    users: dict[str, Profile] = defaultdict(Profile)
    counts: dict[str, Counter[int]] = defaultdict(Counter)
    for ev in events:
        # failed logins have no user; KA060 covers them
        if not ev.user or cfg.trusted(ev.user):
            continue
        p = users[ev.user]
        p.events += 1
        p.actions.add(action(ev))
        if ev.namespace:
            p.namespaces.add(ev.namespace)
        if ev.source_ip:
            p.source_ips.add(ev.source_ip)
        counts[ev.user][bucket_of(ev.time, size)] += 1

    # Mean and stdev over every bucket in the window, empty ones included,
    # so a user who only works office hours has a low mean and a wide spread.
    for user, p in users.items():
        c = counts[user]
        mean = p.events / n
        var = sum((x - mean) ** 2 for x in c.values()) + (n - len(c)) * mean**2
        p.mean = mean
        p.stdev = math.sqrt(var / n)

    return Baseline(
        start=events[0].time, end=events[-1].time, bucket_seconds=size, users=dict(users)
    )


def detect(events: list[Event], base: Baseline, cfg: Config) -> list[Finding]:
    new_users: dict[str, Finding] = {}
    seen: dict[tuple[str, str, str], Finding] = {}
    per_bucket: dict[tuple[str, int], list[Event]] = defaultdict(list)

    for ev in events:
        if not ev.user or cfg.trusted(ev.user):
            continue
        prof = base.users.get(ev.user)
        if prof is None:
            if ev.user in new_users:
                new_users[ev.user].add(ev)
            else:
                new_users[ev.user] = Finding.of(
                    NEW_USER,
                    ev,
                    f"first request: {action(ev)} {ev.target} from {ev.source_ip or '?'}",
                )
            continue

        per_bucket[(ev.user, bucket_of(ev.time, base.bucket_seconds))].append(ev)
        act = action(ev)
        checks = [
            (NEW_SOURCE_IP, ev.source_ip, prof.source_ips, None),
            (
                NEW_NAMESPACE,
                ev.namespace,
                prof.namespaces,
                Severity.MEDIUM if ev.namespace in cfg.sensitive_namespaces else None,
            ),
            (
                NEW_ACTION,
                act,
                prof.actions,
                Severity.MEDIUM if ev.full_resource in SENSITIVE_RESOURCES else None,
            ),
        ]
        for rule, value, known, sev in checks:
            if not value or value in known:
                continue
            key = (ev.user, rule.id, value)
            if key in seen:
                seen[key].add(ev)
            else:
                label = {"AN002": "source IP", "AN003": "namespace", "AN004": "action"}[rule.id]
                seen[key] = Finding.of(rule, ev, f"new {label}: {value}", sev)

    out = list(new_users.values()) + list(seen.values())
    for f in out:
        if f.count > 1:
            f.detail += f" ({f.count} requests)"

    minutes = base.bucket_seconds // 60
    for (user, b), evs in sorted(per_bucket.items(), key=lambda kv: kv[1][0].time):
        prof = base.users[user]
        c = len(evs)
        z = (c - prof.mean) / max(prof.stdev, 1.0)
        if c < cfg.spike_min_count or z < cfg.z_threshold:
            continue
        sev = Severity.HIGH if z >= 2 * cfg.z_threshold else Severity.MEDIUM
        start = datetime.fromtimestamp(b * base.bucket_seconds, tz=timezone.utc)
        f = Finding.of_many(
            RATE_SPIKE,
            evs,
            f"{c} requests in {minutes}m bucket from {fmt_time(start)}, "
            f"baseline mean {prof.mean:.1f} stdev {prof.stdev:.1f}, z={z:.1f}",
            sev,
        )
        out.append(f)

    out = [f for f in out if f.rule not in cfg.disabled]
    return sorted(out, key=Finding.sort_key)
