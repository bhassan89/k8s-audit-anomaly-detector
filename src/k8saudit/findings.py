"""Findings and severities."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any

from k8saudit.events import Event

MAX_AUDIT_IDS = 20


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(str(s) for s in cls)
            raise ValueError(f"unknown severity {value!r} (want one of: {names})") from None

    def bump(self) -> Severity:
        return Severity(min(self + 1, Severity.CRITICAL))


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str


def fmt_time(t: datetime | None) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


@dataclass
class Finding:
    rule: str
    severity: Severity
    title: str
    time: datetime
    user: str
    detail: str
    namespace: str = ""
    source_ip: str = ""
    count: int = 1
    end_time: datetime | None = None
    audit_ids: list[str] = field(default_factory=list)

    @classmethod
    def of(cls, rule: Rule, ev: Event, detail: str, severity: Severity | None = None) -> Finding:
        return cls(
            rule=rule.id,
            severity=rule.severity if severity is None else severity,
            title=rule.title,
            time=ev.time,
            user=ev.user,
            detail=detail,
            namespace=ev.namespace,
            source_ip=ev.source_ip,
            audit_ids=[ev.audit_id],
        )

    @classmethod
    def of_many(
        cls, rule: Rule, events: list[Event], detail: str, severity: Severity | None = None
    ) -> Finding:
        f = cls.of(rule, events[0], detail, severity)
        f.count = len(events)
        f.end_time = events[-1].time if len(events) > 1 else None
        f.audit_ids = [e.audit_id for e in events[:MAX_AUDIT_IDS]]
        namespaces = {e.namespace for e in events}
        if len(namespaces) > 1:
            f.namespace = ""
        return f

    def add(self, ev: Event) -> None:
        self.count += 1
        self.end_time = ev.time
        if ev.namespace != self.namespace:
            self.namespace = ""
        if len(self.audit_ids) < MAX_AUDIT_IDS:
            self.audit_ids.append(ev.audit_id)

    def sort_key(self) -> tuple[int, datetime, str]:
        return (-int(self.severity), self.time, self.rule)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": str(self.severity),
            "title": self.title,
            "time": fmt_time(self.time),
            "end_time": fmt_time(self.end_time) or None,
            "user": self.user,
            "source_ip": self.source_ip,
            "namespace": self.namespace,
            "count": self.count,
            "detail": self.detail,
            "audit_ids": self.audit_ids,
        }
