"""Audit events: parsing and loading.

Reads audit.k8s.io/v1 Event objects from:

- JSONL as written by the API server's log backend (one event per line)
- a single EventList, or a JSON array of events
- EKS control plane logs exported from CloudWatch, where each line wraps the
  event in a "message" string, and `aws logs filter-log-events` output
  ({"events": [{"message": "..."}]})

Files ending in .gz are decompressed. "-" reads stdin.
"""

from __future__ import annotations

import gzip
import json
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Later stages carry more information (response code, response object), so
# when one request is logged at several stages the latest one wins.
STAGE_RANK = {"RequestReceived": 0, "ResponseStarted": 1, "Panic": 2, "ResponseComplete": 3}

MAX_ERRORS = 5


class NotAnEvent(ValueError):
    """The JSON value is valid but is not an audit event."""


def parse_time(value: Any) -> datetime | None:
    """Parse an RFC 3339 timestamp as written by the API server.

    The API server writes microseconds, other shippers write nanoseconds;
    anything past microseconds is dropped. Naive times are taken as UTC.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"
    if "." in v:
        head, rest = v.split(".", 1)
        i = 0
        while i < len(rest) and rest[i].isdigit():
            i += 1
        frac, tz = rest[:i], rest[i:]
        v = f"{head}.{frac[:6].ljust(6, '0')}{tz}" if frac else head + tz
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class Event:
    audit_id: str
    stage: str
    verb: str
    request_uri: str
    user: str
    time: datetime
    groups: tuple[str, ...] = ()
    as_user: str = ""
    source_ips: tuple[str, ...] = ()
    user_agent: str = ""
    namespace: str = ""
    resource: str = ""
    subresource: str = ""
    name: str = ""
    api_group: str = ""
    code: int = 0
    decision: str = ""
    request_object: dict[str, Any] | None = None

    @property
    def source_ip(self) -> str:
        return self.source_ips[0] if self.source_ips else ""

    @property
    def full_resource(self) -> str:
        if self.subresource:
            return f"{self.resource}/{self.subresource}"
        return self.resource

    @property
    def target(self) -> str:
        """namespace/name, name, or the URL path for non-resource requests."""
        if not self.resource:
            return self.request_uri.split("?", 1)[0]
        if self.namespace and self.name:
            return f"{self.namespace}/{self.name}"
        return self.name or (f"{self.namespace}/*" if self.namespace else "*")

    @property
    def authorized(self) -> bool:
        """The authorizer let the request through.

        Uses the authorization.k8s.io/decision annotation when present.
        Without it, anything that did not end in 401 or 403 counts; a 404 or
        409 still means the caller was allowed to ask.
        """
        if self.decision:
            return self.decision == "allow"
        return self.code not in (0, 401, 403)

    @property
    def succeeded(self) -> bool:
        return 100 <= self.code < 400


def from_dict(d: dict[str, Any]) -> Event:
    if not isinstance(d, dict) or "auditID" not in d or "verb" not in d:
        raise NotAnEvent("not an audit event (no auditID/verb)")
    kind = d.get("kind")
    if kind not in (None, "Event"):
        raise NotAnEvent(f"unexpected kind {kind!r}")

    t = parse_time(d.get("stageTimestamp")) or parse_time(d.get("requestReceivedTimestamp"))
    if t is None:
        raise ValueError(f"event {d.get('auditID')}: no usable timestamp")

    user = d.get("user") or {}
    imp = d.get("impersonatedUser") or {}
    ref = d.get("objectRef") or {}
    status = d.get("responseStatus") or {}
    ann = d.get("annotations") or {}
    code = status.get("code", 0)
    try:
        code = int(code)
    except (TypeError, ValueError):
        code = 0
    obj = d.get("requestObject")

    return Event(
        audit_id=str(d["auditID"]),
        stage=str(d.get("stage", "")),
        verb=str(d["verb"]),
        request_uri=str(d.get("requestURI", "")),
        user=str(user.get("username", "")),
        groups=tuple(user.get("groups") or ()),
        as_user=str(imp.get("username", "")),
        time=t,
        source_ips=tuple(d.get("sourceIPs") or ()),
        user_agent=str(d.get("userAgent", "")),
        namespace=str(ref.get("namespace", "")),
        resource=str(ref.get("resource", "")),
        subresource=str(ref.get("subresource", "")),
        name=str(ref.get("name", "")),
        api_group=str(ref.get("apiGroup", "")),
        code=code,
        decision=str(ann.get("authorization.k8s.io/decision", "")),
        request_object=obj if isinstance(obj, dict) else None,
    )


def unwrap(value: Any) -> Iterator[dict[str, Any]]:
    """Yield raw event dicts from one decoded JSON value, whatever wraps them."""
    if isinstance(value, list):
        for item in value:
            yield from unwrap(item)
        return
    if not isinstance(value, dict):
        return
    if "auditID" in value:
        yield value
        return
    if value.get("kind") == "EventList":
        yield from unwrap(value.get("items") or [])
        return
    if isinstance(value.get("events"), list):
        # aws logs filter-log-events / get-log-events
        yield from unwrap(value["events"])
        return
    for key in ("message", "log"):
        inner = value.get(key)
        if isinstance(inner, dict):
            yield from unwrap(inner)
            return
        if isinstance(inner, str):
            try:
                decoded = json.loads(inner)
            except json.JSONDecodeError as e:
                raise ValueError(f"{key} field is not JSON: {e.msg}") from None
            yield from unwrap(decoded)
            return
    raise NotAnEvent("no audit event in this record")


@dataclass
class LoadStats:
    records: int = 0
    events: int = 0
    duplicates: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def error(self, where: str, msg: str) -> None:
        self.skipped += 1
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(f"{where}: {msg}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": self.records,
            "events": self.events,
            "duplicates": self.duplicates,
            "skipped": self.skipped,
        }


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return fh.read()
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _records(path: str, text: str) -> Iterator[tuple[str, Any]]:
    """Yield (location, decoded JSON) for a whole-document file or JSONL."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        yield path, json.loads(text)
        return
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        where = f"{path}:{n}"
        try:
            yield where, json.loads(line)
        except json.JSONDecodeError:
            if n == 1 and stripped.startswith("{"):
                # pretty-printed single document (EventList, filter-log-events)
                try:
                    yield path, json.loads(text)
                    return
                except json.JSONDecodeError:
                    pass
            yield where, None


def parse_records(path: str, text: str, stats: LoadStats) -> Iterator[Event]:
    for where, value in _records(path, text):
        stats.records += 1
        if value is None:
            stats.error(where, "invalid JSON")
            continue
        try:
            for raw in unwrap(value):
                try:
                    yield from_dict(raw)
                except ValueError as e:
                    stats.error(where, str(e))
        except ValueError as e:
            stats.error(where, str(e))


def dedupe(events: Iterable[Event], stats: LoadStats) -> list[Event]:
    """Keep one event per auditID, the one from the latest stage.

    The request body is only logged at some stages, so it is carried over
    when the kept stage has none.
    """
    best: dict[str, Event] = {}
    for ev in events:
        cur = best.get(ev.audit_id)
        if cur is None:
            best[ev.audit_id] = ev
            continue
        stats.duplicates += 1
        newer = STAGE_RANK.get(ev.stage, 0) >= STAGE_RANK.get(cur.stage, 0)
        keep, other = (ev, cur) if newer else (cur, ev)
        if keep.request_object is None:
            keep.request_object = other.request_object
        best[ev.audit_id] = keep
    return sorted(best.values(), key=lambda e: (e.time, e.audit_id))


def load(paths: Iterable[str], stats: LoadStats | None = None) -> list[Event]:
    stats = stats if stats is not None else LoadStats()
    parsed: list[Event] = []
    for path in paths:
        parsed.extend(parse_records(path, _read_text(path), stats))
    events = dedupe(parsed, stats)
    stats.events = len(events)
    return events


def between(events: list[Event], since: datetime | None, until: datetime | None) -> list[Event]:
    return [
        e
        for e in events
        if (since is None or e.time >= since) and (until is None or e.time < until)
    ]
