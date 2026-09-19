"""Helpers shared by the rules."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable
from datetime import datetime, timedelta

from k8saudit.events import Event

ANONYMOUS_USERS = ("system:anonymous",)
ANONYMOUS_GROUPS = ("system:unauthenticated",)


def is_service_account(user: str) -> bool:
    return user.startswith("system:serviceaccount:")


def is_anonymous(ev: Event) -> bool:
    return ev.user in ANONYMOUS_USERS or any(g in ANONYMOUS_GROUPS for g in ev.groups)


def denied(ev: Event) -> bool:
    return ev.code == 403 or ev.decision == "forbid"


def bursts(times: list[datetime], window: timedelta, threshold: int) -> list[tuple[int, int]]:
    """Find runs of at least `threshold` events within `window` of each other.

    `times` must be sorted. Returns inclusive index ranges. Overlapping
    qualifying windows are merged, so a long attack is one burst, not one
    per event.
    """
    out: list[tuple[int, int]] = []
    if threshold < 1:
        threshold = 1
    i = 0
    start = end = -1
    for j in range(len(times)):
        while times[j] - times[i] > window:
            i += 1
        if j - i + 1 < threshold:
            continue
        if start >= 0 and i <= end:
            end = j
        else:
            if start >= 0:
                out.append((start, end))
            start, end = i, j
    if start >= 0:
        out.append((start, end))
    return out


def grouped_bursts(
    events: Iterable[Event],
    key: Callable[[Event], Hashable],
    window: timedelta,
    threshold: int,
) -> Iterable[tuple[Hashable, list[Event]]]:
    """Group events by key, then yield (key, events) for each burst."""
    groups: dict[Hashable, list[Event]] = defaultdict(list)
    for ev in events:
        groups[key(ev)].append(ev)
    for k, evs in groups.items():
        for a, b in bursts([e.time for e in evs], window, threshold):
            yield k, evs[a : b + 1]


def top(values: Iterable[str], n: int = 5) -> str:
    """Distinct values in first-seen order, at most n, as a comma list."""
    seen: list[str] = []
    for v in values:
        if v and v not in seen:
            seen.append(v)
    more = f" (+{len(seen) - n} more)" if len(seen) > n else ""
    return ",".join(seen[:n]) + more


def minutes(td: timedelta) -> str:
    m = int(td.total_seconds() // 60)
    return f"{m}m" if m else f"{int(td.total_seconds())}s"
