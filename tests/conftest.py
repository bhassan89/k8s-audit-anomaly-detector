from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from k8saudit.config import Config
from k8saudit.events import Event, from_dict

FIXTURES = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)
_ids = itertools.count(1)


def raw(
    verb="get",
    user="alice@example.com",
    resource="pods",
    namespace="default",
    name="",
    sub="",
    group="",
    code=200,
    ip="10.0.0.1",
    at=0.0,
    uri=None,
    obj=None,
    groups=("system:authenticated",),
    decision=None,
    stage="ResponseComplete",
    audit_id=None,
    as_user=None,
):
    """A raw audit event dict. `at` is seconds after T0."""
    t = T0 + timedelta(seconds=at)
    d = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "RequestResponse" if obj else "Metadata",
        "auditID": audit_id or f"id-{next(_ids)}",
        "stage": stage,
        "requestURI": uri or f"/api/v1/namespaces/{namespace}/{resource}",
        "verb": verb,
        "user": {"username": user, "groups": list(groups)} if user is not None else {},
        "sourceIPs": [ip],
        "userAgent": "kubectl/v1.33.1",
        "responseStatus": {"code": code},
        "requestReceivedTimestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "stageTimestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    if resource:
        ref = {"resource": resource, "apiVersion": "v1"}
        if namespace:
            ref["namespace"] = namespace
        if name:
            ref["name"] = name
        if sub:
            ref["subresource"] = sub
        if group:
            ref["apiGroup"] = group
        d["objectRef"] = ref
    if decision:
        d["annotations"] = {"authorization.k8s.io/decision": decision}
    if obj is not None:
        d["requestObject"] = obj
    if as_user:
        d["impersonatedUser"] = {"username": as_user}
    return d


def ev(**kw) -> Event:
    return from_dict(raw(**kw))


@pytest.fixture
def cfg() -> Config:
    return Config()


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES
