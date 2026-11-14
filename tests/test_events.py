import gzip
import json
from datetime import datetime, timezone

import pytest

from k8saudit import events
from k8saudit.events import LoadStats, NotAnEvent, from_dict, parse_time

from conftest import T0, ev, raw


@pytest.mark.parametrize(
    "value,want",
    [
        ("2026-10-01T12:00:00Z", datetime(2026, 10, 1, 12, tzinfo=timezone.utc)),
        ("2026-10-01T12:00:00.123456Z", datetime(2026, 10, 1, 12, 0, 0, 123456, timezone.utc)),
        ("2026-10-01T12:00:00.123456789Z", datetime(2026, 10, 1, 12, 0, 0, 123456, timezone.utc)),
        ("2026-10-01T12:00:00.5Z", datetime(2026, 10, 1, 12, 0, 0, 500000, timezone.utc)),
        ("2026-10-01T14:00:00+02:00", datetime(2026, 10, 1, 12, tzinfo=timezone.utc)),
        ("2026-10-01T12:00:00", datetime(2026, 10, 1, 12, tzinfo=timezone.utc)),
    ],
)
def test_parse_time(value, want):
    assert parse_time(value) == want


@pytest.mark.parametrize("value", [None, "", "yesterday", 12])
def test_parse_time_bad(value):
    assert parse_time(value) is None


def test_from_dict_fields():
    e = ev(
        verb="create",
        resource="pods",
        namespace="team-a",
        name="web",
        sub="exec",
        code=101,
        ip="10.1.1.1",
        as_user="bob",
    )
    assert e.full_resource == "pods/exec"
    assert e.target == "team-a/web"
    assert e.source_ip == "10.1.1.1"
    assert e.as_user == "bob"
    assert e.time == T0
    assert e.authorized and e.succeeded


def test_non_resource_target():
    e = ev(resource=None, uri="/healthz?verbose=1")
    assert e.target == "/healthz"
    assert e.full_resource == ""


def test_authorized_uses_decision_annotation():
    assert not ev(code=404, decision="forbid").authorized
    assert ev(code=404).authorized
    assert not ev(code=403).authorized
    assert not ev(code=401).authorized
    assert not ev(code=0).authorized


def test_not_an_event():
    with pytest.raises(NotAnEvent):
        from_dict({"kind": "Pod", "metadata": {}})
    d = raw()
    d["kind"] = "Policy"
    with pytest.raises(NotAnEvent):
        from_dict(d)


def test_event_without_timestamp():
    d = raw()
    del d["stageTimestamp"], d["requestReceivedTimestamp"]
    with pytest.raises(ValueError, match="timestamp"):
        from_dict(d)


def write_lines(path, items):
    path.write_text("\n".join(json.dumps(i) for i in items) + "\n")
    return str(path)


def test_load_jsonl_sorted(tmp_path):
    p = write_lines(tmp_path / "a.jsonl", [raw(at=10), raw(at=0), raw(at=5)])
    evs = events.load([p])
    assert [e.time for e in evs] == sorted(e.time for e in evs)


def test_load_eventlist_and_array(tmp_path):
    lst = tmp_path / "list.json"
    lst.write_text(json.dumps({"kind": "EventList", "items": [raw(), raw()]}, indent=2))
    arr = tmp_path / "arr.json"
    arr.write_text(json.dumps([raw(), raw(), raw()], indent=2))
    assert len(events.load([str(lst)])) == 2
    assert len(events.load([str(arr)])) == 3


def test_load_cloudwatch_wrapped(tmp_path):
    lines = [{"timestamp": 1, "message": json.dumps(raw())} for _ in range(3)]
    p = write_lines(tmp_path / "cw.jsonl", lines)
    assert len(events.load([p])) == 3


def test_load_gzip(tmp_path):
    p = tmp_path / "audit.log.gz"
    with gzip.open(p, "wt") as fh:
        fh.write(json.dumps(raw()) + "\n")
    assert len(events.load([str(p)])) == 1


def test_bad_lines_are_skipped_and_counted(tmp_path):
    p = tmp_path / "mixed.jsonl"
    p.write_text(
        json.dumps(raw())
        + "\n"
        + "not json\n"
        + json.dumps({"hello": "world"})
        + "\n"
        + json.dumps({"message": "plain text log line"})
        + "\n"
        + "\n"
        + json.dumps(raw())
        + "\n"
    )
    stats = LoadStats()
    evs = events.load([str(p)], stats)
    assert len(evs) == 2
    assert stats.records == 5
    assert stats.skipped == 3
    assert any("invalid JSON" in e for e in stats.errors)


def test_dedupe_keeps_latest_stage_and_body():
    stats = LoadStats()
    body = {"kind": "Pod"}
    a = ev(audit_id="x", stage="RequestReceived", code=0, obj=body)
    b = ev(audit_id="x", stage="ResponseComplete", code=201)
    c = ev(audit_id="x", stage="ResponseStarted", code=101)
    out = events.dedupe([a, b, c], stats)
    assert len(out) == 1
    assert out[0].stage == "ResponseComplete"
    assert out[0].request_object == body
    assert stats.duplicates == 2


def test_between():
    evs = [ev(at=0), ev(at=60), ev(at=120)]
    out = events.between(evs, evs[1].time, evs[2].time)
    assert out == [evs[1]]


def test_eks_fixtures(fixtures):
    stats = LoadStats()
    evs = events.load(
        [str(fixtures / "eks_cloudwatch.jsonl"), str(fixtures / "eks_filter_log_events.json")],
        stats,
    )
    assert stats.skipped == 0
    # two exec sessions are logged at two stages each, and the
    # filter-log-events file repeats four of the same events
    assert stats.duplicates == 2 + 4
    assert len(evs) == 10
    assert any(e.subresource == "exec" for e in evs)
