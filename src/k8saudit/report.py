"""Table and JSON output."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, TextIO

from k8saudit.events import LoadStats
from k8saudit.findings import Finding, Severity, fmt_time

COLUMNS = ("SEVERITY", "RULE", "TIME", "USER", "SOURCE", "NAMESPACE", "DETAIL")


def _row(f: Finding) -> tuple[str, ...]:
    return (
        str(f.severity),
        f.rule,
        fmt_time(f.time),
        f.user or "-",
        f.source_ip or "-",
        f.namespace or "-",
        f.detail,
    )


def table(findings: list[Finding], out: TextIO) -> None:
    if not findings:
        return
    rows = [COLUMNS] + [_row(f) for f in findings]
    widths = [max(len(r[i]) for r in rows) for i in range(len(COLUMNS) - 1)]
    for r in rows:
        cells = [c.ljust(w) for c, w in zip(r, widths, strict=False)] + [r[-1]]
        out.write("  ".join(cells).rstrip() + "\n")


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(str(f.severity) for f in findings)
    return {str(s): counts.get(str(s), 0) for s in reversed(Severity)}


def as_json(findings: list[Finding], stats: LoadStats, extra: dict[str, Any] | None = None) -> str:
    doc: dict[str, Any] = {
        "findings": [f.to_dict() for f in findings],
        "summary": summary(findings),
        "input": stats.to_dict(),
    }
    if extra:
        doc.update(extra)
    return json.dumps(doc, indent=2)


def write(findings: list[Finding], fmt: str, stats: LoadStats, out: TextIO, **extra: Any) -> None:
    if fmt == "json":
        out.write(as_json(findings, stats, extra or None) + "\n")
    else:
        table(findings, out)
