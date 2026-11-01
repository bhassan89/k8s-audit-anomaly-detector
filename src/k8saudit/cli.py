"""k8saudit command line."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta

from k8saudit import __version__, baseline, events, report, rules
from k8saudit.config import DEFAULT_TRUSTED, Config
from k8saudit.findings import Severity

EXIT_ERROR = 1
EXIT_FINDINGS = 3


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _time(value: str) -> datetime:
    t = events.parse_time(value)
    if t is None:
        raise argparse.ArgumentTypeError(f"not an RFC 3339 time: {value!r}")
    return t


def _csv(values: list[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _add_input_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("logs", nargs="+", metavar="LOG", help="audit log file(s), - for stdin")
    p.add_argument("--since", type=_time, help="ignore events before this time")
    p.add_argument("--until", type=_time, help="ignore events at or after this time")
    p.add_argument(
        "--trust",
        action="append",
        metavar="USER",
        help="extra trusted user glob, e.g. 'system:serviceaccount:argocd:*' (repeatable)",
    )
    p.add_argument(
        "--no-default-trust",
        action="store_true",
        help="do not skip control plane identities",
    )


def _config(args: argparse.Namespace) -> Config:
    trusted = () if args.no_default_trust else DEFAULT_TRUSTED
    cfg = Config(trusted_users=tuple(trusted) + tuple(_csv(args.trust)))
    if getattr(args, "window", None):
        cfg.window = timedelta(minutes=args.window)
    if getattr(args, "sensitive_namespace", None):
        cfg.sensitive_namespaces = frozenset(_csv(args.sensitive_namespace))
    if getattr(args, "disable", None):
        cfg.disabled = frozenset(r.upper() for r in _csv(args.disable))
    return cfg


def _load(args: argparse.Namespace) -> tuple[list[events.Event], events.LoadStats]:
    stats = events.LoadStats()
    evs = events.load(args.logs, stats)
    evs = events.between(evs, args.since, args.until)
    if stats.skipped:
        print(
            f"k8saudit: skipped {stats.skipped} record(s) that were not audit events",
            file=sys.stderr,
        )
        for e in stats.errors:
            print(f"  {e}", file=sys.stderr)
    return evs, stats


def cmd_detect(args: argparse.Namespace) -> int:
    cfg = _config(args)
    evs, stats = _load(args)
    findings = rules.run(evs, cfg)
    extra = {}
    if args.baseline:
        base = baseline.Baseline.load(args.baseline)
        findings = sorted(findings + baseline.detect(evs, base, cfg), key=lambda f: f.sort_key())
        extra["baseline"] = {"path": args.baseline, "users": len(base.users)}
    findings = [f for f in findings if f.severity >= args.min_severity]

    report.write(findings, args.output, stats, sys.stdout, **extra)
    if args.output == "table" and not findings:
        print(f"no findings in {len(evs)} event(s)", file=sys.stderr)

    if args.fail_on is not None and any(f.severity >= args.fail_on for f in findings):
        return EXIT_FINDINGS
    return 0


def cmd_baseline_build(args: argparse.Namespace) -> int:
    cfg = _config(args)
    evs, _ = _load(args)
    base = baseline.build(evs, cfg, bucket_minutes=args.bucket_minutes)
    base.save(args.output)
    print(
        f"baseline: {len(base.users)} user(s), {len(evs)} event(s), "
        f"{base.buckets} x {args.bucket_minutes}m bucket(s) -> {args.output}",
        file=sys.stderr,
    )
    return 0


def cmd_baseline_show(args: argparse.Namespace) -> int:
    base = baseline.Baseline.load(args.baseline)
    minutes = base.bucket_seconds // 60
    print(f"window: {base.start:%Y-%m-%dT%H:%M:%SZ} .. {base.end:%Y-%m-%dT%H:%M:%SZ}")
    print(f"bucket: {minutes}m ({base.buckets} buckets)\n")
    rows = [("USER", "EVENTS", "ACTIONS", "NAMESPACES", "SOURCE_IPS", "MEAN", "STDEV")]
    for user, p in sorted(base.users.items()):
        rows.append(
            (
                user,
                str(p.events),
                str(len(p.actions)),
                ",".join(sorted(p.namespaces)) or "-",
                ",".join(sorted(p.source_ips)) or "-",
                f"{p.mean:.2f}",
                f"{p.stdev:.2f}",
            )
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip())
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    all_rules = list(rules.RULES.values()) + baseline.RULES
    for r in all_rules:
        print(f"{r.id}  {str(r.severity):8}  {r.title}")
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    print(f"k8saudit {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8saudit", description="Detect suspicious activity in Kubernetes audit logs."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    d = sub.add_parser("detect", help="run detection rules over audit logs")
    _add_input_args(d)
    d.add_argument("-b", "--baseline", metavar="FILE", help="also run anomaly checks against it")
    d.add_argument("-o", "--output", choices=("table", "json"), default="table")
    d.add_argument(
        "--fail-on",
        type=_severity,
        metavar="SEV",
        help=f"exit {EXIT_FINDINGS} if any finding is at or above SEV",
    )
    d.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.INFO,
        metavar="SEV",
        help="drop findings below SEV",
    )
    d.add_argument(
        "--disable", action="append", metavar="IDS", help="comma separated rule IDs to skip"
    )
    d.add_argument("--window", type=int, metavar="MIN", help="burst window in minutes (default 5)")
    d.add_argument(
        "--sensitive-namespace",
        action="append",
        metavar="NS",
        help="namespaces where exec and tokens are high risk (default kube-system, repeatable)",
    )
    d.set_defaults(func=cmd_detect)

    b = sub.add_parser("baseline", help="build or inspect a per-user baseline")
    bsub = b.add_subparsers(dest="baseline_command", required=True)
    bb = bsub.add_parser("build", help="build a baseline from a clean training window")
    _add_input_args(bb)
    bb.add_argument(
        "-o", "--output", required=True, metavar="FILE", help="where to write the baseline"
    )
    bb.add_argument("--bucket-minutes", type=int, default=60, help="rate bucket size (default 60)")
    bb.set_defaults(func=cmd_baseline_build)
    bs = bsub.add_parser("show", help="print a baseline")
    bs.add_argument("baseline", metavar="FILE")
    bs.set_defaults(func=cmd_baseline_show)

    r = sub.add_parser("rules", help="list rules")
    r.set_defaults(func=cmd_rules)
    v = sub.add_parser("version", help="print version")
    v.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as e:
        print(f"k8saudit: {e}", file=sys.stderr)
        return EXIT_ERROR
