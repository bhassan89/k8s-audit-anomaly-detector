"""pods/exec and pods/attach sessions."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from urllib.parse import parse_qs, urlsplit

from k8saudit.config import Config
from k8saudit.events import Event
from k8saudit.findings import Finding, Rule, Severity
from k8saudit.rules._util import is_anonymous, is_service_account

EXEC = Rule("KA001", Severity.MEDIUM, "exec/attach into pod")
EXEC_SENSITIVE = Rule("KA002", Severity.HIGH, "exec/attach in sensitive namespace")
EXEC_SA = Rule("KA003", Severity.HIGH, "exec/attach by service account")
EXEC_DENIED = Rule("KA004", Severity.LOW, "exec/attach denied")
RULES = [EXEC, EXEC_SENSITIVE, EXEC_SA, EXEC_DENIED]

# Commands that read credentials or pull in tooling. Matching one raises the
# severity by a level. Interactive shells are not on the list: they are
# normal for debugging and the command they run afterwards is not logged.
SUSPICIOUS = re.compile(
    r"serviceaccount/token|/etc/shadow|\.kube/config|"
    r"\b(curl|wget|nc|ncat|socat|nsenter)\b|base64 -d|/dev/tcp/"
)


def session(ev: Event) -> tuple[str, str]:
    """Container and command from the exec/attach request URI.

    kubectl sends the command as repeated query parameters:
    /api/v1/namespaces/ns/pods/p/exec?command=sh&command=-c&command=id&container=app
    """
    q = parse_qs(urlsplit(ev.request_uri).query)
    container = q.get("container", [""])[0]
    command = shlex.join(q.get("command", []))
    return container, command


def is_session(ev: Event) -> bool:
    return ev.resource == "pods" and ev.subresource in ("exec", "attach")


def check(events: Iterable[Event], cfg: Config) -> Iterable[Finding]:
    for ev in events:
        if not is_session(ev):
            continue
        container, command = session(ev)
        parts = [f"{ev.subresource} {ev.namespace}/{ev.name}"]
        if container:
            parts.append(f"container={container}")
        if command:
            parts.append(f"command={command!r}")
        if ev.as_user:
            parts.append(f"as={ev.as_user}")
        detail = " ".join(parts)

        if not ev.authorized:
            yield Finding.of(EXEC_DENIED, ev, f"{detail} code={ev.code}")
            continue

        untrusted_caller = is_service_account(ev.user) or is_anonymous(ev)
        if ev.namespace in cfg.sensitive_namespaces:
            rule = EXEC_SENSITIVE
            sev = Severity.CRITICAL if untrusted_caller else rule.severity
        elif untrusted_caller:
            rule, sev = EXEC_SA, EXEC_SA.severity
        else:
            rule, sev = EXEC, EXEC.severity
        if command and SUSPICIOUS.search(command):
            sev = sev.bump()
            detail += " (suspicious command)"
        yield Finding.of(rule, ev, detail, sev)
