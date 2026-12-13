"""Replay one recorded HTTP exchange through the gateway and say what came back.

The request that is sent is the exchange's own: its query string, its headers and its body as
exact bytes (`HTTPExchange.wire_query`, `wire_headers`, `body_bytes`). The same three are what
the offline matcher is given (`HTTPExchange.sample`), so a replay tests the request the matcher
judged.

A response is the gateway's own, and not the application's, when it carries `Sentry-Origin:
sentry`. Its `Sentry-Decision` header then says why: `deny; policy=<id>; revision=<n>` when a
policy denied the request, or a reason such as `upstream_unavailable`. A 403 without those
headers is the application's own answer and says nothing about Sentry.
"""
from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from .contracts import HTTPExchange

USER_AGENT = "DrostLoopVerifier/0.4.3"
_DENY = re.compile(r"^deny\b(?:.*?\bpolicy=([A-Za-z0-9_]+))?(?:.*?\brevision=(\d+))?", re.IGNORECASE)


@dataclass(frozen=True)
class ReplayOutcome:
    status: int  # 0 when no answer came back at all
    body_excerpt: str
    headers: dict[str, str]
    sentry_origin: bool  # the answer is the gateway's own, not the application's
    blocked_by_sentry: bool  # a policy on the gateway denied the request
    vulnerable_signal_matched: bool
    sentry_decision: str = ""  # the gateway's own account of its answer
    denied_by_policy: str = ""  # the policy that denied the request
    denied_by_revision: int = 0  # and the revision of it that did
    # Set when the request got no answer (refused, timed out, TLS failure). Such a replay says
    # nothing about the gateway: it is neither blocked nor let through.
    transport_error: str = ""

    @property
    def answered(self) -> bool:
        return not self.transport_error


def replay_exchange(
    base_url: str,
    ex: HTTPExchange,
    *,
    timeout: float = 12.0,
    verify_tls: bool = True,
    host_header_override: str | None = None,
) -> ReplayOutcome:
    url = base_url.rstrip("/") + ex.path
    if query := ex.wire_query():
        url += "?" + query

    hdrs = ex.wire_headers()
    if host_header_override:
        hdrs["Host"] = host_header_override
    if not any(name.lower() == "user-agent" for name in hdrs):
        hdrs["User-Agent"] = USER_AGENT

    data = ex.body_bytes() or None
    req = urllib.request.Request(url, data=data, method=ex.method, headers=hdrs)

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )

    status = 0
    raw = b""
    resp_headers: dict[str, str] = {}
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read(32768)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        status = err.code
        raw = err.read(32768) if err.fp else b""
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
    except Exception as exc:  # noqa: BLE001  whatever stopped the request, there is no answer to judge
        return ReplayOutcome(
            status=0,
            body_excerpt="",
            headers={},
            sentry_origin=False,
            blocked_by_sentry=False,
            vulnerable_signal_matched=False,
            transport_error=f"{type(exc).__name__}: {exc}",
        )

    excerpt = raw.decode("utf-8", errors="replace")[:4096]
    sentry_origin = resp_headers.get("sentry-origin", "").strip().lower() == "sentry"
    decision = resp_headers.get("sentry-decision", "").strip() if sentry_origin else ""
    denied = _DENY.match(decision)
    blocked = sentry_origin and denied is not None

    vuln_matched = False
    if not blocked and status > 0:
        if ex.expected_body_contains:
            vuln_matched = ex.expected_body_contains in excerpt
        elif ex.expected_status is not None:
            vuln_matched = status == ex.expected_status
        else:
            vuln_matched = 200 <= status < 300

    return ReplayOutcome(
        status=status,
        body_excerpt=excerpt,
        headers=resp_headers,
        sentry_origin=sentry_origin,
        blocked_by_sentry=blocked,
        vulnerable_signal_matched=vuln_matched,
        sentry_decision=decision,
        denied_by_policy=(denied.group(1) or "") if denied else "",
        denied_by_revision=int(denied.group(2) or 0) if denied else 0,
    )
