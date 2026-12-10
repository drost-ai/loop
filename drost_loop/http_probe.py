"""Bounded HTTP exchange probe helper for Loop Applier pre-patch & benign regression checks."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .contracts import HTTPExchange


@dataclass(frozen=True)
class ReplayOutcome:
    status: int
    body_excerpt: str
    headers: dict[str, str]
    sentry_origin: str
    blocked_by_sentry: bool
    vulnerable_signal_matched: bool


def replay_exchange(
    base_url: str,
    ex: HTTPExchange,
    *,
    timeout: float = 12.0,
    verify_tls: bool = True,
    host_header_override: str | None = None,
) -> ReplayOutcome:
    url = base_url.rstrip("/") + ex.path
    if ex.raw_query:
        url += "?" + ex.raw_query.lstrip("?")
    elif ex.query:
        url += "?" + urllib.parse.urlencode(ex.query)

    hdrs: dict[str, str] = {}
    for k, v in ex.headers.items():
        # Never replay placeholder credential tags literally if not real
        if "<PARAMETERIZED_" in v or "<REDACTED_" in v:
            continue
        hdrs[k] = v
    if ex.content_type and "Content-Type" not in hdrs and "content-type" not in hdrs:
        hdrs["Content-Type"] = ex.content_type
    if host_header_override:
        hdrs["Host"] = host_header_override
    if "User-Agent" not in hdrs and "user-agent" not in hdrs:
        hdrs["User-Agent"] = "DrostLoopVerifier/0.2"

    data = ex.body.encode("utf-8") if ex.body else None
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
    except Exception as exc:  # noqa: BLE001
        return ReplayOutcome(
            status=0,
            body_excerpt=f"transport_error: {exc}",
            headers={},
            sentry_origin="",
            blocked_by_sentry=False,
            vulnerable_signal_matched=False,
        )

    excerpt = raw.decode("utf-8", errors="replace")[:4096]
    sentry_origin = resp_headers.get("sentry-response-origin", "")
    blocked = (status == 403 and sentry_origin == "sentry") or (
        status == 403 and "request denied by sentry" in excerpt.lower()
    )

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
    )
