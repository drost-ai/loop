"""An HTTP exchange carries its request as it goes on the wire, and the offline matcher is
given exactly what a replay sends."""
from __future__ import annotations

import asyncio
import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from drost_loop.contracts import ExploitProof, HTTPExchange, PayloadCarrier
from drost_loop.http_probe import replay_exchange
from drost_loop.matcher import MatcherUnavailable, SentryMatcher

from .conftest import binary_multipart

UPLOAD = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/upload"}}}


def body_clause(**fields) -> dict:
    return {**UPLOAD, "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 16384, **fields}}


def upload(description: str) -> HTTPExchange:
    return HTTPExchange(method="POST", path="/api/upload", content_type="multipart/form-data; boundary=XBOUND",
                        body_base64=base64.b64encode(binary_multipart(description)).decode("ascii"))


def test_a_proof_without_exact_bytes_reads_writes_and_digests_as_before() -> None:
    proof = ExploitProof(
        finding_id="F-001-sqli-items", target_id="shop-demo", base_url="http://127.0.0.1:1", title="SQL Injection in /api/items filter",
        vuln_class="sqli", cwe="CWE-89", severity="critical", root_cause_notes="Raw LIKE interpolation on query param filter.",
        payload_carriers=(PayloadCarrier(location="query", name="filter"),),
        exploit_sequence=(HTTPExchange(method="GET", path="/api/items", raw_query="filter=%25'%20UNION%20SELECT%20sqlite_version()--",
                                       expected_status=200, expected_body_contains="3.45.1"),),
        benign_controls=(HTTPExchange(method="GET", path="/api/items", raw_query="filter=camera", expected_status=200),),
        impact_summary="Extracted SQLite version.", occurred_at="2026-12-09T22:00:00Z")
    # The digest this proof had before `body_base64` existed.
    assert proof.digest() == "5919128f7c87a06ab94816f920d18e46f77ebea8a718b545d7b94d40691b3ebf"
    written = proof.to_dict()
    assert "body_base64" not in written["exploit_sequence"][0]
    assert ExploitProof.from_dict(written).digest() == proof.digest()


def test_exact_bytes_survive_a_round_trip_and_are_the_body() -> None:
    raw = binary_multipart("hello")
    ex = HTTPExchange(method="POST", path="/api/upload", body="a readable rendering", body_base64=base64.b64encode(raw).decode("ascii"))
    again = HTTPExchange.from_dict(ex.to_dict())
    assert again == ex and again.body_bytes() == raw
    assert HTTPExchange(method="POST", path="/x", body="plain text").body_bytes() == b"plain text"
    with pytest.raises(ValueError, match="body_base64"):
        HTTPExchange.from_dict({"method": "POST", "path": "/x", "body_base64": "not base64!"})


def test_a_body_that_came_as_text_with_its_bytes_lost_is_known_for_what_it_is() -> None:
    raw = binary_multipart("hello")
    rendered = HTTPExchange(method="POST", path="/api/upload", body=raw.decode("utf-8", errors="replace"))
    assert rendered.body_is_lossy() and rendered.body_bytes().decode("utf-8")  # the rendering is valid UTF-8; the body was not
    restored = rendered.with_lost_bytes_restored()
    assert not restored.body_is_lossy() and b"hello" in restored.body_bytes() and b"\xff" in restored.body_bytes()
    with pytest.raises(UnicodeDecodeError):
        restored.body_bytes().decode("utf-8")
    # Exact bytes, or plain text, have lost nothing.
    assert not upload("hello").body_is_lossy() and not HTTPExchange(method="POST", path="/x", body="plain text").body_is_lossy()
    proof = ExploitProof(finding_id="F-9", target_id="t", base_url="http://x", title="t", vuln_class="c", cwe="", severity="high",
                         exploit_sequence=(HTTPExchange(method="GET", path="/login"), rendered), benign_controls=(rendered,), impact_summary="i")
    assert proof.lossy_bodies() == ["exploit_sequence[1]", "benign_controls[0]"]


def test_placeholder_credentials_are_never_sent() -> None:
    ex = HTTPExchange(method="GET", path="/api/me", content_type="application/json",
                      headers={"Cookie": "session=<PARAMETERIZED_COOKIE>", "Authorization": "<REDACTED_TOKEN>", "X-Trace": "1"})
    assert ex.wire_headers() == {"X-Trace": "1", "Content-Type": "application/json"}
    assert ex.sample("x")["headers"] == {"X-Trace": "1", "Content-Type": "application/json"}


def test_the_matcher_is_given_what_a_replay_sends() -> None:
    """The query string and the body bytes on the wire are the ones in the sample."""
    seen: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def do_POST(self) -> None:
            seen["target"] = self.path
            seen["content_type"] = self.headers.get("Content-Type")
            seen["body"] = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        raw = binary_multipart("x")
        ex = HTTPExchange(method="POST", path="/api/upload", query={"filter": "a b&c=d", "n": "1"},
                          content_type="multipart/form-data; boundary=XBOUND", body_base64=base64.b64encode(raw).decode("ascii"))
        outcome = replay_exchange(f"http://127.0.0.1:{server.server_address[1]}", ex)
    finally:
        server.shutdown()
        server.server_close()
    sample = ex.sample("upload")
    assert outcome.status == 200 and outcome.answered
    assert seen["target"] == "/api/upload?" + sample["raw_query"] == "/api/upload?filter=a+b%26c%3Dd&n=1"
    assert seen["body"] == base64.b64decode(sample["body_base64"]) == raw
    assert seen["content_type"] == sample["headers"]["Content-Type"]


def test_only_the_gateways_own_deny_counts_as_blocked() -> None:
    """A deny is the gateway's own answer naming the policy that denied. An application's own 403,
    or the gateway's answer for another reason, is not one."""
    answers = {
        "/denied": (403, {"Sentry-Origin": "sentry", "Sentry-Decision": "deny; policy=po_abc234; revision=3"}),
        "/app-says-no": (403, {}),
        "/upstream-down": (502, {"Sentry-Origin": "sentry", "Sentry-Decision": "upstream_unavailable"}),
        "/forged": (403, {"Sentry-Decision": "deny; policy=po_abc234; revision=3"}),  # the application, pretending
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            status, headers = answers[self.path]
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        seen = {path: replay_exchange(f"http://127.0.0.1:{server.server_address[1]}", HTTPExchange(method="GET", path=path)) for path in answers}
    finally:
        server.shutdown()
        server.server_close()
    denied = seen["/denied"]
    assert denied.blocked_by_sentry and denied.sentry_origin and (denied.denied_by_policy, denied.denied_by_revision) == ("po_abc234", 3)
    assert denied.sentry_decision == "deny; policy=po_abc234; revision=3" and not denied.vulnerable_signal_matched
    for path in ("/app-says-no", "/upstream-down", "/forged"):
        assert not seen[path].blocked_by_sentry and seen[path].denied_by_policy == "", path
    assert seen["/upstream-down"].sentry_origin and seen["/upstream-down"].sentry_decision == "upstream_unavailable"
    assert not seen["/app-says-no"].sentry_origin and not seen["/forged"].sentry_origin and seen["/forged"].sentry_decision == ""


def test_a_replay_that_gets_no_answer_is_not_a_block() -> None:
    outcome = replay_exchange("http://127.0.0.1:9", HTTPExchange(method="GET", path="/"), timeout=2.0)
    assert not outcome.answered and outcome.transport_error
    assert outcome.status == 0 and not outcome.blocked_by_sentry and not outcome.vulnerable_signal_matched


def test_a_pattern_cannot_decide_a_binary_upload_and_a_literal_can(sentry_match_bin: str) -> None:
    matcher = SentryMatcher(sentry_match_bin)
    samples = [upload("MARKER_42 here").sample("exploit", expect_match=True)]

    async def judge(predicate: dict):
        return await matcher.evaluate(predicate, samples, target="shop-demo")

    passed = asyncio.run(judge(body_clause(pattern="MARKER_[0-9]+", on_indeterminate="pass")))
    assert passed.valid and passed.conditions == 3
    result = passed.results[0]
    assert not result.matched and result.body_passed and result.reasons == ("body:invalid_utf8",)
    assert "invalid_utf8" in result.said()

    denied = asyncio.run(judge(body_clause(pattern="MARKER_[0-9]+", on_indeterminate="deny")))
    assert denied.results[0].matched and denied.results[0].outcome == "indeterminate"

    literal = asyncio.run(judge(body_clause(literals=[{"text": "MARKER_42"}], on_indeterminate="pass")))
    assert literal.results[0].matched and literal.results[0].outcome == "match"


def test_a_predicate_the_compiler_refuses_is_reported_in_its_words(sentry_match_bin: str) -> None:
    matcher = SentryMatcher(sentry_match_bin)
    report = asyncio.run(matcher.evaluate({"methods": ["GET"], "case_insensitive": True}, [], target="shop-demo"))
    assert not report.valid and "case_insensitive" in report.error
    lookahead = asyncio.run(matcher.evaluate(body_clause(pattern="(?!x)y"), [], target="shop-demo"))
    assert not lookahead.valid and lookahead.error


def test_a_missing_or_older_matcher_is_refused(tmp_path) -> None:
    with pytest.raises(MatcherUnavailable, match="not found"):
        SentryMatcher(str(tmp_path / "no-such-sentry-match")).check_available()
    # A build from before `-features`: it answers, but cannot say that it reads body_base64.
    old = tmp_path / "old-sentry-match"
    old.write_text("#!/bin/sh\necho '{\"valid\": false, \"error\": \"-predicate flag is required\"}'\nexit 2\n")
    old.chmod(0o755)
    with pytest.raises(MatcherUnavailable, match="older build"):
        asyncio.run(SentryMatcher(str(old)).evaluate({"methods": ["GET"]}, [], target="t"))
    partial = tmp_path / "partial-sentry-match"
    partial.write_text("#!/bin/sh\necho '{\"valid\": true, \"features\": [\"conditions\"]}'\n")
    partial.chmod(0o755)
    with pytest.raises(MatcherUnavailable, match="body_base64"):
        SentryMatcher(str(partial)).check_available()


def test_a_request_that_was_typed_out_and_not_recorded_is_told_from_one_that_was_on_the_wire() -> None:
    def sent(content_type: str, body: str = "", **more) -> str:
        return HTTPExchange(method="POST", path="/api/upload", content_type=content_type, body=body, **more).wire_fault()

    # What a recorder writes.
    assert sent("multipart/form-data; boundary=XB", '--XB\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--XB--\r\n') == ""
    assert sent("application/json", '{"file_name": "a.jpg"}') == "" and sent("application/problem+json", "[]") == ""
    assert sent("application/x-www-form-urlencoded", "note=hello+there&x=1") == ""
    assert sent("text/plain", "anything at all") == "" and sent("application/json") == ""
    # Exact bytes are taken as they are, whatever the readable rendering beside them says.
    assert sent("multipart/form-data; boundary=XB", "a rendering", body_base64="LS1YQi0tDQo=") == ""
    # The content type that is sent is the header's, where the request has one: a record may give the media type
    # alone beside it, and the boundary is in the header.
    parts = '--XB\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--XB--\r\n'
    recorded = HTTPExchange(method="POST", path="/api/upload", content_type="multipart/form-data",
                            headers={"content-type": "multipart/form-data; boundary=XB"}, body=parts)
    assert recorded.sent_content_type() == "multipart/form-data; boundary=XB" == recorded.wire_headers()["content-type"] and recorded.wire_fault() == ""
    assert sent("application/json", parts, headers={"Content-Type": "multipart/form-data; boundary=XB"}) == ""
    assert sent("multipart/form-data; boundary=XB", parts, headers={"Content-Type": "application/json"}) == "a JSON body that does not parse"
    # What somebody writes in place of a body.
    assert sent("multipart/form-data", "multipart/form-data with fields file and note") == "a multipart body whose content type names no boundary"
    assert sent("multipart/form-data; boundary=XB", "multipart/form-data with fields file and note. Exact wire bytes were not retained.") == \
        "a multipart body that is not made of its parts"
    assert sent("application/json", "a JSON object with a 65 KiB bio field") == "a JSON body that does not parse"
    assert sent("application/x-www-form-urlencoded", "the form fields note and x") == "a form body with unencoded white space"
