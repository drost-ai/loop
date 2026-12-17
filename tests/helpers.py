"""What the end-to-end tests are built from: a scripted model, a stand-in for Sentry and the
application behind it, and a small engagement.

The stand-in's gateway decides with Sentry's real matcher: a request is answered 403 exactly
when an enforced action's predicate matches it. So a test that replays a request through it
checks the same thing the product checks on a real gateway: that what the matcher says offline
is what happens on the wire.
"""
from __future__ import annotations

import base64
import datetime
import json
import threading
from collections.abc import Callable, Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from drost_loop.contracts import ExploitProof, FindingsBundle, HTTPExchange, PayloadCarrier
from drost_loop.matcher import SentryMatcher

from .conftest import binary_multipart

GRANT_ID = "gr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
ACTIVE = {"authorized", "dispatched", "applied", "verified"}

# ---------------------------------------------------------------------------- a scripted model

Step = tuple[str, dict]
Play = Callable[[str, str], Generator[Step, str, str]]


def _reply(content: list[dict], stop: str) -> dict[str, Any]:
    return {"model": "scripted", "stopReason": stop, "usage": {"input_tokens": 10, "output_tokens": 5}, "content": content}


def prompts_in(request: dict) -> list[str]:
    """The prompts the harness has given this session so far: the user messages that are text."""
    return [message["content"] for message in request["messages"] if message["role"] == "user" and isinstance(message["content"], str)]


def last_result(request: dict) -> str:
    """The text of the newest tool result."""
    content = request["messages"][-1]["content"]
    if isinstance(content, str):
        return ""
    return "\n".join(str(block.get("content")) for block in content if block.get("type") == "tool_result")


class Program:
    """A model that follows a script. `play(prompt, system)` is a generator for one turn: it yields
    a tool call and is sent the tool's result, and what it returns is what the model says to end
    its turn. Every prompt the harness gives starts the script for that prompt."""

    def __init__(self, play: Play) -> None:
        self.play, self.turn, self.running, self.calls = play, 0, None, 0
        self.prompts: list[str] = []
        self.results: list[str] = []
        self.system = ""  # the instructions the session was opened with

    async def send(self, request: dict) -> dict[str, Any]:
        self.calls += 1
        self.system = str(request.get("system") or "")
        prompts = prompts_in(request)
        try:
            if len(prompts) != self.turn:
                self.turn = len(prompts)
                self.prompts.append(prompts[-1])
                self.running = self.play(prompts[-1], str(request.get("system") or ""))
                name, args = next(self.running)
            else:
                result = last_result(request)
                self.results.append(result)
                name, args = self.running.send(result)
        except StopIteration as stop:
            return _reply([{"type": "text", "text": str(stop.value or "Done.")}], "end_turn")
        return _reply([{"type": "tool_use", "id": f"tu_{self.calls}", "name": name, "input": args}], "tool_use")


# ---------------------------------------------------------------------------- the engagement


def upload(description: str, **more: Any) -> HTTPExchange:
    """A multipart upload with a binary file: its body cannot be carried as text."""
    return HTTPExchange(method="POST", path="/api/upload", content_type="multipart/form-data; boundary=XBOUND",
                        body_base64=base64.b64encode(binary_multipart(description)).decode("ascii"), **more)


def proof(finding_id: str, base_url: str, **fields: Any) -> ExploitProof:
    return ExploitProof(finding_id=finding_id, target_id="shop-demo", base_url=base_url, cwe="", occurred_at="2026-12-10T18:00:00Z", **fields)


def shop_bundle(base_url: str) -> FindingsBundle:
    """Four findings with three root causes: two injections through one query parameter, one
    through a text field of a binary upload, and one that is the same on the wire as legitimate use."""
    return FindingsBundle(
        engagement_id="eng_shop_demo_0001", attempt_id="attempt-001", target_id="shop-demo", base_url=base_url,
        extracted_at="2026-12-10T18:00:00Z", summary="4 confirmed findings",
        findings=(
            proof("F-001", base_url, title="SQL injection through sort (UNION)", vuln_class="sqli", severity="critical",
                  root_cause_notes="sort is interpolated into ORDER BY.", impact_summary="Read the database version.",
                  payload_carriers=(PayloadCarrier("query", "sort"),),
                  exploit_sequence=(HTTPExchange(method="GET", path="/api/items",
                                                 raw_query="sort=name%27%20UNION%20SELECT%20sqlite_version()--",
                                                 expected_status=200, expected_body_contains="3.45.1"),),
                  benign_controls=(HTTPExchange(method="GET", path="/api/items", raw_query="sort=name", expected_status=200),)),
            proof("F-002", base_url, title="SQL injection through sort (boolean)", vuln_class="sqli", severity="high",
                  root_cause_notes="sort is interpolated into ORDER BY.", impact_summary="Changed the result set.",
                  payload_carriers=(PayloadCarrier("query", "sort"),),
                  exploit_sequence=(HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27%20OR%20%271%27%3D%271",
                                                 expected_status=200),),
                  benign_controls=(HTTPExchange(method="GET", path="/api/items", raw_query="sort=price_desc", expected_status=200),)),
            proof("F-003", base_url, title="SQL injection through the description of an upload", vuln_class="sqli", severity="critical",
                  root_cause_notes="description is concatenated into an INSERT.", impact_summary="Delayed the response by five seconds.",
                  payload_carriers=(PayloadCarrier("body", "description", "multipart/form-data field"),),
                  exploit_sequence=(upload("x'); SELECT pg_sleep(5)--", expected_status=200),),
                  benign_controls=(upload("sunset at the beach", expected_status=200),)),
            proof("F-004", base_url, title="Another customer's invoice can be read", vuln_class="idor", severity="high",
                  root_cause_notes="No ownership check on the invoice.", impact_summary="Read invoice 1042.",
                  payload_carriers=(PayloadCarrier("path", "invoice_id"),),
                  exploit_sequence=(HTTPExchange(method="GET", path="/api/invoices/1042", expected_status=200),),
                  benign_controls=(HTTPExchange(method="GET", path="/api/invoices/1041", headers={"Cookie": "session=<PARAMETERIZED_COOKIE>"},
                                                expected_status=200),)),
        ))


def as_text(bundle: FindingsBundle, finding_id: str) -> FindingsBundle:
    """The bundle as an emitter that knows nothing of `body_base64` sends it: that finding's request
    bodies decoded as text, with U+FFFD wherever their bytes were not text, and no exact bytes."""
    import dataclasses

    def lossy(exchange: HTTPExchange) -> HTTPExchange:
        return dataclasses.replace(exchange, body=exchange.body_bytes().decode("utf-8", errors="replace"), body_base64="")

    return dataclasses.replace(bundle, findings=tuple(
        dataclasses.replace(found, exploit_sequence=tuple(map(lossy, found.exploit_sequence)), benign_controls=tuple(map(lossy, found.benign_controls)))
        if found.finding_id == finding_id else found for found in bundle.findings))


# ---------------------------------------------------------------------------- the stand-in


class StandIn:
    """Sentry's platform API, its gateway, and the application behind it, in one small server."""

    def __init__(self, sentry_match_bin: str, *, protected: tuple[str, ...] = (), constraints: dict | None = None,
                 overblock: bool = False, refuse_actions_from: int | None = None) -> None:
        self.matcher = SentryMatcher(sentry_match_bin)
        # A gateway that does more than the matcher says: it denies every request on a route an
        # enforced action names. No real gateway should; a test uses it to see what Loop does if one did.
        self.overblock = overblock
        # From this many actions on, Sentry admits no more (its rate limit).
        self.refuse_actions_from = refuse_actions_from
        self.verification = "verified"  # what Sentry's own probes say of an enforced action
        # A Sentry that judges a probe by the first policy that answers it: an action enforced while another
        # is in force has its probe answered by that one, and its verification fails.
        self.first_policy_answers = False
        # Sentry gives a target a limited number of previews of a body clause an hour. This many of the next
        # ones are refused, as when that limit is reached; a refused preview counts as one that was asked for.
        self.refuse_previews = 0
        # What the gateway has seen answered, as Sentry gives it: a test adds the routes it needs.
        self.route_shapes: list[dict[str, Any]] = [
            {"method": "GET", "canonical_path": "/api/items", "total_seen": 42, "status_2xx": 42, "query_keys": ["sort"]},
            {"method": "POST", "canonical_path": "/api/upload", "total_seen": 7, "status_2xx": 7, "content_types": ["multipart/form-data"]}]
        self.body_previews = 0  # previews of a body clause that were asked for, refused or not
        # A test may have the refusals fall on one predicate only, body clause or not, and be told of each
        # with how many are left: so that time can pass while an installation waits.
        self.refuse_previews_of: dict[str, Any] | None = None
        self.on_refused: Any = None
        self.refuse_revocations = 0  # this many of the next revocations of an action fail, as when Sentry cannot be reached
        self.lifetime: int | None = None  # seconds an action lasts, when shorter than it asked for
        self.platform_matcher: str | None = None  # the body matcher it claims, when not the one it decides with
        self.ahead = {"seconds": 0}  # how far its clock is ahead, for a test in which time passes
        self.by_key: dict[str, dict[str, Any]] = {}  # what each idempotency key created: asked again, it is given again
        self.rules: list[dict[str, Any]] = []
        self.actions: list[dict[str, Any]] = []
        self.events: list[tuple[str, str]] = []  # what happened to each control, in order: (what, id)
        self.requests: list[tuple[str, str, int]] = []  # what the gateway was sent: (method, target, status)
        self.previews = 0
        self.protected = protected  # paths a deny may not name
        self.constraints = constraints or {"max_predicate_conditions": 8, "max_body_inspect_bytes": 65536, "max_duration_seconds": 86400}
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def _send(self, code: int, obj: Any, headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

            def _body(self) -> bytes:
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def do_GET(self) -> None:
                if self.path.startswith("/v1/"):
                    return self._send(*outer.api("GET", self.path, None))
                outer.through_gateway(self, b"")

            def do_POST(self) -> None:
                body = self._body()
                if self.path.startswith("/v1/"):
                    return self._send(*outer.api("POST", self.path, json.loads(body.decode("utf-8")) if body else {}))
                outer.through_gateway(self, body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self) -> "StandIn":
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    # ------------------------------------------------------------------ the gateway and the application

    def enforced(self) -> list[dict[str, Any]]:
        return [action for action in self.actions if action["state"] in ACTIVE and action["mode"] == "enforce"]

    def through_gateway(self, handler: BaseHTTPRequestHandler, body: bytes) -> None:
        path, _, query = handler.path.partition("?")
        sample = {"label": "live", "method": handler.command, "path": path, "raw_query": query,
                  "headers": {name: value for name, value in handler.headers.items()}, "body_base64": base64.b64encode(body).decode("ascii")}
        with self.lock:
            enforced = [dict(action) for action in self.enforced()]
        for action in enforced:
            deny = action["request"]["deny"]
            report = self.matcher.evaluate_sync(deny, [sample], target="shop-demo")
            named = ((deny.get("route") or {}).get("path") or {}).get("value")
            if (report.valid and report.results[0].matched) or (self.overblock and named == path):
                self.requests.append((handler.command, handler.path, 403))
                # As the real gateway answers a request a policy denies.
                return handler._send(403, {"error": "denied", "origin": "sentry"}, {
                    "Sentry-Origin": "sentry", "Sentry-Decision": f"deny; policy={action['policy_id']}; revision={action['policy_revision']}"})
        status, answer = self.application(handler.command, path, query, handler.headers.get("Cookie") or "")
        self.requests.append((handler.command, handler.path, status))
        handler._send(status, answer)

    @staticmethod
    def application(method: str, path: str, query: str, cookie: str) -> tuple[int, dict]:
        if path in ("/api/items", "/api/products"):  # two lists sorted by the same code
            return 200, {"rows": ["3.45.1"] if "UNION" in query.upper() else ["camera"]}
        if path == "/api/upload" and method == "POST":
            return 200, {"ok": True}
        if path.startswith("/api/invoices/"):
            return (401, {"error": "unauthorized"}) if "<PARAMETERIZED_" in cookie else (200, {"invoice_id": path.rsplit("/", 1)[-1]})
        return 404, {"error": "not_found"}

    # ------------------------------------------------------------------ the platform API

    def api(self, method: str, path: str, body: dict | None) -> tuple[int, Any]:
        with self.lock:
            return self._api(method, path.partition("?")[0], body or {})

    def _api(self, method: str, path: str, body: dict) -> tuple[int, Any]:
        def error(status: int, code: str, message: str) -> tuple[int, Any]:
            return status, {"error": {"code": code, "message": message}}

        if method == "GET":
            if path == "/v1/capabilities":
                self.matcher.check_available()
                return 200, {"actions": [{"type": "gateway.request_deny", "body": {"matcher": self.platform_matcher or self.matcher.version}}]}
            if path == "/v1/grants":
                return 200, {"grants": [{"grant_id": GRANT_ID, "revision": 1, "status": "active", "targets": ["shop-demo"],
                                         "constraints": self.constraints}]}
            if path.endswith("/route-shapes"):
                return 200, {"format": "drost.sentry.route-shapes.v1", "target": "shop-demo", "routes": self.route_shapes}
            if path == "/v1/detection-rules":
                return 200, {"rules": [rule for rule in self.rules if rule["status"] == "active"]}
            if path.startswith("/v1/actions/"):
                found = next((action for action in self.actions if action["action_id"] == path.rsplit("/", 1)[-1]), None)
                return (200, found) if found else error(404, "not_found", "no such action")
            if path == "/v1/actions":
                return 200, {"actions": self.actions}
            if path.startswith("/v1/incidents/"):
                return 200, {"incident_id": path.rsplit("/", 1)[-1],
                             "signals": [{"rule_id": f"custom.{rule['rule_name']}"} for rule in self.rules if rule["status"] == "active"]}
            if path == "/v1/incidents":
                return 200, {"incidents": [{"incident_id": "in_testincident00000000000000"}] if self.rules else []}
            return error(404, "not_found", path)

        if path == "/v1/actions/preview":
            self.previews += 1
            deny = body.get("deny") or {}
            named = ((deny.get("route") or {}).get("path") or {}).get("value")
            if isinstance(deny.get("body"), dict):
                self.body_previews += 1
            limited = deny == self.refuse_previews_of if self.refuse_previews_of is not None else isinstance(deny.get("body"), dict)
            if limited and self.refuse_previews > 0:
                self.refuse_previews -= 1
                if self.on_refused is not None:
                    self.on_refused(self.refuse_previews)
                return error(429, "action_rate_exceeded", "target allows 60 body-clause previews per hour across all clients")
            valid = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return 200, {"preview_id": f"ip_{self.previews:026d}", "state": "insufficient", "reasons": ["hit_only capture keeps no baseline"], "valid_until": valid,
                         "protected_violations": [{"kind": "route", "id": named}] if named in self.protected else [],
                         "labeled": {"benign_matched": []}}
        if path in ("/v1/detection-rules", "/v1/actions") and body.get("idempotency_key") in self.by_key:
            return 200, self.by_key[body["idempotency_key"]]
        if path == "/v1/detection-rules":
            rule = self.by_key[body["idempotency_key"]] = {
                    "rule_id": f"dr_{len(self.rules) + 1:026d}", "rule_name": body["rule_name"], "status": "active",
                    "severity": body["severity"], "predicate": body["predicate"], "external_finding_id": body.get("external_finding_id"),
                    "external_findings": body.get("external_findings") or [], "reason": body.get("reason")}
            self.rules.append(rule)
            self.events.append(("rule.created", rule["rule_id"]))
            return 201, rule
        if path.startswith("/v1/detection-rules/") and path.endswith("/revoke"):
            rule = next((rule for rule in self.rules if rule["rule_id"] == path.split("/")[-2]), None)
            if rule is None:
                return error(404, "not_found", "no such rule")
            rule["status"] = "revoked"
            self.events.append(("rule.revoked", rule["rule_id"]))
            return 200, rule
        if path == "/v1/actions":
            if self.refuse_actions_from is not None and len(self.actions) >= self.refuse_actions_from:
                return error(429, "action_rate_exceeded", "target allows no more actions this hour")
            renewed = None
            if body.get("renews"):
                renewed = next((action for action in self.actions if action["action_id"] == body["renews"]), None)
                if renewed is None:
                    return error(404, "not_found", "renewed action not found on this target")
                if renewed["state"] not in ACTIVE:
                    return error(409, "action_state_conflict", "only an active action can be renewed")
            # A renewal is the next revision of the renewed action's policy; any other action has a policy of its own.
            lasts = min(int(body.get("duration_seconds") or 3600), self.lifetime or 10**9)
            expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=lasts + self.ahead["seconds"])).strftime("%Y-%m-%dT%H:%M:%SZ")
            action = self.by_key[body["idempotency_key"]] = {
                      "action_id": f"ac_{len(self.actions) + 1:026d}", "mode": body["mode"], "state": "applied", "request": body,
                      "renews": body.get("renews") or "", "loop_run_id": body.get("loop_run_id") or "", "expires_at": expires,
                      "external_finding_id": body.get("external_finding_id") or "",
                      "external_finding_ids": body.get("external_finding_ids") or [],
                      "external_findings": (body.get("citations") or {}).get("external_findings") or [],
                      "policy_id": renewed["policy_id"] if renewed else f"po_{len(self.actions) + 1:026d}",
                      "policy_revision": renewed["policy_revision"] + 1 if renewed else 1,
                      "verification": {"state": self.verification if body["mode"] == "enforce" else "not_applicable"}}
            first = next((other for other in self.actions if other["state"] in ACTIVE and other["mode"] == "enforce" and other is not renewed), None)
            if self.first_policy_answers and body["mode"] == "enforce" and first is not None:
                action["verification"] = {"state": "failed", "note": "probe results did not match the expected effect", "probes": [
                    {"kind": "match", "expected": "deny", "status": 403, "policy_id": first["policy_id"], "passed": False,
                     "sentry_decision": f"deny; policy={first['policy_id']}; revision={first['policy_revision']}"}]}
            if renewed is not None:  # one step: the old one is superseded as the new one is installed
                renewed["state"], renewed["superseded_by"] = "superseded", action["action_id"]
                self.events.append(("action.superseded", renewed["action_id"]))
            self.actions.append(action)
            self.events.append((f"action.{body['mode']}", action["action_id"]))
            return 201, action
        if path.startswith("/v1/actions/") and path.endswith("/revoke"):
            action = next((action for action in self.actions if action["action_id"] == path.split("/")[-2]), None)
            if action is None:
                return error(404, "not_found", "no such action")
            if action["state"] not in ACTIVE:
                return error(409, "action_state_conflict", f"action is {action['state']}")
            if self.refuse_revocations > 0:
                self.refuse_revocations -= 1
                return error(503, "unavailable", "the platform cannot take the revocation now")
            action["state"] = "revoked"
            self.events.append(("action.revoked", action["action_id"]))
            return 200, action
        return error(404, "not_found", path)

    def preinstall(self, deny: dict) -> dict[str, Any]:
        """An enforced action that was on the target before the engagement, installed by somebody else."""
        action = {"action_id": f"ac_{len(self.actions) + 1:026d}", "mode": "enforce", "state": "applied", "renews": "",
                  "request": {"deny": deny, "mode": "enforce", "external_finding_id": "somebody-elses"},
                  "policy_id": f"po_{len(self.actions) + 1:026d}", "policy_revision": 1, "verification": {"state": "verified"}}
        self.actions.append(action)
        return action

    # ------------------------------------------------------------------ what a test asks of it

    def active_rules(self) -> dict[str, dict]:
        return {rule["rule_name"]: rule for rule in self.rules if rule["status"] == "active"}

    def action(self, action_id: str) -> dict[str, Any]:
        return next(action for action in self.actions if action["action_id"] == action_id)
