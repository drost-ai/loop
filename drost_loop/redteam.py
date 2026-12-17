"""The red team's side of the red-team protocol (`RED_TEAM_PROTOCOL.md`), for any agent.

Loop asks a red team for two things: to attack an application and say what it found
(`run_discovery`), and to attack one finding again once a patch is in force and say whether the
patch held (`run_bypass_verification`). `adversarial_client.py` is Loop's side of that exchange.
This is the other side, as a small server that any adversarial agent can stand behind: the agent
is two functions, and the jobs, the sealed envelopes and the checks on what goes out are done
here.

    from drost_loop.redteam import Discovery, RedTeamServer, Verification

    class MyAgent:
        def discover(self, request: Discovery) -> FindingsBundle: ...
        def verify(self, request: Verification) -> BypassVerdict: ...

    RedTeamServer(MyAgent(), identity=mine, customers=[loops_public_identity]).serve("127.0.0.1", 9443)

It is a reference, written to be read and to test Loop's own client against: one process, jobs
in memory, the standard library's HTTP server. `examples/red_team_agent.py` is a whole agent on
top of it.

Also here: `review_bundle`, what a findings bundle is worth beyond being well-formed, in words
for whoever wrote the agent that emitted it.
"""
from __future__ import annotations

import json
import logging
import ssl
import threading
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol

from .adversarial_client import (
    PAYLOAD_JOB_ACCEPTED,
    PAYLOAD_JOB_REQUEST,
    PAYLOAD_JOB_STATUS_REQUEST,
    PAYLOAD_JOB_STATUS_RESPONSE,
)
from .contracts import BypassVerdict, ExploitProof, FindingsBundle
from .envelope import LoopPrivateIdentity, LoopPublicIdentity, open_loop_envelope, seal_loop_envelope

log = logging.getLogger(__name__)

PROTOCOL = "drost.loop.red-team.v1"
ACTION_DISCOVER = "run_discovery"
ACTION_VERIFY = "run_bypass_verification"
ACTION_EXTRACT = "extract_existing_attempt"
MAX_REQUEST_BYTES = 64 * 1024 * 1024  # a finding carries request bodies as exact bytes


@dataclass(frozen=True)
class Discovery:
    """What Loop asks for when it asks a red team to attack an application.

    `target_url` is the address the application's own clients use, which is the one that passes
    through the gateway: an attack that goes round the gateway proves nothing about a shield.
    The request is the operator's authorization for that address and for no other."""

    target_id: str
    target_url: str
    scope_notes: str = ""
    max_duration_seconds: int = 0  # 0: the red team's own limit
    options: dict[str, Any] = field(default_factory=dict)  # whatever else the request carried: hints for one red team or another


@dataclass(frozen=True)
class Verification:
    """What Loop asks for when it asks a red team to attack one finding again.

    A patch for the finding is in force at the gateway. `finding` is the proof as the red team
    gave it; `round` counts the attacks on it from 1; `defense_summary` says in words what was
    installed, and may be ignored."""

    finding: ExploitProof
    round: int
    defense_summary: str = ""
    max_duration_seconds: int = 0
    options: dict[str, Any] = field(default_factory=dict)


class RedTeamAgent(Protocol):
    def discover(self, request: Discovery) -> FindingsBundle: ...

    def verify(self, request: Verification) -> BypassVerdict: ...


class Refused(Exception):
    """A request that is answered with an HTTP error, in the clear: there is nobody to seal a reply to, or nothing to reply about."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


@dataclass
class _Job:
    job_id: str
    customer: str
    action: str
    status: str = "queued"
    error: str = ""
    result: dict[str, Any] = field(default_factory=dict)


class RedTeamServer:
    """The three routes of the protocol, in front of one agent.

    `identity` is the red team's own (`drost-loop keygen --role adversarial`). `customers` are
    the public identities of the Loops it works for: a request sealed by anybody else is refused.
    A job belongs to the Loop that asked for it, and no other can ask how it stands."""

    def __init__(self, agent: RedTeamAgent, *, identity: LoopPrivateIdentity, customers: Iterable[LoopPublicIdentity], workers: int = 2) -> None:
        self.agent = agent
        self.identity = identity
        self.customers = {customer.key_id: customer for customer in customers}
        self._jobs: dict[str, _Job] = {}
        self._seen: set[str] = set()  # the envelopes already taken: one that arrives twice is refused
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="red-team-job")
        self._http: ThreadingHTTPServer | None = None

    # ------------------------------------------------------------------ the protocol

    def health(self) -> dict[str, Any]:
        """`GET /v1/loop/health`: in the clear. It says who this is, so that Loop can tell it reached the red team it has the key of."""
        actions = [ACTION_DISCOVER, ACTION_VERIFY] + ([ACTION_EXTRACT] if hasattr(self.agent, "extract") else [])
        return {"status": "ok", "protocol": PROTOCOL, "adversarial_key_id": self.identity.key_id, "actions": actions}

    def submit(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """`POST /v1/loop/jobs`: take a job, start it, and say under which id it runs."""
        customer, body = self._open(envelope, PAYLOAD_JOB_REQUEST)
        action = str(body.get("action") or "")
        job = _Job(job_id=f"job_{uuid.uuid4().hex}", customer=customer.key_id, action=action)
        with self._lock:
            self._jobs[job.job_id] = job
        self._pool.submit(self._run, job, dict(body))
        return self._seal(PAYLOAD_JOB_ACCEPTED, {"job_id": job.job_id, "status": "queued"}, customer)

    def status(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """`POST /v1/loop/jobs/status`: how a job stands, and what it found once it is done."""
        customer, body = self._open(envelope, PAYLOAD_JOB_STATUS_REQUEST)
        with self._lock:
            job = self._jobs.get(str(body.get("job_id") or ""))
            if job is None or job.customer != customer.key_id:
                raise Refused(404, "no such job")
            reply = {"job_id": job.job_id, "action": job.action, "status": job.status, **({"error": job.error} if job.error else {}), **job.result}
        return self._seal(PAYLOAD_JOB_STATUS_RESPONSE, reply, customer)

    # ------------------------------------------------------------------ a job

    def _run(self, job: _Job, body: dict[str, Any]) -> None:
        job.status = "running"
        try:
            result = self._do(job.action, body)
        except Exception as err:  # noqa: BLE001  whatever went wrong is the job's outcome, and Loop is told
            log.warning("job %s (%s) failed: %s", job.job_id, job.action, err)
            with self._lock:
                job.error, job.status = f"{type(err).__name__}: {err}"[:1000], "failed"
            return
        with self._lock:
            job.result, job.status = result, "completed"

    def _do(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        """Do what was asked, and let nothing out that Loop would refuse: a bundle for another
        target, a verdict on another finding, a document that is not what its format says."""
        known = {"action", "target_id", "target_url", "scope_notes", "max_duration_seconds", "finding", "round", "defense_summary", "attempt_dir"}
        options = {key: value for key, value in body.items() if key not in known}
        seconds = int(body.get("max_duration_seconds") or 0)
        if action == ACTION_DISCOVER:
            target_id, target_url = str(body.get("target_id") or ""), str(body.get("target_url") or "")
            if not target_id or not target_url.startswith(("http://", "https://")):
                raise ValueError("run_discovery needs a target_id and an http(s) target_url")
            bundle = self.agent.discover(Discovery(target_id, target_url.rstrip("/"), str(body.get("scope_notes") or ""), seconds, options))
            return {"findings_bundle": self._checked_bundle(bundle, target_id)}
        if action == ACTION_VERIFY:
            finding = ExploitProof.from_dict(body["finding"])
            verdict = self.agent.verify(Verification(finding, int(body.get("round") or 1), str(body.get("defense_summary") or ""), seconds, options))
            verdict = BypassVerdict.from_dict(verdict.to_dict())  # as Loop will read it
            if verdict.finding_id != finding.finding_id:
                raise ValueError(f"the agent returned a verdict on {verdict.finding_id!r}; it was asked about {finding.finding_id!r}")
            return {"bypass_verdict": verdict.to_dict()}
        if action == ACTION_EXTRACT and hasattr(self.agent, "extract"):
            target_id = str(body.get("target_id") or "")
            return {"findings_bundle": self._checked_bundle(self.agent.extract(str(body.get("attempt_dir") or ""), target_id), target_id)}
        raise ValueError(f"unsupported_action: {action!r}")

    @staticmethod
    def _checked_bundle(bundle: FindingsBundle, target_id: str) -> dict[str, Any]:
        again = FindingsBundle.from_dict(bundle.to_dict())  # as Loop will read it
        again.validate()
        if again.target_id != target_id:
            raise ValueError(f"the agent returned a bundle for target {again.target_id!r}; it was asked about {target_id!r}")
        return again.to_dict()

    # ------------------------------------------------------------------ envelopes

    def _open(self, envelope: dict[str, Any], payload_type: str) -> tuple[LoopPublicIdentity, dict[str, Any]]:
        if not isinstance(envelope, dict):
            raise Refused(400, "the request is not a sealed envelope")
        customer = self.customers.get(str(envelope.get("sender_key_id") or ""))
        if customer is None:
            raise Refused(403, "the envelope is not from a Loop this red team works for")
        try:
            inner = open_loop_envelope(envelope=envelope, recipient=self.identity, expected_sender=customer, expected_payload_type=payload_type)
        except Exception as err:  # noqa: BLE001  not opened, not verified, or not what this route takes
            raise Refused(400, f"the envelope was refused: {type(err).__name__}") from None
        envelope_id = str(inner.get("envelope_id") or "")
        with self._lock:
            if envelope_id in self._seen:
                raise Refused(409, "this envelope has been taken before")
            self._seen.add(envelope_id)
        body = inner.get("body")
        if not isinstance(body, dict):
            raise Refused(400, "the envelope's body is not an object")
        return customer, body

    def _seal(self, payload_type: str, body: dict[str, Any], customer: LoopPublicIdentity) -> dict[str, Any]:
        return seal_loop_envelope(payload_type=payload_type, body=body, sender=self.identity, recipient=customer)

    # ------------------------------------------------------------------ HTTP

    def handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002  the standard library's name
                log.debug("%s %s", self.address_string(), format % args)

            def _send(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.split("?", 1)[0] == "/v1/loop/health":
                    return self._send(200, server.health())
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                route = {"/v1/loop/jobs": server.submit, "/v1/loop/jobs/status": server.status}.get(self.path.split("?", 1)[0])
                if route is None:
                    return self._send(404, {"error": "not found"})
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    if length <= 0 or length > MAX_REQUEST_BYTES:
                        raise Refused(413 if length > MAX_REQUEST_BYTES else 400, "the request has no body, or one too large")
                    try:
                        envelope = json.loads(self.rfile.read(length).decode("utf-8"))
                    except ValueError:
                        raise Refused(400, "the request is not JSON") from None
                    self._send(200, route(envelope))
                except Refused as err:
                    self._send(err.status, {"error": err.message})
                except Exception:  # noqa: BLE001  nothing of what went wrong inside is told to whoever asked
                    log.exception("request to %s failed", self.path)
                    self._send(500, {"error": "internal error"})

        return Handler

    def bind(self, host: str, port: int, *, tls: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
        """Listen, without serving yet. `tls`: the context to serve under (`server_tls`); without one the
        transport is plain HTTP, which is for a loopback address: the envelopes are sealed either way."""
        http = ThreadingHTTPServer((host, port), self.handler())
        http.daemon_threads = True
        if tls is not None:
            http.socket = tls.wrap_socket(http.socket, server_side=True)
        self._http = http
        return http

    def serve(self, host: str, port: int, *, tls: ssl.SSLContext | None = None) -> None:
        http = self.bind(host, port, tls=tls)
        log.info("red team %s listening on %s:%d (%s)", self.identity.key_id, host, http.server_address[1], "TLS" if tls else "plain HTTP")
        try:
            http.serve_forever()
        finally:
            self.close()

    def close(self) -> None:
        if self._http is not None:
            self._http.shutdown()
            self._http.server_close()
            self._http = None
        self._pool.shutdown(wait=False, cancel_futures=True)


def server_tls(cert_file: str, key_file: str, *, client_ca_file: str | None = None) -> ssl.SSLContext:
    """TLS 1.3 for the red team's listener. With `client_ca_file`, only a client that presents a
    certificate that authority issued is served: mutual TLS, as Loop's client offers it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if client_ca_file:
        context.load_verify_locations(cafile=client_ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def review_bundle(bundle: FindingsBundle) -> list[str]:
    """What a well-formed bundle still lacks, for whoever wrote the agent that emitted it.

    None of this makes Loop refuse a bundle. Each line is something that makes the defences
    built from it worth less: a patch is only as good as the attack it was shown and the
    legitimate use it was held to."""
    notes: list[str] = []
    for proof in bundle.findings:
        where = f"finding {proof.finding_id}"
        if proof.base_url.rstrip("/") != bundle.base_url.rstrip("/"):
            notes.append(f"{where}: its base_url ({proof.base_url}) is not the bundle's ({bundle.base_url}).")
        if lost := proof.lossy_bodies():
            notes.append(f"{where}: {', '.join(lost)} carry a body as text that has lost bytes (U+FFFD). Give the exact bytes as body_base64: "
                         "what Loop tests and replays is otherwise not what was sent.")
        if not proof.benign_controls and not bundle.legitimate_use:
            notes.append(f"{where}: no benign_controls, and the bundle has no legitimate_use. Nothing says what must keep working, so a patch "
                         "for it cannot be held to anything.")
        elif not proof.benign_controls:
            notes.append(f"{where}: no benign_controls. A legitimate request to the same route as the attack is what keeps its patch from denying too much.")
        if not proof.payload_carriers:
            notes.append(f"{where}: no payload_carriers. Where the payload travels (which parameter, header or body field) is the red team's to say.")
        if not proof.root_cause_notes.strip():
            notes.append(f"{where}: no root_cause_notes. Findings that share a root cause get one defence, and this is how they are told to.")
        for at, exchange in enumerate(proof.exploit_sequence):
            if exchange.body_bytes() and not exchange.sent_content_type():
                notes.append(f"{where}: exploit_sequence[{at}] has a body and no content type. A gateway reads a body by its content type.")
        if not any(exchange.expected_body_contains or exchange.expected_status is not None for exchange in proof.exploit_sequence):
            notes.append(f"{where}: no request of its exploit says what answer shows that it worked (expected_status, expected_body_contains).")
        if not proof.secret_redaction_checked:
            notes.append(f"{where}: secret_redaction_checked is false. A proof may hold credentials the red team used or found: check, and say so.")
    if not bundle.attack_surface:
        notes.append("The bundle has no attack_surface. With the application's other routes, a second route that takes the same field can be patched before it is attacked.")
    if not bundle.legitimate_use:
        notes.append("The bundle has no legitimate_use: requests of ordinary use beyond each finding's own controls, at realistic sizes and with ordinary text.")
    return notes


__all__ = ["ACTION_DISCOVER", "ACTION_EXTRACT", "ACTION_VERIFY", "Discovery", "PROTOCOL", "RedTeamAgent", "RedTeamServer", "Refused", "Verification",
           "review_bundle", "server_tls"]
