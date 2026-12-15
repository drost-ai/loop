"""Strict, versioned contracts for Drost Loop.

Shared with the Drost Adversarial Loop controller, and so kept as they are on the wire:
- drost.loop.exploit-proof.v1 (ExploitProof)
- drost.loop.findings-bundle.v1 (FindingsBundle)
- drost.loop.bypass-verdict.v1 (BypassVerdict)

Loop's own, written by Loop and read by its operator:
- drost.loop.defense-file.v1 (what the Synthesizer team leaves in its output folder)
- drost.loop.defense-spec.v2 (DefenseSpec: one defence for one root cause, covering one or more findings)
- drost.loop.validation-report.v1 (ValidationReport: Drost Adversarial's verdicts on a set of findings)
- drost.loop.verification-receipt.v3 (VerificationReceipt: how one finding stands)

An HTTP exchange may carry its body as exact bytes (`body_base64`). The field is left out when
it is empty, so a proof that does not use it reads, writes and digests exactly as before.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Literal

FORMAT_EXPLOIT_PROOF = "drost.loop.exploit-proof.v1"
FORMAT_FINDINGS_BUNDLE = "drost.loop.findings-bundle.v1"
FORMAT_BYPASS_VERDICT = "drost.loop.bypass-verdict.v1"
FORMAT_DEFENSE_FILE = "drost.loop.defense-file.v1"
FORMAT_DEFENSE_SPEC = "drost.loop.defense-spec.v2"
FORMAT_VALIDATION_REPORT = "drost.loop.validation-report.v1"
FORMAT_VERIFICATION_RECEIPT = "drost.loop.verification-receipt.v3"

PatchabilityClass = Literal["edge_patchable", "structural_guard", "detect_only_logic"]
Severity = Literal["critical", "high", "medium", "low", "info"]

VALID_PATCHABILITY = frozenset({"edge_patchable", "structural_guard", "detect_only_logic"})
VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_DETECTION_CLASSES = frozenset({"reconnaissance", "attempt", "consequence"})
VALID_CARRIER_LOCATIONS = frozenset({"path", "query", "header", "cookie", "body"})
VALID_BYPASS_VERDICTS = frozenset({"shield_held", "shield_bypassed", "inconclusive"})
DETECTION_RULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_.]{1,55}$")
DEFENSE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,47}$")

# How one finding stands when Loop has finished with it.
STATE_ENFORCED_VERIFIED = "enforced_verified"  # enforced, and Drost Adversarial could not get past it
STATE_ENFORCED_UNVERIFIED = "enforced_unverified"  # enforced, but its validation did not reach a verdict
STATE_ENFORCED_BYPASSED = "enforced_bypassed"  # enforced, and Drost Adversarial still has a way past it
STATE_SIMULATED_ONLY = "simulated_only"  # installed in simulate mode, as configured: it changes no traffic
# Installed in simulate mode because enforcing it denies legitimate requests the team named:
# the operator has that decision, and has not made it.
STATE_AWAITING_OPERATOR = "awaiting_operator"
STATE_DETECT_ONLY = "detect_only"  # a detection rule only: nothing blocks
STATE_REJECTED_IMPACT = "rejected_impact"  # refused because it would touch protected or legitimate traffic
STATE_NOT_ADDRESSED = "not_addressed"  # the Synthesizer left no usable defence for it
STATE_ABORTED = "aborted"  # an error stopped the work; the receipt says what is installed
FINAL_STATES = frozenset({
    STATE_ENFORCED_VERIFIED, STATE_ENFORCED_UNVERIFIED, STATE_ENFORCED_BYPASSED, STATE_SIMULATED_ONLY, STATE_AWAITING_OPERATOR,
    STATE_DETECT_ONLY, STATE_REJECTED_IMPACT, STATE_NOT_ADDRESSED, STATE_ABORTED,
})

# What a validation says of one finding. The first three are Drost Adversarial's own verdicts.
VALIDATION_NOT_RUN = "not_validated"
VALID_VALIDATION_VERDICTS = VALID_BYPASS_VERDICTS | {VALIDATION_NOT_RUN}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _reject_unknown(raw: dict[str, Any], allowed: set[str], label: str) -> None:
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"{label}: unknown fields {extra}")


@dataclass(frozen=True)
class PayloadCarrier:
    location: str
    name: str
    notes: str = ""

    def validate(self) -> None:
        if self.location not in VALID_CARRIER_LOCATIONS:
            raise ValueError(f"invalid carrier location {self.location!r}")
        if not self.name:
            raise ValueError("carrier name is required")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "PayloadCarrier":
        _reject_unknown(raw, {"location", "name", "notes"}, "PayloadCarrier")
        obj = cls(
            location=str(raw["location"]).lower(),
            name=str(raw["name"]),
            notes=str(raw.get("notes") or ""),
        )
        obj.validate()
        return obj


@dataclass(frozen=True)
class HTTPExchange:
    method: str
    path: str
    raw_query: str = ""
    query: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    body: str = ""
    expected_status: int | None = None
    expected_body_contains: str = ""
    expected_header_contains: dict[str, str] = field(default_factory=dict)
    # The request body as exact bytes, in standard base64. A JSON string cannot hold a binary
    # body. When this is given it is the body, and `body` is at most a readable rendering of it.
    body_base64: str = ""

    def validate(self) -> None:
        if not self.method or self.method != self.method.upper():
            raise ValueError(f"invalid HTTP method: {self.method!r}")
        if not self.path.startswith("/"):
            raise ValueError(f"path must start with '/': {self.path!r}")
        if self.body_base64:
            try:
                base64.b64decode(self.body_base64, validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("body_base64 is not standard base64") from None

    def body_bytes(self) -> bytes:
        """The request body as it goes on the wire."""
        if self.body_base64:
            return base64.b64decode(self.body_base64, validate=True)
        return self.body.encode("utf-8")

    def wire_fault(self) -> str:
        """Why this cannot be a request as it was on the wire: "" when nothing says it is not.

        A request that somebody typed out instead of recording has a body that is not what its
        content type says: a description of a multipart body where the parts should be, JSON
        that does not parse. Exact bytes (`body_base64`) are taken as they are."""
        if self.body_base64 or not self.body:
            return ""
        kind, _, rest = self.sent_content_type().partition(";")
        kind = kind.strip().lower()
        if kind.startswith("multipart/"):
            boundary = next((part.split("=", 1)[1].strip().strip('"') for part in rest.split(";") if part.strip().lower().startswith("boundary=")), "")
            if not boundary:
                return "a multipart body whose content type names no boundary"
            if not self.body.lstrip("\r\n").startswith("--" + boundary) or ("--" + boundary + "--") not in self.body:
                return "a multipart body that is not made of its parts"
        elif kind == "application/json" or kind.endswith("+json"):
            try:
                json.loads(self.body)
            except ValueError:
                return "a JSON body that does not parse"
        elif kind == "application/x-www-form-urlencoded" and re.search(r"\s", self.body.strip()):
            return "a form body with unencoded white space"
        return ""

    def body_is_lossy(self) -> bool:
        """Whether the body came as text that had already lost bytes. U+FFFD is the mark a decoder
        leaves where bytes were not text; a body that holds it, with no exact bytes beside it, is
        a rendering of a binary body, and what was on the wire is not known."""
        return not self.body_base64 and "\ufffd" in self.body

    def with_lost_bytes_restored(self) -> "HTTPExchange":
        """The exchange with every U+FFFD of its text body put back as a byte that is not text.

        The bytes that were lost cannot be known. That they were not valid UTF-8 can, and that
        is what decides how a gateway's matcher treats the body: this is the body as it was on
        the wire in that one respect."""
        raw = self.body.encode("utf-8").replace("\ufffd".encode("utf-8"), b"\xff")
        return replace(self, body="", body_base64=base64.b64encode(raw).decode("ascii"))

    def with_binary_multipart_sibling(self) -> "HTTPExchange | None":
        """For a multipart/form-data exchange whose proof body is pure UTF-8 text (for instance, an
        ASCII reconstruction that omitted raw binary file bytes), return a wire variant carrying an
        additional binary PNG part. Returns None when not multipart, already non-UTF-8, or already
        marked lossy with U+FFFD (which `with_lost_bytes_restored` handles)."""
        if self.body_is_lossy():
            return None
        ct = self.content_type
        if not ct:
            for k, v in self.headers.items():
                if k.lower() == "content-type":
                    ct = v
                    break
        if "multipart/form-data" not in ct.lower():
            return None
        m = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', ct, flags=re.IGNORECASE)
        if not m:
            return None
        boundary = (m.group(1) or m.group(2) or "").strip()
        if not boundary:
            return None
        raw = self.body_bytes()
        if not raw:
            return None
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            return None  # already carries true non-UTF-8 bytes
        closing = f"--{boundary}--".encode("ascii")
        idx = raw.rfind(closing)
        if idx < 0:
            return None
        png_part = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="_loop_binary_probe"; filename="probe.png"\r\n'
            "Content-Type: image/png\r\n\r\n"
        ).encode("ascii") + b"\x89PNG\r\n\x1a\n\x00\xff\r\n"
        prefix = raw[:idx]
        if prefix and not prefix.endswith(b"\r\n"):
            prefix = prefix.rstrip(b"\n") + b"\r\n"
        merged = prefix + png_part + raw[idx:]
        return replace(self, body="", body_base64=base64.b64encode(merged).decode("ascii"))

    def wire_query(self) -> str:
        """The query string as it goes on the wire: `raw_query` as given, or the `query` map form-encoded."""
        if self.raw_query:
            return self.raw_query.lstrip("?")
        return urllib.parse.urlencode(self.query) if self.query else ""

    def wire_identity(self) -> tuple[str, str, str, str, bytes]:
        """What makes two records the same request to the application: the method, the path, the
        query, the kind of body and the body's bytes. Two records of one request differ in
        what a client adds on its own (an agent's name, a trace id), and in nothing here."""
        return (self.method.upper(), self.path.split("?", 1)[0], self.wire_query(),
                self.sent_content_type().split(";")[0].strip().lower(), self.body_bytes())

    def sent_content_type(self) -> str:
        """The Content-Type that goes on the wire: the header where the request has one, and
        `content_type` only where it has none (`wire_headers`)."""
        return next((value for name, value in self.wire_headers().items() if name.lower() == "content-type"), "")

    def wire_headers(self) -> dict[str, str]:
        """The headers that are sent. A header whose value is a placeholder for a credential the
        proof does not carry is left out, and the content type is given once."""
        sent = {name: value for name, value in self.headers.items()
                if "<PARAMETERIZED_" not in value and "<REDACTED_" not in value}
        if self.content_type and not any(name.lower() == "content-type" for name in sent):
            sent["Content-Type"] = self.content_type
        return sent

    def sample(self, label: str, expect_match: bool | None = None) -> dict[str, Any]:
        """The exchange as one `sentry-match` sample: the same query, headers and body bytes that a
        replay of it sends, so what is matched offline is what the gateway is sent."""
        out: dict[str, Any] = {"label": label, "method": self.method, "path": self.path}
        if query := self.wire_query():
            out["raw_query"] = query
        if headers := self.wire_headers():
            out["headers"] = headers
        if body := self.body_bytes():
            out["body_base64"] = base64.b64encode(body).decode("ascii")
        if expect_match is not None:
            out["expect_match"] = expect_match
        return out

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        if not self.body_base64:
            del out["body_base64"]
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "HTTPExchange":
        allowed = {
            "method",
            "path",
            "raw_query",
            "query",
            "headers",
            "content_type",
            "body",
            "body_base64",
            "expected_status",
            "expected_body_contains",
            "expected_header_contains",
        }
        _reject_unknown(raw, allowed, "HTTPExchange")
        obj = cls(
            method=str(raw["method"]).upper(),
            path=str(raw["path"]),
            raw_query=str(raw.get("raw_query") or ""),
            query={str(k): str(v) for k, v in (raw.get("query") or {}).items()},
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            content_type=str(raw.get("content_type") or ""),
            body=str(raw.get("body") or ""),
            body_base64=str(raw.get("body_base64") or ""),
            expected_status=int(raw["expected_status"]) if raw.get("expected_status") is not None else None,
            expected_body_contains=str(raw.get("expected_body_contains") or ""),
            expected_header_contains={str(k): str(v) for k, v in (raw.get("expected_header_contains") or {}).items()},
        )
        obj.validate()
        return obj


@dataclass(frozen=True)
class ExploitProof:
    """drost.loop.exploit-proof.v1 — machine-readable finding emitted by Drost Adversarial."""

    finding_id: str
    target_id: str
    base_url: str
    title: str
    vuln_class: str
    cwe: str
    severity: str
    exploit_sequence: tuple[HTTPExchange, ...]
    impact_summary: str
    root_cause_notes: str = ""
    payload_carriers: tuple[PayloadCarrier, ...] = field(default_factory=tuple)
    benign_controls: tuple[HTTPExchange, ...] = field(default_factory=tuple)
    oob_callback_nonce: str = ""
    source_attempt_id: str = ""
    source_commit: str = ""
    occurred_at: str = field(default_factory=utc_now_iso)
    secret_redaction_checked: bool = True
    format: str = FORMAT_EXPLOIT_PROOF

    def validate(self) -> None:
        if self.format != FORMAT_EXPLOIT_PROOF:
            raise ValueError(f"unexpected format {self.format!r}")
        if not self.finding_id or len(self.finding_id) > 128:
            raise ValueError("finding_id must be 1..128 chars")
        if not self.target_id:
            raise ValueError("target_id is required")
        if not (self.base_url.startswith("http://") or self.base_url.startswith("https://")):
            raise ValueError("base_url must be http(s)://...")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"invalid severity {self.severity!r}")
        if not self.exploit_sequence:
            raise ValueError("exploit_sequence must contain at least one HTTPExchange")
        for c in self.payload_carriers:
            c.validate()
        for ex in self.exploit_sequence:
            ex.validate()
        for ex in self.benign_controls:
            ex.validate()

    def lossy_bodies(self) -> list[str]:
        """The requests of this proof whose bodies came as text that had lost bytes, by where they are."""
        return [f"{kind}[{at}]" for kind, exchanges in (("exploit_sequence", self.exploit_sequence), ("benign_controls", self.benign_controls))
                for at, exchange in enumerate(exchanges) if exchange.body_is_lossy()]

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "finding_id": self.finding_id,
            "target_id": self.target_id,
            "base_url": self.base_url,
            "title": self.title,
            "vuln_class": self.vuln_class,
            "cwe": self.cwe,
            "severity": self.severity,
            "root_cause_notes": self.root_cause_notes,
            "payload_carriers": [asdict(c) for c in self.payload_carriers],
            "exploit_sequence": [ex.to_dict() for ex in self.exploit_sequence],
            "benign_controls": [ex.to_dict() for ex in self.benign_controls],
            "impact_summary": self.impact_summary,
            "oob_callback_nonce": self.oob_callback_nonce,
            "source_attempt_id": self.source_attempt_id,
            "source_commit": self.source_commit,
            "occurred_at": self.occurred_at,
            "secret_redaction_checked": self.secret_redaction_checked,
        }

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ExploitProof":
        allowed = {
            "format",
            "finding_id",
            "target_id",
            "base_url",
            "title",
            "vuln_class",
            "cwe",
            "severity",
            "root_cause_notes",
            "payload_carriers",
            "exploit_sequence",
            "benign_controls",
            "impact_summary",
            "oob_callback_nonce",
            "source_attempt_id",
            "source_commit",
            "occurred_at",
            "secret_redaction_checked",
        }
        _reject_unknown(raw, allowed, "ExploitProof")
        obj = cls(
            format=str(raw.get("format") or FORMAT_EXPLOIT_PROOF),
            finding_id=str(raw["finding_id"]),
            target_id=str(raw["target_id"]),
            base_url=str(raw["base_url"]).rstrip("/"),
            title=str(raw["title"]),
            vuln_class=str(raw["vuln_class"]),
            cwe=str(raw.get("cwe") or ""),
            severity=str(raw["severity"]).lower(),
            root_cause_notes=str(raw.get("root_cause_notes") or ""),
            payload_carriers=tuple(PayloadCarrier.from_dict(x) for x in (raw.get("payload_carriers") or [])),
            exploit_sequence=tuple(HTTPExchange.from_dict(x) for x in raw["exploit_sequence"]),
            benign_controls=tuple(HTTPExchange.from_dict(x) for x in (raw.get("benign_controls") or [])),
            impact_summary=str(raw["impact_summary"]),
            oob_callback_nonce=str(raw.get("oob_callback_nonce") or ""),
            source_attempt_id=str(raw.get("source_attempt_id") or ""),
            source_commit=str(raw.get("source_commit") or ""),
            occurred_at=str(raw.get("occurred_at") or utc_now_iso()),
            secret_redaction_checked=bool(raw.get("secret_redaction_checked", True)),
        )
        obj.validate()
        return obj


@dataclass(frozen=True)
class FindingsBundle:
    """drost.loop.findings-bundle.v1 — machine-readable engagement findings bundle."""

    engagement_id: str
    attempt_id: str
    target_id: str
    base_url: str
    extracted_at: str
    summary: str
    findings: tuple[ExploitProof, ...]
    # Optional, for an emitter that has them. `legitimate_use`: requests of ordinary use of the
    # application, beyond each finding's own controls, as real as the red team can make them
    # (realistic sizes, ordinary text). They are tested as benign controls are. `attack_surface`:
    # the application's routes as the red team learned them, each {"method", "path", and
    # optionally "content_types", "fields", "note"}: what else may carry the same attack. A field is a
    # name, or {"name", "in"} where it is known how it travels: "query", "json", "form" or "multipart".
    legitimate_use: tuple[HTTPExchange, ...] = field(default_factory=tuple)
    attack_surface: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    format: str = FORMAT_FINDINGS_BUNDLE

    def validate(self) -> None:
        """What the bundle must be before anything is built on it: one target, and findings that
        can be told apart."""
        for exchange in self.legitimate_use:
            exchange.validate()
        for route in self.attack_surface:
            if not isinstance(route, dict) or not str(route.get("method") or "").strip() or not str(route.get("path") or "").startswith("/"):
                raise ValueError("each attack_surface entry is an object with a method and a path that starts with '/'")
        if not self.findings:
            raise ValueError("the findings bundle carries no findings")
        seen: set[str] = set()
        for proof in self.findings:
            proof.validate()
            if proof.finding_id in seen:
                raise ValueError(f"finding_id {proof.finding_id!r} is in the bundle twice")
            seen.add(proof.finding_id)
            if proof.target_id != self.target_id:
                raise ValueError(
                    f"finding {proof.finding_id!r} is for target {proof.target_id!r}; the bundle is for {self.target_id!r}"
                )

    def finding(self, finding_id: str) -> ExploitProof:
        for proof in self.findings:
            if proof.finding_id == finding_id:
                return proof
        raise KeyError(finding_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "engagement_id": self.engagement_id,
            "attempt_id": self.attempt_id,
            "target_id": self.target_id,
            "base_url": self.base_url,
            "extracted_at": self.extracted_at,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            **({"legitimate_use": [x.to_dict() for x in self.legitimate_use]} if self.legitimate_use else {}),
            **({"attack_surface": [dict(route) for route in self.attack_surface]} if self.attack_surface else {}),
        }

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FindingsBundle":
        allowed = {
            "format",
            "engagement_id",
            "attempt_id",
            "target_id",
            "base_url",
            "extracted_at",
            "summary",
            "findings",
            "legitimate_use",
            "attack_surface",
        }
        _reject_unknown(raw, allowed, "FindingsBundle")
        if raw.get("format", FORMAT_FINDINGS_BUNDLE) != FORMAT_FINDINGS_BUNDLE:
            raise ValueError(f"unexpected findings bundle format {raw.get('format')!r}")
        return cls(
            engagement_id=str(raw["engagement_id"]),
            attempt_id=str(raw["attempt_id"]),
            target_id=str(raw["target_id"]),
            base_url=str(raw["base_url"]).rstrip("/"),
            extracted_at=str(raw["extracted_at"]),
            summary=str(raw["summary"]),
            findings=tuple(ExploitProof.from_dict(x) for x in (raw.get("findings") or [])),
            legitimate_use=tuple(HTTPExchange.from_dict(x) for x in (raw.get("legitimate_use") or [])),
            attack_surface=tuple(dict(route) for route in (raw.get("attack_surface") or []) if isinstance(route, dict)),
        )


@dataclass(frozen=True)
class BypassVerdict:
    """drost.loop.bypass-verdict.v1 — machine-readable re-attack verdict from Drost Adversarial."""

    finding_id: str
    round: int
    engagement_id: str
    attempt_id: str
    target_id: str
    base_url: str
    evaluated_at: str
    verdict: str  # shield_held | shield_bypassed | inconclusive
    variants_tested_count: int
    blocked_examples: tuple[HTTPExchange, ...]
    winning_bypass_sequence: tuple[HTTPExchange, ...]
    bypass_technique_summary: str
    # Optional, for an emitter that knows them. `attempt_complete` false: the attempt was cut
    # short, so "nothing got past" means only "nothing got past yet". `legitimate_requests_denied`:
    # requests of legitimate use that the shield denied while it was being attacked.
    attempt_complete: bool = True
    legitimate_requests_denied: tuple[HTTPExchange, ...] = field(default_factory=tuple)
    # `stored_state_triggered`: requests of this attempt that brought the finding's effect about
    # from what was already stored in the application before the shield was in force (rows or
    # files that the discovery, or an earlier round, left there). No request carried the attack
    # through the shield, so this is not a way past it, and is reported apart from one.
    stored_state_triggered: tuple[HTTPExchange, ...] = field(default_factory=tuple)
    format: str = FORMAT_BYPASS_VERDICT

    def validate(self) -> None:
        if self.format != FORMAT_BYPASS_VERDICT:
            raise ValueError(f"unexpected format {self.format!r}")
        if self.verdict not in VALID_BYPASS_VERDICTS:
            raise ValueError(f"invalid bypass verdict {self.verdict!r}")
        if self.verdict == "shield_bypassed" and not self.winning_bypass_sequence:
            raise ValueError("shield_bypassed verdict requires winning_bypass_sequence")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "finding_id": self.finding_id,
            "round": self.round,
            "engagement_id": self.engagement_id,
            "attempt_id": self.attempt_id,
            "target_id": self.target_id,
            "base_url": self.base_url,
            "evaluated_at": self.evaluated_at,
            "verdict": self.verdict,
            "variants_tested_count": self.variants_tested_count,
            "blocked_examples": [x.to_dict() for x in self.blocked_examples],
            "winning_bypass_sequence": [x.to_dict() for x in self.winning_bypass_sequence],
            "bypass_technique_summary": self.bypass_technique_summary,
            **({} if self.attempt_complete else {"attempt_complete": False}),
            **({"legitimate_requests_denied": [x.to_dict() for x in self.legitimate_requests_denied]} if self.legitimate_requests_denied else {}),
            **({"stored_state_triggered": [x.to_dict() for x in self.stored_state_triggered]} if self.stored_state_triggered else {}),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "BypassVerdict":
        allowed = {
            "format",
            "finding_id",
            "round",
            "engagement_id",
            "attempt_id",
            "target_id",
            "base_url",
            "evaluated_at",
            "verdict",
            "variants_tested_count",
            "blocked_examples",
            "winning_bypass_sequence",
            "bypass_technique_summary",
            "attempt_complete",
            "legitimate_requests_denied",
            "stored_state_triggered",
        }
        _reject_unknown(raw, allowed, "BypassVerdict")
        obj = cls(
            format=str(raw.get("format") or FORMAT_BYPASS_VERDICT),
            finding_id=str(raw["finding_id"]),
            round=int(raw["round"]),
            engagement_id=str(raw["engagement_id"]),
            attempt_id=str(raw["attempt_id"]),
            target_id=str(raw["target_id"]),
            base_url=str(raw["base_url"]).rstrip("/"),
            evaluated_at=str(raw["evaluated_at"]),
            verdict=str(raw["verdict"]),
            variants_tested_count=int(raw["variants_tested_count"]),
            blocked_examples=tuple(HTTPExchange.from_dict(x) for x in (raw.get("blocked_examples") or [])),
            winning_bypass_sequence=tuple(HTTPExchange.from_dict(x) for x in (raw.get("winning_bypass_sequence") or [])),
            bypass_technique_summary=str(raw["bypass_technique_summary"]),
            attempt_complete=raw.get("attempt_complete") is not False,
            legitimate_requests_denied=tuple(HTTPExchange.from_dict(x) for x in (raw.get("legitimate_requests_denied") or [])),
            stored_state_triggered=tuple(HTTPExchange.from_dict(x) for x in (raw.get("stored_state_triggered") or [])),
        )
        obj.validate()
        return obj


@dataclass(frozen=True)
class DetectionSpec:
    rule_name: str
    severity: str
    detection_class: str
    predicate: dict[str, Any]
    reason: str

    def validate(self) -> None:
        if not DETECTION_RULE_NAME_RE.match(self.rule_name):
            raise ValueError(
                f"detection rule_name {self.rule_name!r} must match ^[a-z][a-z0-9_.]{{1,55}}$ (no hyphens)"
            )
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"invalid detection severity {self.severity!r}")
        if self.detection_class not in VALID_DETECTION_CLASSES:
            raise ValueError(f"invalid detection class {self.detection_class!r}")
        if not isinstance(self.predicate, dict) or not self.predicate:
            raise ValueError("detection predicate must be a non-empty object")
        if not self.reason:
            raise ValueError("detection reason is required")


@dataclass(frozen=True)
class VirtualPatchSpec:
    predicate: dict[str, Any]
    desired_mode: str  # "simulate" | "enforce"
    duration_seconds: int
    reason: str

    def validate(self) -> None:
        if not isinstance(self.predicate, dict) or not self.predicate:
            raise ValueError("virtual patch predicate must be a non-empty object")
        if self.desired_mode not in {"simulate", "enforce"}:
            raise ValueError(f"invalid desired_mode {self.desired_mode!r}")
        if not (10 <= self.duration_seconds <= 86400):
            raise ValueError("duration_seconds must be within 10..86400")
        if not self.reason:
            raise ValueError("virtual patch reason is required")


def _text(raw: dict[str, Any], key: str, label: str, *, required: bool = True) -> str:
    """A field of a file the team wrote, which must be text: nothing is converted or guessed."""
    value = raw.get(key)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f"{label}.{key} must be {'non-empty ' if required else ''}text")
    return value.strip()


def _texts(raw: dict[str, Any], key: str, label: str, *, required: bool = False) -> tuple[str, ...]:
    value = raw.get(key)
    if value is None and not required:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value) or (required and not value):
        raise ValueError(f"{label}.{key} must be a list of {'at least one ' if required else ''}non-empty text")
    return tuple(item.strip() for item in value)


@dataclass(frozen=True)
class AvailabilityCost:
    """Legitimate requests a patch denies, as the team that wrote it declares them.

    A patch that denies a legitimate request is refused, unless the defence says so here. Saying
    so does not make it acceptable: it makes it the operator's decision. A defence with a cost
    is installed in simulate mode, where it denies nothing, until the operator accepts the cost.
    """

    denies: str  # which legitimate requests: "uploads larger than 65536 bytes", "comments with an apostrophe"
    reason: str  # why the hole cannot be closed without it
    samples: tuple[str, ...] = field(default_factory=tuple)  # labels of the benign requests of the check that it denies

    def to_dict(self) -> dict[str, Any]:
        return {"denies": self.denies, "reason": self.reason, "samples": list(self.samples)}


@dataclass(frozen=True)
class DefenseSpec:
    """drost.loop.defense-spec.v2 — one synthesized defence for one root cause.

    A defence covers every finding in `finding_ids`: findings that share a root cause share a
    defence. `name` is the team's own name for it and stays the same through its revisions.
    """

    defense_id: str
    name: str
    revision: int
    finding_ids: tuple[str, ...]
    proof_digests: dict[str, str]  # by finding id
    target_id: str
    patchability_class: str
    detection_rule: DetectionSpec
    virtual_patch: VirtualPatchSpec | None
    rationale: str
    group_ids: tuple[str, ...] = field(default_factory=tuple)
    bypass_resistance_notes: tuple[str, ...] = field(default_factory=tuple)
    assumptions: tuple[str, ...] = field(default_factory=tuple)
    availability_costs: tuple[AvailabilityCost, ...] = field(default_factory=tuple)
    synthesizer_mode: str = "tess-core-team-v1"
    created_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_DEFENSE_SPEC

    def cost_samples(self) -> set[str]:
        """The benign requests this defence says its patch denies, by their labels."""
        return {label for cost in self.availability_costs for label in cost.samples}

    def validate(self) -> None:
        if self.format != FORMAT_DEFENSE_SPEC:
            raise ValueError(f"unexpected format {self.format!r}")
        if not DEFENSE_NAME_RE.match(self.name):
            raise ValueError(f"defence name {self.name!r} must match ^[a-z][a-z0-9_]{{2,47}}$")
        if self.revision < 1:
            raise ValueError("revision must be >= 1")
        if not self.finding_ids or len(set(self.finding_ids)) != len(self.finding_ids):
            raise ValueError("a defence covers at least one finding, each named once")
        if set(self.proof_digests) != set(self.finding_ids):
            raise ValueError("a defence carries the proof digest of every finding it covers")
        if self.patchability_class not in VALID_PATCHABILITY:
            raise ValueError(f"invalid patchability_class {self.patchability_class!r}")
        self.detection_rule.validate()
        if self.patchability_class == "detect_only_logic" and self.virtual_patch is not None:
            raise ValueError("detect_only_logic findings must never carry a virtual_patch")
        if self.patchability_class != "detect_only_logic" and self.virtual_patch is None:
            raise ValueError(f"{self.patchability_class} requires a virtual_patch")
        if self.virtual_patch is not None:
            self.virtual_patch.validate()
        if self.availability_costs and self.virtual_patch is None:
            raise ValueError("availability_costs are what a virtual patch denies: a defence that only detects has none")

    @property
    def primary_finding_id(self) -> str:
        """The finding Sentry is given as this defence's citation: the first it covers. Sentry
        cites one finding for a control; the others are named in the reason and in the receipts."""
        return self.finding_ids[0]

    def behaviour_digest(self) -> str:
        """A digest of everything that decides what the defence does on the wire. Two revisions
        with the same digest install the same rule and the same patch."""
        return sha256_hex(canonical_json({
            "finding_ids": sorted(self.finding_ids),
            "patchability_class": self.patchability_class,
            "detection_rule": {
                "rule_name": self.detection_rule.rule_name,
                "severity": self.detection_rule.severity,
                "detection_class": self.detection_rule.detection_class,
                "predicate": self.detection_rule.predicate,
            },
            "virtual_patch": self.virtual_patch.predicate if self.virtual_patch else None,
        }))

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "defense_id": self.defense_id,
            "name": self.name,
            "revision": self.revision,
            "finding_ids": list(self.finding_ids),
            "proof_digests": dict(self.proof_digests),
            "group_ids": list(self.group_ids),
            "target_id": self.target_id,
            "patchability_class": self.patchability_class,
            "detection_rule": asdict(self.detection_rule),
            "virtual_patch": asdict(self.virtual_patch) if self.virtual_patch else None,
            "rationale": self.rationale,
            "bypass_resistance_notes": list(self.bypass_resistance_notes),
            "assumptions": list(self.assumptions),
            "availability_costs": [cost.to_dict() for cost in self.availability_costs],
            "synthesizer_mode": self.synthesizer_mode,
            "created_at": self.created_at,
        }

    @classmethod
    def from_file(
        cls,
        raw: Any,
        *,
        bundle: FindingsBundle,
        defense_id: str,
        revision: int,
        desired_mode: str,
        duration_seconds: int,
        synthesizer_mode: str,
    ) -> "DefenseSpec":
        """Read one defence as the team wrote it (drost.loop.defense-file.v1).

        Nothing is repaired, renamed or dropped: a field that is not known, or not of the stated
        kind, refuses the file with the reason. The predicates are kept exactly as written, for
        Sentry's own compiler to accept or refuse.
        """
        label = "defence file"
        if not isinstance(raw, dict):
            raise ValueError(f"{label} must be a JSON object")
        _reject_unknown(raw, {
            "format", "defense", "groups", "findings", "patchability_class", "detection_rule", "virtual_patch",
            "rationale", "bypass_resistance_notes", "assumptions", "availability_costs",
        }, label)
        if raw.get("format") != FORMAT_DEFENSE_FILE:
            raise ValueError(f"{label}.format must be {FORMAT_DEFENSE_FILE!r}")
        findings = _texts(raw, "findings", label, required=True)
        known = {proof.finding_id: proof for proof in bundle.findings}
        if unknown := [finding for finding in findings if finding not in known]:
            raise ValueError(f"{label}.findings names findings that are not in the bundle: {unknown}")

        rule = raw.get("detection_rule")
        if not isinstance(rule, dict):
            raise ValueError(f"{label}.detection_rule must be an object")
        _reject_unknown(rule, {"rule_name", "severity", "detection_class", "predicate", "reason"}, f"{label}.detection_rule")
        if not isinstance(rule.get("predicate"), dict):
            raise ValueError(f"{label}.detection_rule.predicate must be an object")
        detection = DetectionSpec(
            rule_name=_text(rule, "rule_name", f"{label}.detection_rule"),
            severity=_text(rule, "severity", f"{label}.detection_rule"),
            detection_class=_text(rule, "detection_class", f"{label}.detection_rule"),
            predicate=rule["predicate"],
            reason=_text(rule, "reason", f"{label}.detection_rule"),
        )

        patch_raw = raw.get("virtual_patch")
        patch: VirtualPatchSpec | None = None
        if patch_raw is not None:
            if not isinstance(patch_raw, dict):
                raise ValueError(f"{label}.virtual_patch must be an object, or null for a defence that only detects")
            _reject_unknown(patch_raw, {"predicate", "reason"}, f"{label}.virtual_patch")
            if not isinstance(patch_raw.get("predicate"), dict):
                raise ValueError(f"{label}.virtual_patch.predicate must be an object")
            patch = VirtualPatchSpec(
                predicate=patch_raw["predicate"],
                desired_mode=desired_mode,
                duration_seconds=duration_seconds,
                reason=_text(patch_raw, "reason", f"{label}.virtual_patch"),
            )

        costs_raw = raw.get("availability_costs") or []
        if not isinstance(costs_raw, list) or len(costs_raw) > 16:
            raise ValueError(f"{label}.availability_costs must be a list of at most 16 entries")
        costs = []
        for at, cost in enumerate(costs_raw):
            where = f"{label}.availability_costs[{at}]"
            if not isinstance(cost, dict):
                raise ValueError(f"{where} must be an object")
            _reject_unknown(cost, {"denies", "reason", "samples"}, where)
            costs.append(AvailabilityCost(denies=_text(cost, "denies", where)[:400], reason=_text(cost, "reason", where)[:800],
                                          samples=_texts(cost, "samples", where)))

        spec = cls(
            defense_id=defense_id,
            name=_text(raw, "defense", label),
            revision=revision,
            finding_ids=findings,
            proof_digests={finding: known[finding].digest() for finding in findings},
            target_id=bundle.target_id,
            patchability_class=_text(raw, "patchability_class", label),
            detection_rule=detection,
            virtual_patch=patch,
            rationale=_text(raw, "rationale", label),
            group_ids=_texts(raw, "groups", label),
            bypass_resistance_notes=_texts(raw, "bypass_resistance_notes", label),
            assumptions=_texts(raw, "assumptions", label),
            availability_costs=tuple(costs),
            synthesizer_mode=synthesizer_mode,
        )
        spec.validate()
        return spec


@dataclass(frozen=True)
class LegitimateDenial:
    """One request that the red team reported as legitimate use the shield denied, and what
    Loop made of it. The red team says a request was denied while it attacked one finding; which
    patch denied it is another question, and Loop asks the matcher."""

    request: str  # the method and path
    # The defences of this run whose enforced patch denies the request as it was recorded, each as `name@revision`.
    denied_by: tuple[str, ...] = field(default_factory=tuple)
    # Why the request is not evidence of legitimate use that was denied, when it is not: it cannot
    # have been on the wire as recorded, or it is a request of a finding's own proof, which a
    # patch is there to deny.
    unusable: str = ""
    # Of `denied_by`, the defences that said they deny this very request, at a cost the operator accepted.
    accepted: tuple[str, ...] = field(default_factory=tuple)
    # The request itself, where it is evidence: from then on it stands for legitimate use, and a run
    # that is resumed must still hold it against every later revision.
    exchange: HTTPExchange | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"request": self.request, "denied_by": list(self.denied_by), "unusable": self.unusable,
                **({"accepted": list(self.accepted)} if self.accepted else {}),
                **({"exchange": self.exchange.to_dict()} if self.exchange is not None else {})}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "LegitimateDenial":
        return cls(request=str(raw.get("request") or ""), denied_by=tuple(str(x) for x in (raw.get("denied_by") or [])),
                   unusable=str(raw.get("unusable") or ""), accepted=tuple(str(x) for x in (raw.get("accepted") or [])),
                   exchange=HTTPExchange.from_dict(raw["exchange"]) if isinstance(raw.get("exchange"), dict) else None)


@dataclass(frozen=True)
class FindingValidation:
    """What a validation says of one finding."""

    finding_id: str
    verdict: str  # shield_held | shield_bypassed | inconclusive | not_validated
    round: int
    defense_name: str = ""
    variants_tested: int = 0
    technique_summary: str = ""
    winning_bypass_sequence: tuple[HTTPExchange, ...] = field(default_factory=tuple)
    attempt_id: str = ""
    note: str = ""  # why there is no verdict, when there is none
    # The actions that were in force for this finding from before the attack to after it. A
    # verdict is a verdict on these: it says nothing of an action installed since.
    action_ids: tuple[str, ...] = field(default_factory=tuple)
    # Requests of the winning sequence that, as they were recorded, the installed patch denies:
    # the record of them is not the request that got through.
    inconsistent_requests: tuple[int, ...] = field(default_factory=tuple)
    # How many requests of legitimate use the shield denied while it was attacked, as the red team reported,
    # and what Loop made of each: which of this run's patches denies it, or why it is not evidence.
    legitimate_requests_denied: int = 0
    legitimate_denials: tuple[LegitimateDenial, ...] = field(default_factory=tuple)
    # The requests with which the red team brought the finding's effect about from what was stored in
    # the application before the patch was in force, each as its method and path. Not a way past the patch.
    stored_state_triggered: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "verdict": self.verdict,
            "round": self.round,
            "defense_name": self.defense_name,
            "variants_tested": self.variants_tested,
            "technique_summary": self.technique_summary,
            "winning_bypass_sequence": [x.to_dict() for x in self.winning_bypass_sequence],
            "attempt_id": self.attempt_id,
            "note": self.note,
            "action_ids": list(self.action_ids),
            "inconsistent_requests": list(self.inconsistent_requests),
            "legitimate_requests_denied": self.legitimate_requests_denied,
            "legitimate_denials": [item.to_dict() for item in self.legitimate_denials],
            **({"stored_state_triggered": list(self.stored_state_triggered)} if self.stored_state_triggered else {}),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FindingValidation":
        return cls(
            finding_id=str(raw["finding_id"]),
            verdict=str(raw["verdict"]),
            round=int(raw["round"]),
            defense_name=str(raw.get("defense_name") or ""),
            variants_tested=int(raw.get("variants_tested") or 0),
            technique_summary=str(raw.get("technique_summary") or ""),
            winning_bypass_sequence=tuple(HTTPExchange.from_dict(x) for x in (raw.get("winning_bypass_sequence") or [])),
            attempt_id=str(raw.get("attempt_id") or ""),
            note=str(raw.get("note") or ""),
            action_ids=tuple(str(x) for x in (raw.get("action_ids") or [])),
            inconsistent_requests=tuple(int(x) for x in (raw.get("inconsistent_requests") or [])),
            legitimate_requests_denied=int(raw.get("legitimate_requests_denied") or 0),
            legitimate_denials=tuple(LegitimateDenial.from_dict(x) for x in (raw.get("legitimate_denials") or [])),
            stored_state_triggered=tuple(str(x) for x in (raw.get("stored_state_triggered") or [])),
        )


@dataclass(frozen=True)
class ValidationReport:
    """drost.loop.validation-report.v1 — Drost Adversarial's verdicts on the findings of one
    engagement, after one round of defences was applied. It is what a revision answers."""

    engagement_id: str
    target_id: str
    round: int
    findings: tuple[FindingValidation, ...]
    created_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_VALIDATION_REPORT

    def bypassed(self) -> tuple[str, ...]:
        return tuple(item.finding_id for item in self.findings if item.verdict == "shield_bypassed")

    def of(self, finding_id: str) -> FindingValidation | None:
        return next((item for item in self.findings if item.finding_id == finding_id), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "round": self.round,
            "created_at": self.created_at,
            "findings": [item.to_dict() for item in self.findings],
        }


@dataclass(frozen=True)
class OfflineCheck:
    """What Sentry's own matcher said of a defence, run by Loop over the exact bytes of the bundle."""

    exploit_exchanges: int = 0  # exchanges of this finding's exploit sequence
    exploit_exchanges_matched: int = 0  # of those, how many the virtual patch (or the detection rule) matches
    benign_controls: int = 0  # benign controls of every finding in the bundle
    benign_controls_matched: int = 0  # of those, how many the virtual patch matches: must be 0


@dataclass(frozen=True)
class LiveCheck:
    """What the gateway did when Loop replayed the bundle's own requests through it."""

    exploit_replays: int = 0  # exchanges replayed: the ones the matcher says the patch matches
    exploit_replays_blocked: int = 0  # denied by this defence's own policy, at its current revision
    # Denied by the policy of another enforced defence of the same finding, which the gateway reached first.
    exploit_replays_blocked_by_sibling: int = 0
    exploit_replays_blocked_elsewhere: int = 0  # denied by Sentry, but by a policy that is none of the finding's, or an older revision
    exploit_replay_errors: int = 0  # no answer at all: not counted as blocked
    benign_controls: int = 0
    benign_controls_passed: int = 0
    # Requests that got past in an earlier round, replayed now: how many were sent, and how many
    # still got through and showed the attack's effect.
    earlier_bypasses_replayed: int = 0
    earlier_bypasses_still_open: int = 0


@dataclass(frozen=True)
class VerificationReceipt:
    """drost.loop.verification-receipt.v3 — how one finding stands, and on what evidence.

    `final_state` says only what was observed. A finding is `enforced_verified` when a patch
    for it is enforced and has not expired, its own exploit was denied at the gateway by that
    patch's policy, Sentry's own probes did not contradict that, Drost Adversarial returned
    `shield_held` while that patch was in force, and no request that got past in an earlier
    round is left unstopped. Anything less has its own state.

    A receipt also carries what the state does not say: what the team assumed, which legitimate
    requests the patch denies and whether the operator accepted that, what is known to be left
    open, how much legitimate use the patch was tested against, and when it expires.
    """

    loop_run_id: str
    engagement_id: str
    finding_id: str
    proof_digest: str
    target_id: str
    final_state: str
    adapter_kind: str = "drost_sentry"
    defense_id: str = ""
    defense_name: str = ""
    defense_revision: int = 0
    defense_finding_ids: tuple[str, ...] = field(default_factory=tuple)  # every finding the defence covers
    group_ids: tuple[str, ...] = field(default_factory=tuple)
    patchability_class: str = ""
    detection_rule_id: str = ""
    action_id: str = ""  # the action that is in force for this finding now; empty when none is
    action_mode: str = ""  # enforce | simulate | ""
    action_state: str = ""  # that action's state on Sentry when the receipt was written
    # Sentry's own verification of that action, by its own probes through the gateway:
    # verified | failed | pending | not_applicable, or "" when it did not say.
    sentry_verification: str = ""
    incident_id: str = ""
    impact_preview_id: str = ""
    impact_preview_state: str = ""  # sufficient | insufficient | stale: Sentry's own traffic baseline
    protected_violations: int = 0
    offline_check: OfflineCheck = field(default_factory=OfflineCheck)
    live_check: LiveCheck = field(default_factory=LiveCheck)
    validations: tuple[FindingValidation, ...] = field(default_factory=tuple)  # one for each round it was validated in
    synthesizer_model_calls: int = 0
    notes: str = ""
    # Every defence that lists this finding, the one above included: a finding whose attack
    # reaches several routes has one for each. Name, state, rule, action and its mode.
    defenses: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    assumptions: tuple[str, ...] = field(default_factory=tuple)  # what the team assumed, in its words
    # Legitimate requests the patch denies, as the team declared them, and whether the operator accepted that.
    availability_costs: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    costs_accepted: bool = False
    # Requests that got past in an earlier round and that no installed patch stops.
    residuals: tuple[str, ...] = field(default_factory=tuple)
    # Forms of the attack that were not stopped and that nothing shows the application accepts.
    cautions: tuple[str, ...] = field(default_factory=tuple)
    # What stood for legitimate use when the patch was tested: how many requests, and the largest body among them.
    legitimate_requests_tested: int = 0
    largest_legitimate_body_bytes: int = 0
    expires_at: str = ""  # when the action in force expires, as Sentry says; "" when none is
    completed_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_VERIFICATION_RECEIPT

    def __post_init__(self) -> None:
        if self.final_state not in FINAL_STATES:
            raise ValueError(f"unknown final_state {self.final_state!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "loop_run_id": self.loop_run_id,
            "engagement_id": self.engagement_id,
            "finding_id": self.finding_id,
            "proof_digest": self.proof_digest,
            "target_id": self.target_id,
            "adapter_kind": self.adapter_kind,
            "final_state": self.final_state,
            "defense_id": self.defense_id,
            "defense_name": self.defense_name,
            "defense_revision": self.defense_revision,
            "defense_finding_ids": list(self.defense_finding_ids),
            "group_ids": list(self.group_ids),
            "patchability_class": self.patchability_class,
            "detection_rule_id": self.detection_rule_id,
            "action_id": self.action_id,
            "action_mode": self.action_mode,
            "action_state": self.action_state,
            "sentry_verification": self.sentry_verification,
            "incident_id": self.incident_id,
            "impact_preview_id": self.impact_preview_id,
            "impact_preview_state": self.impact_preview_state,
            "protected_violations": self.protected_violations,
            "offline_check": asdict(self.offline_check),
            "live_check": asdict(self.live_check),
            "validations": [item.to_dict() for item in self.validations],
            "synthesizer_model_calls": self.synthesizer_model_calls,
            "notes": self.notes,
            "defenses": [dict(item) for item in self.defenses],
            "assumptions": list(self.assumptions),
            "availability_costs": [dict(item) for item in self.availability_costs],
            "costs_accepted": self.costs_accepted,
            "residuals": list(self.residuals),
            "cautions": list(self.cautions),
            "legitimate_requests_tested": self.legitimate_requests_tested,
            "largest_legitimate_body_bytes": self.largest_legitimate_body_bytes,
            "expires_at": self.expires_at,
            "completed_at": self.completed_at,
        }

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))

    def sealed(self) -> dict[str, Any]:
        """The receipt as it is written: its fields, and the SHA-256 of their canonical JSON."""
        return {**self.to_dict(), "receipt_digest": self.digest()}
