"""Strict, versioned wire contracts for Drost Loop.

Shared byte-for-byte with the Drost Adversarial Loop controller:
- drost.loop.exploit-proof.v1 (ExploitProof)
- drost.loop.findings-bundle.v1 (FindingsBundle)
- drost.loop.bypass-verdict.v1 (BypassVerdict)
- drost.loop.defense-spec.v1 (DefenseSpec)
- drost.loop.verification-receipt.v1 (VerificationReceipt)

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
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

FORMAT_EXPLOIT_PROOF = "drost.loop.exploit-proof.v1"
FORMAT_FINDINGS_BUNDLE = "drost.loop.findings-bundle.v1"
FORMAT_BYPASS_VERDICT = "drost.loop.bypass-verdict.v1"
FORMAT_DEFENSE_SPEC = "drost.loop.defense-spec.v1"
FORMAT_VERIFICATION_RECEIPT = "drost.loop.verification-receipt.v1"

PatchabilityClass = Literal["edge_patchable", "structural_guard", "detect_only_logic"]
Severity = Literal["critical", "high", "medium", "low", "info"]

VALID_PATCHABILITY = frozenset({"edge_patchable", "structural_guard", "detect_only_logic"})
VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_DETECTION_CLASSES = frozenset({"reconnaissance", "attempt", "consequence"})
VALID_CARRIER_LOCATIONS = frozenset({"path", "query", "header", "cookie", "body"})
VALID_BYPASS_VERDICTS = frozenset({"shield_held", "shield_bypassed", "inconclusive"})
DETECTION_RULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_.]{1,55}$")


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

    def wire_query(self) -> str:
        """The query string as it goes on the wire: `raw_query` as given, or the `query` map form-encoded."""
        if self.raw_query:
            return self.raw_query.lstrip("?")
        return urllib.parse.urlencode(self.query) if self.query else ""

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
    format: str = FORMAT_FINDINGS_BUNDLE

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
        }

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


@dataclass(frozen=True)
class DefenseSpec:
    """drost.loop.defense-spec.v1 — adapter-neutral synthesized defense."""

    defense_id: str
    revision: int
    finding_id: str
    proof_digest: str
    target_id: str
    patchability_class: str
    detection_rule: DetectionSpec
    virtual_patch: VirtualPatchSpec | None
    rationale: str
    bypass_resistance_notes: tuple[str, ...] = field(default_factory=tuple)
    synthesizer_mode: str = "tess-core-synthesizer-v1"
    created_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_DEFENSE_SPEC

    def validate(self) -> None:
        if self.format != FORMAT_DEFENSE_SPEC:
            raise ValueError(f"unexpected format {self.format!r}")
        if self.revision < 1:
            raise ValueError("revision must be >= 1")
        if self.patchability_class not in VALID_PATCHABILITY:
            raise ValueError(f"invalid patchability_class {self.patchability_class!r}")
        self.detection_rule.validate()
        if self.patchability_class == "detect_only_logic" and self.virtual_patch is not None:
            raise ValueError("detect_only_logic findings must never carry a virtual_patch")
        if self.patchability_class != "detect_only_logic" and self.virtual_patch is None:
            raise ValueError(f"{self.patchability_class} requires a virtual_patch")
        if self.virtual_patch is not None:
            self.virtual_patch.validate()

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "defense_id": self.defense_id,
            "revision": self.revision,
            "finding_id": self.finding_id,
            "proof_digest": self.proof_digest,
            "target_id": self.target_id,
            "patchability_class": self.patchability_class,
            "detection_rule": asdict(self.detection_rule),
            "virtual_patch": asdict(self.virtual_patch) if self.virtual_patch else None,
            "rationale": self.rationale,
            "bypass_resistance_notes": list(self.bypass_resistance_notes),
            "synthesizer_mode": self.synthesizer_mode,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class BypassRoundResult:
    round: int
    variants_tested: int
    blocked_count: int
    bypassed: bool
    bypass_variants: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    worker_attempt_id: str = ""
    notes: str = ""


@dataclass(frozen=True)
class VerificationReceipt:
    """drost.loop.verification-receipt.v1 — immutable proof of safety + efficacy."""

    loop_run_id: str
    finding_id: str
    proof_digest: str
    defense_id: str
    defense_revision: int
    target_id: str
    adapter_kind: str
    patchability_class: str
    final_state: str  # enforced | simulated_only | detect_only | rejected_impact | rejected_unpatchable
    detection_rule_id: str
    action_id: str
    incident_id: str
    benign_controls_tested: int
    benign_controls_passed: int
    exploit_replays_blocked: int
    impact_preview_id: str
    protected_violations: int
    bypass_rounds: tuple[BypassRoundResult, ...] = field(default_factory=tuple)
    synthesizer_session_id: str = ""
    synthesizer_model_calls: int = 0
    notes: str = ""
    completed_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_VERIFICATION_RECEIPT

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "loop_run_id": self.loop_run_id,
            "finding_id": self.finding_id,
            "proof_digest": self.proof_digest,
            "defense_id": self.defense_id,
            "defense_revision": self.defense_revision,
            "target_id": self.target_id,
            "adapter_kind": self.adapter_kind,
            "patchability_class": self.patchability_class,
            "final_state": self.final_state,
            "detection_rule_id": self.detection_rule_id,
            "action_id": self.action_id,
            "incident_id": self.incident_id,
            "benign_controls_tested": self.benign_controls_tested,
            "benign_controls_passed": self.benign_controls_passed,
            "exploit_replays_blocked": self.exploit_replays_blocked,
            "impact_preview_id": self.impact_preview_id,
            "protected_violations": self.protected_violations,
            "bypass_rounds": [asdict(r) for r in self.bypass_rounds],
            "synthesizer_session_id": self.synthesizer_session_id,
            "synthesizer_model_calls": self.synthesizer_model_calls,
            "notes": self.notes,
            "completed_at": self.completed_at,
        }

    def digest(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))
