"""Encrypted Two-VPS Client for Drost Adversarial Loop Server.

Communicates over HTTPS/mTLS with Ed25519-signed, X25519+ChaCha20-Poly1305
sealed envelopes (`drost.loop.sealed-envelope.v1`) so exploit proofs and bypass
verdicts never traverse the network in plaintext and spoofed findings cannot
be injected into the customer's Synthesizer.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .contracts import BypassVerdict, ExploitProof, FindingsBundle
from .envelope import (
    LoopPrivateIdentity,
    LoopPublicIdentity,
    open_loop_envelope,
    seal_loop_envelope,
)

PAYLOAD_JOB_REQUEST = "drost.loop.job-request.v1"
PAYLOAD_JOB_ACCEPTED = "drost.loop.job-accepted.v1"
PAYLOAD_JOB_STATUS_REQUEST = "drost.loop.job-status-request.v1"
PAYLOAD_JOB_STATUS_RESPONSE = "drost.loop.job-status-response.v1"

# Adversarial server allows up to 2 x 1620s (3240s) for containerized bundle/verdict extraction.
EXTRACTION_WAIT_HEADROOM_SECONDS = 3400.0


def verdict_wait_seconds(max_duration_seconds: int) -> float:
    """The longest Loop waits for a verdict on one finding: the attack's own time, and the time
    the controller may take to extract the verdict from it."""
    return (max_duration_seconds + EXTRACTION_WAIT_HEADROOM_SECONDS) if max_duration_seconds > 0 else 7200.0


class AdversarialLoopError(Exception):
    pass


class AdversarialLoopClient:
    def __init__(
        self,
        base_url: str,
        *,
        customer_identity: LoopPrivateIdentity,
        adversarial_public: LoopPublicIdentity,
        ca_cert_file: str | Path | None = None,
        client_cert_file: str | Path | None = None,
        client_key_file: str | Path | None = None,
        timeout: float = 60.0,
        poll_interval: float = 4.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.customer_identity = customer_identity
        self.adversarial_public = adversarial_public
        self.timeout = timeout
        self.poll_interval = poll_interval

        handlers: list[Any] = [urllib.request.ProxyHandler({})]
        if self.base_url.startswith("https://"):
            ctx = ssl.create_default_context(
                cafile=str(ca_cert_file) if ca_cert_file else None
            )
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            if client_cert_file and client_key_file:
                ctx.load_cert_chain(certfile=str(client_cert_file), keyfile=str(client_key_file))
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)

    def health(self) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}/v1/loop/health",
            method="GET",
            headers={"Accept": "application/json"},
        )
        with self._opener.open(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("adversarial_key_id") != self.adversarial_public.key_id:
            raise AdversarialLoopError(
                f"Adversarial server key_id {data.get('adversarial_key_id')!r} != expected {self.adversarial_public.key_id!r}"
            )
        return data

    def _sealed_post(self, path: str, payload_type: str, body: dict[str, Any], expected_reply_type: str) -> dict[str, Any]:
        sealed = seal_loop_envelope(
            payload_type=payload_type,
            body=body,
            sender=self.customer_identity,
            recipient=self.adversarial_public,
        )
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(sealed).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw_reply = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")[:400] if err.fp else ""
            raise AdversarialLoopError(f"HTTP {err.code} on {path}: {detail}") from None
        except Exception as exc:  # noqa: BLE001
            raise AdversarialLoopError(f"Transport error on {path}: {exc}") from None

        opened = open_loop_envelope(
            envelope=raw_reply,
            recipient=self.customer_identity,
            expected_sender=self.adversarial_public,
            expected_payload_type=expected_reply_type,
        )
        return opened["body"]

    def _submit_and_wait(
        self,
        job_body: dict[str, Any],
        *,
        poll_interval: float = 3.0,
        max_wait_seconds: float = 1200.0,
    ) -> dict[str, Any]:
        accepted = self._sealed_post(
            "/v1/loop/jobs",
            PAYLOAD_JOB_REQUEST,
            job_body,
            PAYLOAD_JOB_ACCEPTED,
        )
        job_id = str(accepted["job_id"])
        deadline = time.monotonic() + max_wait_seconds
        transient_poll_failures = 0
        while time.monotonic() < deadline:
            try:
                status_rec = self._sealed_post(
                    "/v1/loop/jobs/status",
                    PAYLOAD_JOB_STATUS_REQUEST,
                    {"job_id": job_id},
                    PAYLOAD_JOB_STATUS_RESPONSE,
                )
                transient_poll_failures = 0
            except AdversarialLoopError as err:
                transient_poll_failures += 1
                if not str(err).startswith("Transport error ") or transient_poll_failures > 3:
                    raise
                time.sleep(poll_interval)
                continue
            st = status_rec.get("status")
            if st == "completed":
                return status_rec
            if st == "failed":
                raise AdversarialLoopError(
                    f"Adversarial job {job_id} failed: {status_rec.get('error')}"
                )
            time.sleep(poll_interval)
        raise AdversarialLoopError(f"Adversarial job {job_id} timed out after {max_wait_seconds}s")

    def run_discovery(
        self,
        *,
        target_id: str,
        target_url: str,
        scope_notes: str | None = None,
        max_duration_seconds: int = 0,
        no_taste_checkpoints: bool = False,
        no_skill_checkpoints: bool = True,
        poll_interval: float = 5.0,
    ) -> FindingsBundle:
        body: dict[str, Any] = {
            "action": "run_discovery",
            "target_id": target_id,
            "target_url": target_url,
            "max_duration_seconds": max_duration_seconds,
            "no_taste_checkpoints": no_taste_checkpoints,
            "no_skill_checkpoints": no_skill_checkpoints,
        }
        if scope_notes:
            body["scope_notes"] = scope_notes
        wait_cap = (
            (max_duration_seconds + EXTRACTION_WAIT_HEADROOM_SECONDS)
            if max_duration_seconds > 0
            else 14400.0
        )
        rec = self._submit_and_wait(
            body,
            poll_interval=poll_interval,
            max_wait_seconds=wait_cap,
        )
        return FindingsBundle.from_dict(rec["findings_bundle"])

    def extract_existing_attempt(
        self,
        *,
        attempt_dir: str,
        target_id: str,
        poll_interval: float = 2.0,
        max_wait_seconds: float = EXTRACTION_WAIT_HEADROOM_SECONDS,
    ) -> FindingsBundle:
        rec = self._submit_and_wait(
            {
                "action": "extract_existing_attempt",
                "attempt_dir": attempt_dir,
                "target_id": target_id,
            },
            poll_interval=poll_interval,
            max_wait_seconds=max_wait_seconds,
        )
        return FindingsBundle.from_dict(rec["findings_bundle"])

    def run_bypass_verification(
        self,
        *,
        finding: ExploitProof,
        round_num: int,
        defense_summary: str,
        max_duration_seconds: int = 1800,
        poll_interval: float | None = None,
    ) -> BypassVerdict:
        wait_cap = verdict_wait_seconds(max_duration_seconds)
        rec = self._submit_and_wait(
            {
                "action": "run_bypass_verification",
                "finding": finding.to_dict(),
                "round": round_num,
                "defense_summary": defense_summary,
                "max_duration_seconds": max_duration_seconds,
            },
            poll_interval=self.poll_interval if poll_interval is None else poll_interval,
            max_wait_seconds=wait_cap,
        )
        return BypassVerdict.from_dict(rec["bypass_verdict"])

    def run_round_bypass_verification(
        self,
        *,
        findings: Sequence[ExploitProof],
        round_num: int,
        defense_summaries: Mapping[str, str] | None = None,
        max_duration_seconds: int = 1800,
        poll_interval: float | None = None,
    ) -> dict[str, BypassVerdict]:
        """Ask the red team to attack every finding of a round in one target-wide job."""
        items = tuple(findings)
        if not items:
            return {}
        wait_cap = verdict_wait_seconds(max_duration_seconds)
        body: dict[str, Any] = {
            "action": "run_bypass_verification",
            "findings": [f.to_dict() for f in items],
            "round": round_num,
            "max_duration_seconds": max_duration_seconds,
        }
        if defense_summaries:
            summaries = {str(k): str(v) for k, v in defense_summaries.items() if v}
            if summaries:
                body["defense_summaries"] = summaries
        rec = self._submit_and_wait(
            body,
            poll_interval=self.poll_interval if poll_interval is None else poll_interval,
            max_wait_seconds=wait_cap,
        )
        raw_list = rec.get("bypass_verdicts")
        if not isinstance(raw_list, list):
            raise AdversarialLoopError(
                "Completed round run_bypass_verification response lacked bypass_verdicts list"
            )
        asked = {f.finding_id for f in items}
        out: dict[str, BypassVerdict] = {}
        for raw in raw_list:
            verdict = BypassVerdict.from_dict(raw)
            if verdict.finding_id not in asked:
                raise AdversarialLoopError(
                    f"Red team returned a verdict on unexpected finding {verdict.finding_id!r}"
                )
            if verdict.finding_id in out:
                raise AdversarialLoopError(
                    f"Red team returned duplicate verdicts on finding {verdict.finding_id!r}"
                )
            out[verdict.finding_id] = verdict
        return out
