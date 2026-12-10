"""Deterministic Multi-Finding Coordinator & Sentry Applier for Drost Loop.

Responsibilities (strictly model-free & policy-enforcing):
1. Spawns one isolated, persistent Tess Core Synthesizer session per finding
   (`asyncio.Semaphore(max_concurrent_findings)`).
2. Enforces mechanical safety invariants outside the model: target ID, grant ID,
   protected-route violation refusal, serialized `Preview` -> `Simulate` ->
   `Benign Regression Check` -> `Enforce` transitions on Sentry Platform.
3. Dispatches live encrypted Adversarial Bypass Re-Attacks over the mTLS channel
   (`AdversarialLoopClient.run_bypass_verification`) and, if bypassed, wakes
   ONLY that finding's persistent Tess Core session for Round 2/3 hardening.
4. Emits an immutable, SHA-256-digested `VerificationReceipt` per finding.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import AGENT_NAME, __version__
from .adversarial_client import AdversarialLoopClient
from .contracts import (
    BypassRoundResult,
    BypassVerdict,
    DefenseSpec,
    ExploitProof,
    FindingsBundle,
    HTTPExchange,
    VerificationReceipt,
)
from .http_probe import replay_exchange
from .sentry_client import SentryClient
from .synthesizer import SynthesizerEngine

log = logging.getLogger("drost_loop.applier")

BypassVerifierFn = Callable[[ExploitProof, int, DefenseSpec], Any]


@dataclass(frozen=True)
class ApplierConfig:
    grant_id: str
    grant_revision: int
    gateway_url: str
    desired_mode: str = "enforce"
    duration_seconds: int = 3600
    max_rounds: int = 3
    max_concurrent_findings: int = 1
    policy_sync_wait_seconds: float = 1.0
    incident_wait_seconds: float = 5.0
    verify_live_before_patch: bool = True
    verify_tls: bool = True
    host_header_override: str | None = None
    bypass_max_duration_seconds: int = 1800


class LoopApplier:
    def __init__(
        self,
        *,
        sentry: SentryClient,
        synthesizer: SynthesizerEngine,
        cfg: ApplierConfig,
        adversarial_client: AdversarialLoopClient | None = None,
        custom_bypass_verifier: BypassVerifierFn | None = None,
        receipts_dir: Path | None = None,
    ) -> None:
        self.sentry = sentry
        self.synthesizer = synthesizer
        self.cfg = cfg
        self.adversarial = adversarial_client
        self.custom_bypass_verifier = custom_bypass_verifier
        self.receipts_dir = receipts_dir
        self._apply_lock = asyncio.Lock()

    async def process_findings_bundle(self, bundle: FindingsBundle) -> list[VerificationReceipt]:
        sem = asyncio.Semaphore(max(1, self.cfg.max_concurrent_findings))

        async def _guarded(proof: ExploitProof) -> VerificationReceipt:
            async with sem:
                try:
                    receipt = await self.process_finding(proof)
                except Exception as err:  # noqa: BLE001
                    log.exception("Finding %s failed synthesis/apply; isolating fault", proof.finding_id)
                    receipt = VerificationReceipt(
                        loop_run_id=f"lr_{uuid.uuid4().hex[:16]}",
                        finding_id=proof.finding_id,
                        proof_digest=proof.digest(),
                        defense_id="",
                        defense_revision=0,
                        target_id=proof.target_id,
                        adapter_kind="drost_sentry",
                        patchability_class="unknown",
                        final_state="aborted",
                        detection_rule_id="",
                        action_id="",
                        incident_id="",
                        benign_controls_tested=len(proof.benign_controls),
                        benign_controls_passed=0,
                        exploit_replays_blocked=0,
                        impact_preview_id="",
                        protected_violations=0,
                        notes=f"aborted: {err}",
                    )
                if self.receipts_dir is not None:
                    self.receipts_dir.mkdir(parents=True, exist_ok=True)
                    import json

                    out_path = self.receipts_dir / f"{proof.finding_id}-{receipt.loop_run_id}.json"
                    out_path.write_text(json.dumps(receipt.to_dict(), indent=2), encoding="utf-8")
                return receipt

        tasks = [asyncio.create_task(_guarded(f)) for f in bundle.findings]
        return list(await asyncio.gather(*tasks))

    async def process_finding(self, proof: ExploitProof) -> VerificationReceipt:
        proof.validate()
        loop_run_id = f"lr_{uuid.uuid4().hex[:16]}"
        target_url = (self.cfg.gateway_url or proof.base_url).rstrip("/")
        proof_digest = proof.digest()

        # 0. Optional live pre-patch confirmation
        if self.cfg.verify_live_before_patch:
            pre = await asyncio.to_thread(
                replay_exchange,
                target_url,
                proof.exploit_sequence[0],
                verify_tls=self.cfg.verify_tls,
                host_header_override=self.cfg.host_header_override,
            )
            if pre.blocked_by_sentry:
                log.info("%s is already blocked by Sentry before synthesis", proof.finding_id)

        # 1. Round 1 Synthesis in dedicated persistent Tess Core session
        spec, sess_id, model_calls = await self.synthesizer.synthesize_for_finding(
            proof, revision=1
        )

        # 2. Serialized installation of custom finding-linked detection rule
        async with self._apply_lock:
            det_rule = await asyncio.to_thread(
                self._install_detection_rule, spec, proof, loop_run_id
            )
        rule_id = str(det_rule["rule_id"])
        await asyncio.sleep(self.cfg.policy_sync_wait_seconds)

        # 3. Class C (detect_only_logic): verify detection incident + benign safety, zero blocking action!
        if spec.patchability_class == "detect_only_logic" or spec.virtual_patch is None:
            await asyncio.to_thread(
                replay_exchange,
                target_url,
                proof.exploit_sequence[0],
                verify_tls=self.cfg.verify_tls,
                host_header_override=self.cfg.host_header_override,
            )
            incident_id = await self._wait_for_custom_incident(
                proof.target_id, spec.detection_rule.rule_name
            )
            benign_passed = await self._run_benign_controls(target_url, proof.benign_controls)
            return VerificationReceipt(
                loop_run_id=loop_run_id,
                finding_id=proof.finding_id,
                proof_digest=proof_digest,
                defense_id=spec.defense_id,
                defense_revision=spec.revision,
                target_id=proof.target_id,
                adapter_kind="sentry",
                patchability_class=spec.patchability_class,
                final_state="detect_only",
                detection_rule_id=rule_id,
                action_id="",
                incident_id=incident_id,
                benign_controls_tested=len(proof.benign_controls),
                benign_controls_passed=benign_passed,
                exploit_replays_blocked=0,
                impact_preview_id="",
                protected_violations=0,
                synthesizer_session_id=sess_id,
                synthesizer_model_calls=model_calls,
                notes=spec.rationale,
            )

        # 4. Class A / B bounded Red-vs-Blue Hardening Loop
        bypass_history: list[BypassRoundResult] = []
        active_action_id = ""
        last_preview_id = ""
        incident_id = ""
        last_verdict: BypassVerdict | None = None

        for round_num in range(1, self.cfg.max_rounds + 1):
            if round_num > 1:
                assert last_verdict is not None
                spec, sess_id, model_calls = await self.synthesizer.synthesize_for_finding(
                    proof,
                    revision=round_num,
                    bypass_verdict=last_verdict,
                )
                async with self._apply_lock:
                    if active_action_id:
                        await asyncio.to_thread(
                            self.sentry.revoke_action,
                            active_action_id,
                            f"superseded by hardened defense revision {round_num}",
                        )
                        active_action_id = ""
                    await asyncio.to_thread(
                        self.sentry.revoke_detection_rule,
                        rule_id,
                        f"superseded by hardened defense revision {round_num}",
                    )
                    det_rule = await asyncio.to_thread(
                        self._install_detection_rule, spec, proof, loop_run_id
                    )
                    rule_id = str(det_rule["rule_id"])

            assert spec.virtual_patch is not None

            # Serialized Preview -> Simulate -> Benign Regression Check -> Enforce
            async with self._apply_lock:
                preview = await asyncio.to_thread(
                    self.sentry.preview_action,
                    {
                        "type": "gateway.request_deny",
                        "target": proof.target_id,
                        "deny": spec.virtual_patch.predicate,
                    },
                )
                last_preview_id = str(preview["preview_id"])
                prot_violations = len(preview.get("protected_violations") or [])
                benign_matched = len((preview.get("labeled") or {}).get("benign_matched") or [])
                if prot_violations > 0 or benign_matched > 0:
                    return VerificationReceipt(
                        loop_run_id=loop_run_id,
                        finding_id=proof.finding_id,
                        proof_digest=proof_digest,
                        defense_id=spec.defense_id,
                        defense_revision=spec.revision,
                        target_id=proof.target_id,
                        adapter_kind="sentry",
                        patchability_class=spec.patchability_class,
                        final_state="rejected_impact",
                        detection_rule_id=rule_id,
                        action_id=active_action_id,
                        incident_id=incident_id,
                        benign_controls_tested=len(proof.benign_controls),
                        benign_controls_passed=0,
                        exploit_replays_blocked=0,
                        impact_preview_id=last_preview_id,
                        protected_violations=prot_violations,
                        bypass_rounds=tuple(bypass_history),
                        synthesizer_session_id=sess_id,
                        synthesizer_model_calls=model_calls,
                        notes=f"Rejected by Sentry Impact Preview: protected_violations={prot_violations}, benign_matched={benign_matched}",
                    )

                # Step A: Simulate mode soak + benign regression test
                sim_act = await asyncio.to_thread(
                    self._create_action,
                    spec=spec,
                    proof=proof,
                    loop_run_id=loop_run_id,
                    preview_id=last_preview_id,
                    mode="simulate",
                    suffix=f"r{round_num}-sim",
                )
                sim_action_id = str(sim_act["action_id"])
                await self._wait_action_applied(sim_action_id)
                await asyncio.sleep(self.cfg.policy_sync_wait_seconds)

                benign_sim_passed = await self._run_benign_controls(
                    target_url, proof.benign_controls
                )
                if benign_sim_passed != len(proof.benign_controls):
                    await asyncio.to_thread(
                        self.sentry.revoke_action,
                        sim_action_id,
                        "benign control failed during simulate soak",
                    )
                    return VerificationReceipt(
                        loop_run_id=loop_run_id,
                        finding_id=proof.finding_id,
                        proof_digest=proof_digest,
                        defense_id=spec.defense_id,
                        defense_revision=spec.revision,
                        target_id=proof.target_id,
                        adapter_kind="sentry",
                        patchability_class=spec.patchability_class,
                        final_state="rejected_impact",
                        detection_rule_id=rule_id,
                        action_id="",
                        incident_id=incident_id,
                        benign_controls_tested=len(proof.benign_controls),
                        benign_controls_passed=benign_sim_passed,
                        exploit_replays_blocked=0,
                        impact_preview_id=last_preview_id,
                        protected_violations=0,
                        bypass_rounds=tuple(bypass_history),
                        synthesizer_session_id=sess_id,
                        synthesizer_model_calls=model_calls,
                        notes="Benign control failed during simulate soak; aborted promotion.",
                    )

                if self.cfg.desired_mode == "simulate":
                    return VerificationReceipt(
                        loop_run_id=loop_run_id,
                        finding_id=proof.finding_id,
                        proof_digest=proof_digest,
                        defense_id=spec.defense_id,
                        defense_revision=spec.revision,
                        target_id=proof.target_id,
                        adapter_kind="sentry",
                        patchability_class=spec.patchability_class,
                        final_state="simulated_only",
                        detection_rule_id=rule_id,
                        action_id=sim_action_id,
                        incident_id=incident_id,
                        benign_controls_tested=len(proof.benign_controls),
                        benign_controls_passed=benign_sim_passed,
                        exploit_replays_blocked=0,
                        impact_preview_id=last_preview_id,
                        protected_violations=0,
                        bypass_rounds=tuple(bypass_history),
                        synthesizer_session_id=sess_id,
                        synthesizer_model_calls=model_calls,
                        notes="Desired mode is simulate; verified 0 benign breakage.",
                    )

                # Step B: Promote to Enforce (403)
                await asyncio.to_thread(
                    self.sentry.revoke_action,
                    sim_action_id,
                    f"promoting round {round_num} to enforce",
                )
                enf_preview = await asyncio.to_thread(
                    self.sentry.preview_action,
                    {
                        "type": "gateway.request_deny",
                        "target": proof.target_id,
                        "deny": spec.virtual_patch.predicate,
                    },
                )
                last_preview_id = str(enf_preview["preview_id"])
                enf_act = await asyncio.to_thread(
                    self._create_action,
                    spec=spec,
                    proof=proof,
                    loop_run_id=loop_run_id,
                    preview_id=last_preview_id,
                    mode="enforce",
                    suffix=f"r{round_num}-enf",
                )
                active_action_id = str(enf_act["action_id"])
                await self._wait_action_applied(active_action_id)
                await asyncio.sleep(self.cfg.policy_sync_wait_seconds)

            # Verify direct exploit replay is blocked 403 AND benign controls still pass!
            direct_check = await asyncio.to_thread(
                replay_exchange,
                target_url,
                proof.exploit_sequence[0],
                verify_tls=self.cfg.verify_tls,
                host_header_override=self.cfg.host_header_override,
            )
            exploit_blocked = 1 if (direct_check.blocked_by_sentry or not direct_check.vulnerable_signal_matched) else 0
            if not incident_id:
                incident_id = await self._wait_for_custom_incident(
                    proof.target_id, spec.detection_rule.rule_name
                )

            benign_enf_passed = await self._run_benign_controls(
                target_url, proof.benign_controls
            )
            if benign_enf_passed != len(proof.benign_controls):
                async with self._apply_lock:
                    await asyncio.to_thread(
                        self.sentry.revoke_action,
                        active_action_id,
                        "emergency rollback: benign control failed under enforcement",
                    )
                return VerificationReceipt(
                    loop_run_id=loop_run_id,
                    finding_id=proof.finding_id,
                    proof_digest=proof_digest,
                    defense_id=spec.defense_id,
                    defense_revision=spec.revision,
                    target_id=proof.target_id,
                    adapter_kind="sentry",
                    patchability_class=spec.patchability_class,
                    final_state="rejected_impact",
                    detection_rule_id=rule_id,
                    action_id="",
                    incident_id=incident_id,
                    benign_controls_tested=len(proof.benign_controls),
                    benign_controls_passed=benign_enf_passed,
                    exploit_replays_blocked=exploit_blocked,
                    impact_preview_id=last_preview_id,
                    protected_violations=0,
                    bypass_rounds=tuple(bypass_history),
                    synthesizer_session_id=sess_id,
                    synthesizer_model_calls=model_calls,
                    notes="Emergency rollback triggered because a benign control failed under enforce.",
                )

            # Step C: Dispatch Adversarial Bypass Re-Attack over encrypted 2-VPS channel!
            verdict = await self._run_adversarial_bypass_round(proof, round_num, spec)
            last_verdict = verdict
            bypassed = verdict.verdict == "shield_bypassed"
            bypass_history.append(
                BypassRoundResult(
                    round=round_num,
                    variants_tested=verdict.variants_tested_count,
                    blocked_count=len(verdict.blocked_examples)
                    if verdict.blocked_examples
                    else (0 if bypassed else verdict.variants_tested_count),
                    bypassed=bypassed,
                    bypass_variants=tuple(x.to_dict() for x in verdict.winning_bypass_sequence),
                    worker_attempt_id=verdict.attempt_id,
                    notes=verdict.bypass_technique_summary,
                )
            )

            if not bypassed:
                return VerificationReceipt(
                    loop_run_id=loop_run_id,
                    finding_id=proof.finding_id,
                    proof_digest=proof_digest,
                    defense_id=spec.defense_id,
                    defense_revision=spec.revision,
                    target_id=proof.target_id,
                    adapter_kind="sentry",
                    patchability_class=spec.patchability_class,
                    final_state="enforced",
                    detection_rule_id=rule_id,
                    action_id=active_action_id,
                    incident_id=incident_id,
                    benign_controls_tested=len(proof.benign_controls),
                    benign_controls_passed=benign_enf_passed,
                    exploit_replays_blocked=exploit_blocked + max(0, verdict.variants_tested_count),
                    impact_preview_id=last_preview_id,
                    protected_violations=0,
                    bypass_rounds=tuple(bypass_history),
                    synthesizer_session_id=sess_id,
                    synthesizer_model_calls=model_calls,
                    notes=f"Verified enforced shield held against Drost Adversarial in round {round_num}: {verdict.bypass_technique_summary}",
                )

            log.warning(
                "%s bypassed in round %d (%s); waking persistent Synthesizer session %s for hardening!",
                proof.finding_id,
                round_num,
                verdict.bypass_technique_summary[:180],
                sess_id,
            )

        # Exhausted max_rounds and still bypassed -> revoke partial block, keep detection rule!
        if active_action_id:
            async with self._apply_lock:
                await asyncio.to_thread(
                    self.sentry.revoke_action,
                    active_action_id,
                    f"bypassed after {self.cfg.max_rounds} rounds; falling back to custom detection rule",
                )
        return VerificationReceipt(
            loop_run_id=loop_run_id,
            finding_id=proof.finding_id,
            proof_digest=proof_digest,
            defense_id=spec.defense_id,
            defense_revision=spec.revision,
            target_id=proof.target_id,
            adapter_kind="sentry",
            patchability_class=spec.patchability_class,
            final_state="detect_only",
            detection_rule_id=rule_id,
            action_id="",
            incident_id=incident_id,
            benign_controls_tested=len(proof.benign_controls),
            benign_controls_passed=len(proof.benign_controls),
            exploit_replays_blocked=0,
            impact_preview_id=last_preview_id,
            protected_violations=0,
            bypass_rounds=tuple(bypass_history),
            synthesizer_session_id=sess_id,
            synthesizer_model_calls=model_calls,
            notes=f"Exhausted {self.cfg.max_rounds} hardening rounds; custom detector retained while virtual patch revoked.",
        )

    async def _run_adversarial_bypass_round(
        self,
        proof: ExploitProof,
        round_num: int,
        spec: DefenseSpec,
    ) -> BypassVerdict:
        if self.custom_bypass_verifier is not None:
            res = self.custom_bypass_verifier(proof, round_num, spec)
            return await res if asyncio.iscoroutine(res) else res

        if self.adversarial is not None:
            summary = (
                f"Defense revision {spec.revision} ({spec.patchability_class}): "
                f"rule={spec.detection_rule.rule_name}; rationale={spec.rationale[:400]}"
            )
            return await asyncio.to_thread(
                self.adversarial.run_bypass_verification,
                finding=proof,
                round_num=round_num,
                defense_summary=summary,
                max_duration_seconds=self.cfg.bypass_max_duration_seconds,
            )

        # Fallback only if neither remote adversarial client nor test verifier was configured:
        out = await asyncio.to_thread(
            replay_exchange,
            (self.cfg.gateway_url or proof.base_url).rstrip("/"),
            proof.exploit_sequence[0],
            verify_tls=self.cfg.verify_tls,
            host_header_override=self.cfg.host_header_override,
        )
        held = out.blocked_by_sentry or not out.vulnerable_signal_matched
        return BypassVerdict(
            finding_id=proof.finding_id,
            round=round_num,
            engagement_id="local-replay",
            attempt_id=f"replay-r{round_num}",
            target_id=proof.target_id,
            base_url=proof.base_url,
            evaluated_at="",
            verdict="shield_held" if held else "shield_bypassed",
            variants_tested_count=1,
            blocked_examples=(proof.exploit_sequence[0],) if held else (),
            winning_bypass_sequence=() if held else (proof.exploit_sequence[0],),
            bypass_technique_summary="Direct exploit replay check.",
        )

    def _install_detection_rule(
        self, spec: DefenseSpec, proof: ExploitProof, loop_run_id: str
    ) -> dict[str, Any]:
        return self.sentry.create_detection_rule(
            {
                "format": "drost.sentry.detection-rule-request.v1",
                "target": proof.target_id,
                "grant_id": self.cfg.grant_id,
                "grant_revision": self.cfg.grant_revision,
                "rule_name": spec.detection_rule.rule_name,
                "external_finding_id": proof.finding_id,
                "proof_digest": proof.digest(),
                "severity": spec.detection_rule.severity,
                "class": spec.detection_rule.detection_class,
                "predicate": spec.detection_rule.predicate,
                "reason": spec.detection_rule.reason[:1024],
                "idempotency_key": f"{loop_run_id}-dr-r{spec.revision}",
                "agent_name": AGENT_NAME,
                "agent_version": __version__,
            }
        )

    def _create_action(
        self,
        *,
        spec: DefenseSpec,
        proof: ExploitProof,
        loop_run_id: str,
        preview_id: str,
        mode: str,
        suffix: str,
    ) -> dict[str, Any]:
        assert spec.virtual_patch is not None
        return self.sentry.create_action(
            {
                "format": "drost.sentry.action-request.v2",
                "type": "gateway.request_deny",
                "target": proof.target_id,
                "mode": mode,
                "duration_seconds": spec.virtual_patch.duration_seconds,
                "grant_id": self.cfg.grant_id,
                "grant_revision": self.cfg.grant_revision,
                "preview_id": preview_id,
                "citations": {
                    "external_finding_id": proof.finding_id,
                    "proof_digest": proof.digest(),
                },
                "reason": spec.virtual_patch.reason[:1024],
                "idempotency_key": f"{loop_run_id}-act-{suffix}",
                "deny": spec.virtual_patch.predicate,
                "agent_name": AGENT_NAME,
                "agent_version": __version__,
                "external_finding_id": proof.finding_id,
                "loop_run_id": loop_run_id,
            }
        )

    async def _wait_action_applied(self, action_id: str, timeout: float = 8.0) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            act = await asyncio.to_thread(self.sentry.get_action, action_id)
            if act.get("state") in {"applied", "verified"}:
                return
            await asyncio.sleep(0.15)

    async def _wait_for_custom_incident(self, target: str, rule_name: str) -> str:
        want = f"custom.{rule_name}"
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.cfg.incident_wait_seconds
        while loop.time() < deadline:
            incs = await asyncio.to_thread(self.sentry.incidents, target, limit=20)
            for inc in incs[:8]:
                inc_id = str(inc.get("incident_id") or "")
                sigs = inc.get("signals")
                if sigs is None and inc_id:
                    detail = await asyncio.to_thread(self.sentry.incident, inc_id)
                    sigs = detail.get("signals") or []
                for sig in sigs or []:
                    if sig.get("rule_id") == want:
                        return inc_id
            await asyncio.sleep(0.25)
        return ""

    async def _run_benign_controls(
        self, target_url: str, controls: tuple[HTTPExchange, ...]
    ) -> int:
        passed = 0
        for bx in controls:
            out = await asyncio.to_thread(
                replay_exchange,
                target_url,
                bx,
                verify_tls=self.cfg.verify_tls,
                host_header_override=self.cfg.host_header_override,
            )
            if out.blocked_by_sentry:
                continue
            has_parameterized_auth = any(
                "<PARAMETERIZED_" in str(v) for v in (bx.headers or {}).values()
            )
            if has_parameterized_auth:
                if not (200 <= out.status < 500):
                    continue
            elif bx.expected_status is not None and out.status != bx.expected_status:
                continue
            elif bx.expected_status is None and not (200 <= out.status < 500):
                continue
            passed += 1
        return passed
