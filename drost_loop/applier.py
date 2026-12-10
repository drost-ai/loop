"""The engagement, end to end: synthesize, install, validate, revise, and say how each finding stands.

Nothing here is a model. `LoopApplier` takes one findings bundle through:

1. Synthesis. The Synthesizer team returns the defences Loop's own check passed.
2. Installation, one defence at a time. A detection rule; then, for a defence with a virtual
   patch, Sentry's impact preview, the patch in simulate mode (Sentry admits it and the gateway
   takes it, with no effect on traffic), and its promotion to enforce. Promotion and every later
   replacement go through Sentry's `renews`, which puts the next revision of the same policy in
   place in one step: there is no moment in which the old patch is gone and the new one is not
   there.
3. A check on the wire. Every request of the bundle that Sentry's matcher says the patch matches
   is replayed through the gateway and must be denied by this patch's own policy, at its current
   revision: the gateway names the policy in its answer. Every benign control is replayed too,
   and one that this policy now denies, and nothing denied before, takes the patch off.
4. Validation. Drost Adversarial attacks every finding that has an enforced patch and returns a
   verdict for each.
5. Revision. Where a finding was bypassed, the team revises its defence, the revised defence
   replaces the installed one, and the findings it covers are validated again. Defences whose
   findings all held are not touched.
6. A receipt for each finding, which says only what was observed.

A finding is `enforced_verified` when its patch is enforced, its own exploit was denied at the
gateway by that patch's policy, Sentry's own probes did not contradict it, and Drost Adversarial
returned `shield_held`. A validation that reached no verdict, or a replay that got no answer,
leaves it `enforced_unverified`. A finding Drost Adversarial
still gets past after the last round is `enforced_bypassed`: its patch stays in force, because
it still stops what it stops and may cover findings that held, and the receipt says it is partial.
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import AGENT_NAME, __version__
from .adversarial_client import AdversarialLoopClient
from .checkpoint import InstalledSnapshot, RunCheckpoint
from .contracts import (
    STATE_ABORTED,
    STATE_DETECT_ONLY,
    STATE_ENFORCED_BYPASSED,
    STATE_ENFORCED_UNVERIFIED,
    STATE_ENFORCED_VERIFIED,
    STATE_NOT_ADDRESSED,
    STATE_REJECTED_IMPACT,
    STATE_SIMULATED_ONLY,
    VALIDATION_NOT_RUN,
    BypassVerdict,
    DefenseSpec,
    ExploitProof,
    FindingsBundle,
    FindingValidation,
    HTTPExchange,
    LiveCheck,
    OfflineCheck,
    ValidationReport,
    VerificationReceipt,
    canonical_json,
    sha256_hex,
)
from .http_probe import ReplayOutcome, replay_exchange
from .matcher import DEFAULT_MAX_INSPECT_BYTES
from .sentry_client import SentryClient, SentryError
from .synthesizer import Accepted, EngagementSynthesis, SynthesisResult, SynthesizerEngine
from .team.project import collect_grounding

log = logging.getLogger("drost_loop.applier")

BypassVerifierFn = Callable[[ExploitProof, int, DefenseSpec], Any]

# How a defence stands on Sentry.
ENFORCED, SIMULATED, DETECTING, REJECTED, FAILED = "enforced", "simulated", "detect_only", "rejected_impact", "aborted"


@dataclass(frozen=True)
class ApplierConfig:
    grant_id: str
    grant_revision: int
    gateway_url: str
    desired_mode: str = "enforce"
    max_rounds: int = 3  # validations: the first, and one more after each revision
    max_concurrent_validations: int = 1
    policy_sync_wait_seconds: float = 1.0
    incident_wait_seconds: float = 5.0
    action_apply_wait_seconds: float = 20.0
    # Replay the exploit through the gateway before its defence is installed, to know whether
    # something else already blocks it. The request reaches the application if nothing does.
    verify_live_before_patch: bool = True
    # For a defence that only detects, replay the exploit once so that the rule's incident can be
    # seen. The request reaches the application: nothing blocks it.
    confirm_detection_live: bool = True
    verify_tls: bool = True
    host_header_override: str | None = None
    bypass_max_duration_seconds: int = 1800
    # What to do with a patch Drost Adversarial still gets past after the last round: `keep` it
    # in force and say it is partial, or `revoke` it and fall back to its detection rule.
    on_exhausted_bypass: str = "keep"
    sentry_max_inspect_bytes: int = DEFAULT_MAX_INSPECT_BYTES

    def __post_init__(self) -> None:
        if self.desired_mode not in ("enforce", "simulate"):
            raise ValueError("desired_mode is enforce or simulate")
        if self.on_exhausted_bypass not in ("keep", "revoke"):
            raise ValueError("on_exhausted_bypass is keep or revoke")
        if self.max_rounds < 1:
            raise ValueError("max_rounds is at least 1")


@dataclass
class Installed:
    """One defence as it stands on Sentry."""

    accepted: Accepted
    state: str = ""  # enforced | simulated | detect_only | rejected_impact | aborted
    rule_id: str = ""
    action_id: str = ""  # the action in force now; "" when none is
    mode: str = ""  # the mode of that action
    policy_id: str = ""  # the gateway policy that action installs: a deny names it in its answer
    policy_revision: int = 0
    action_state: str = ""  # the action's state on Sentry, as last seen
    sentry_verification: str = ""  # Sentry's own verification of the action, by its own probes
    preview_id: str = ""
    preview_state: str = ""
    protected_violations: int = 0
    incident_id: str = ""
    live: dict[str, LiveCheck] = field(default_factory=dict)  # by finding
    notes: list[str] = field(default_factory=list)

    @property
    def spec(self) -> DefenseSpec:
        return self.accepted.spec


@dataclass
class Baseline:
    """What the gateway did with the bundle's benign controls before anything was installed."""

    blocked: set[str] = field(default_factory=set)  # controls Sentry already blocked, by label
    unanswered: set[str] = field(default_factory=set)  # controls that got no answer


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
        runs_dir: Path | None = None,
    ) -> None:
        self.sentry = sentry
        self.synthesizer = synthesizer
        self.cfg = cfg
        self.adversarial = adversarial_client
        self.custom_bypass_verifier = custom_bypass_verifier
        self.receipts_dir = receipts_dir
        self.runs_dir = runs_dir if runs_dir is not None else (synthesizer.settings.state_dir / "runs")

    # ------------------------------------------------------------------ checkpointing

    def _snapshot_installed(self, inst: Installed) -> InstalledSnapshot:
        return InstalledSnapshot(
            name=inst.spec.name,
            accepted_text=inst.accepted.text,
            revision=inst.spec.revision,
            state=inst.state,
            rule_id=inst.rule_id,
            action_id=inst.action_id,
            mode=inst.mode,
            policy_id=inst.policy_id,
            policy_revision=inst.policy_revision,
            action_state=inst.action_state,
            sentry_verification=inst.sentry_verification,
            preview_id=inst.preview_id,
            preview_state=inst.preview_state,
            protected_violations=inst.protected_violations,
            incident_id=inst.incident_id,
            live={
                fid: {
                    "exploit_replays": lc.exploit_replays,
                    "exploit_replays_blocked": lc.exploit_replays_blocked,
                    "exploit_replays_blocked_elsewhere": lc.exploit_replays_blocked_elsewhere,
                    "exploit_replay_errors": lc.exploit_replay_errors,
                    "benign_controls": lc.benign_controls,
                    "benign_controls_passed": lc.benign_controls_passed,
                }
                for fid, lc in inst.live.items()
            },
            notes=list(inst.notes),
        )

    def _save_checkpoint(
        self,
        *,
        case_id: str,
        status: str,
        phase: str,
        round_: int,
        synthesis_round: int,
        result: SynthesisResult | None,
        installed: dict[str, Installed],
        validations: dict[str, list[FindingValidation]],
        notes: list[str],
        failure: str = "",
    ) -> None:
        if self.runs_dir is None:
            return
        ckpt = RunCheckpoint(
            run_id=self.run_id,
            case_id=case_id,
            bundle=self.bundle,
            status=status,
            phase=phase,
            round=round_,
            synthesis_round=synthesis_round,
            baseline_blocked=sorted(self.baseline.blocked),
            baseline_unanswered=sorted(self.baseline.unanswered),
            accepted_texts={
                name: {"text": acc.text, "revision": acc.spec.revision}
                for name, acc in (result.defenses.items() if result else {})
            },
            changed=sorted(result.changed) if result else [],
            removed=sorted(result.removed) if result else [],
            unaddressed=dict(result.unaddressed) if result else {},
            uncovered=dict(result.uncovered) if result else {},
            model_calls=result.model_calls if result else 0,
            final_message=result.final_message if result else "",
            report=result.report if result else "",
            installed={name: self._snapshot_installed(inst) for name, inst in installed.items()},
            validations={fid: list(items) for fid, items in validations.items() if items},
            notes=list(notes),
            failure=failure,
        )
        ckpt.save(self.runs_dir)

    async def _reconcile_installed(self, engagement: EngagementSynthesis, snap: InstalledSnapshot) -> Installed | None:
        """Restore an Installed defence from a checkpoint and verify its Sentry action still stands."""
        accepted = await engagement.rebuild_accepted(snap.name, snap.accepted_text, snap.revision)
        inst = Installed(
            accepted=accepted,
            state=snap.state,
            rule_id=snap.rule_id,
            action_id=snap.action_id,
            mode=snap.mode,
            policy_id=snap.policy_id,
            policy_revision=snap.policy_revision,
            action_state=snap.action_state,
            sentry_verification=snap.sentry_verification,
            preview_id=snap.preview_id,
            preview_state=snap.preview_state,
            protected_violations=snap.protected_violations,
            incident_id=snap.incident_id,
            live=snap.live_checks(),
            notes=list(snap.notes),
        )
        if inst.state == FAILED:
            log.warning("resumed defence %s was %s; reinstalling defence", snap.name, inst.state)
            return None
        if inst.action_id:
            try:
                act = await asyncio.to_thread(self.sentry.get_action, inst.action_id)
                st = str(act.get("state") or "")
                inst.action_state = st
                inst.sentry_verification = str((act.get("verification") or {}).get("state") or "")
                if st in {"denied", "failed", "expired", "reverted", "revoked", "revoking", "superseded"}:
                    log.warning("resumed action %s on %s is %s; reinstalling defence", inst.action_id, snap.name, st)
                    return None
            except SentryError as err:
                if err.status == 404:
                    return None
        return inst

    # ------------------------------------------------------------------ the whole engagement

    async def process_findings_bundle(
        self,
        bundle: FindingsBundle | None = None,
        *,
        resume_run_id: str | None = None,
    ) -> list[VerificationReceipt]:
        cfg = self.cfg
        ckpt: RunCheckpoint | None = None
        if resume_run_id:
            if self.runs_dir is None:
                raise RuntimeError("runs_dir is required to resume an interrupted run")
            ckpt = RunCheckpoint.load(self.runs_dir, resume_run_id)
            bundle = ckpt.bundle
            run_id = ckpt.run_id
            log.info("resuming engagement %s (run_id=%s, case=%s, phase=%s, round=%d)",
                     bundle.engagement_id, run_id, ckpt.case_id, ckpt.phase, ckpt.round)
        else:
            if bundle is None:
                raise ValueError("bundle is required unless resume_run_id is given")
            run_id = f"lr_{uuid.uuid4().hex[:16]}"
        bundle.validate()
        self.run_id, self.bundle = run_id, bundle
        self.target_url = (cfg.gateway_url or bundle.base_url).rstrip("/")
        installed: dict[str, Installed] = {}
        validations: dict[str, list[FindingValidation]] = {finding.finding_id: [] for finding in bundle.findings}
        result: SynthesisResult | None = None
        notes: list[str] = list(ckpt.notes) if ckpt else []
        failure = ""
        engagement: EngagementSynthesis | None = None
        round_ = ckpt.round if ckpt else 1
        synth_round = ckpt.synthesis_round if ckpt else 0
        try:
            grounding = await asyncio.to_thread(collect_grounding, self.sentry, bundle.target_id, cfg.grant_id,
                                                matcher_max_inspect_bytes=cfg.sentry_max_inspect_bytes)
            if ckpt is not None:
                own_rule_ids = {s.rule_id for s in ckpt.installed.values() if s.rule_id}
                own_action_ids = {s.action_id for s in ckpt.installed.values() if s.action_id}
                own_rule_names: set[str] = set()
                for raw_txt in [*(m.get("text", "") for m in ckpt.accepted_texts.values()),
                                *(s.accepted_text for s in ckpt.installed.values())]:
                    if not raw_txt:
                        continue
                    try:
                        rn = str(((json.loads(raw_txt).get("detection_rule") or {}).get("rule_name")) or "")
                        if rn:
                            own_rule_names.add(rn)
                    except Exception:  # noqa: BLE001
                        pass
                grounding = grounding.excluding_installed(
                    rule_ids=own_rule_ids,
                    rule_names=own_rule_names,
                    action_ids=own_action_ids,
                )
                self.baseline = Baseline(blocked=set(ckpt.baseline_blocked), unanswered=set(ckpt.baseline_unanswered))
                for fid, items in ckpt.validations.items():
                    if fid in validations:
                        validations[fid] = list(items)
                engagement = await self.synthesizer.open(bundle, grounding, run_id, case_id=ckpt.case_id, reuse_existing=True)
                for items in validations.values():
                    for item in items:
                        if item.verdict == "shield_bypassed" and item.winning_bypass_sequence:
                            known = engagement.team.bypasses.setdefault(item.finding_id, [])
                            if item.winning_bypass_sequence not in known:
                                known.append(item.winning_bypass_sequence)
            else:
                self.baseline = await self._baseline()
                engagement = await self.synthesizer.open(bundle, grounding, run_id)

            if ckpt is not None and synth_round >= 1:
                engagement.round = synth_round
                rebuilt_defs: dict[str, Accepted] = {}
                for name, meta in ckpt.accepted_texts.items():
                    rebuilt_defs[name] = await engagement.rebuild_accepted(name, meta["text"], meta["revision"])
                result = SynthesisResult(
                    round=synth_round,
                    defenses=rebuilt_defs,
                    changed=set(ckpt.changed),
                    removed=set(ckpt.removed),
                    unaddressed=dict(ckpt.unaddressed),
                    uncovered=dict(ckpt.uncovered),
                    notes=[],
                    model_calls=ckpt.model_calls,
                    final_message=ckpt.final_message,
                    report=ckpt.report,
                )
                for name, snap in ckpt.installed.items():
                    if restored_inst := await self._reconcile_installed(engagement, snap):
                        installed[name] = restored_inst
                # Finish installing any Round 1 or pending revision defences that had not yet been installed.
                if synth_round == 1:
                    for name in self._order(result.defenses):
                        if name not in installed:
                            installed[name] = await self._install(result.defenses[name], previous=None)
                            self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=round_,
                                                  synthesis_round=synth_round, result=result, installed=installed,
                                                  validations=validations, notes=notes)
                elif synth_round > round_:
                    for name in self._order({n: result.defenses[n] for n in result.changed if n in result.defenses}):
                        cur_inst = installed.get(name)
                        if cur_inst is None or cur_inst.spec.revision < result.defenses[name].spec.revision:
                            installed[name] = await self._install(result.defenses[name], previous=cur_inst)
                            self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=round_,
                                                  synthesis_round=synth_round, result=result, installed=installed,
                                                  validations=validations, notes=notes)
                    for name in result.removed:
                        if gone := installed.pop(name, None):
                            await self._release(gone, f"removed by the revision that answers validation round {round_}")
                    round_ = synth_round
                engagement.standing({name: inst.accepted for name, inst in installed.items()})
            else:
                self._save_checkpoint(case_id=engagement.case_id, status="running", phase="synthesis", round_=1,
                                      synthesis_round=0, result=None, installed=installed, validations=validations, notes=notes)
                result = await engagement.synthesize()
                synth_round = 1
                notes += result.notes
                log.info("synthesis round 1: %d defence(s) accepted, %d finding(s) left without one", len(result.defenses),
                         len(result.unaddressed) + len(result.uncovered))
                self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=1,
                                      synthesis_round=synth_round, result=result, installed=installed, validations=validations,
                                      notes=notes)
                for name in self._order(result.defenses):
                    installed[name] = await self._install(result.defenses[name], previous=None)
                    self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=1,
                                          synthesis_round=synth_round, result=result, installed=installed,
                                          validations=validations, notes=notes)
                engagement.standing({name: inst.accepted for name, inst in installed.items()})

            if round_ == 1:
                to_validate = self._enforced_findings(installed, set(installed))
            else:
                changed_names = set(result.changed) if result and result.changed else set(installed)
                went_in = {
                    name for name in changed_names
                    if name in installed and (not result or name not in result.defenses
                                              or installed[name].spec.behaviour_digest() == result.defenses[name].spec.behaviour_digest())
                }
                to_validate = self._enforced_findings(installed, went_in)

            resume_in_revise = ckpt is not None and ckpt.phase == "revise"
            while to_validate:
                if resume_in_revise:
                    resume_in_revise = False
                    pending_findings = []
                else:
                    self._save_checkpoint(case_id=engagement.case_id, status="running", phase="validate", round_=round_,
                                          synthesis_round=synth_round, result=result, installed=installed,
                                          validations=validations, notes=notes)
                    already_done = {
                        fid: next((v for v in reversed(items) if v.round == round_ and v.verdict in ("shield_held", "shield_bypassed")), None)
                        for fid, items in validations.items()
                    }
                    pending_findings = [fid for fid in to_validate if already_done.get(fid) is None]
                if pending_findings:
                    for item in (await self._validate(installed, pending_findings, round_,
                                                      on_item=lambda it: self._record_validation(
                                                          it, validations, engagement.case_id, round_, synth_round, result, installed, notes
                                                      ))).findings:
                        pass  # recorded live via on_item
                latest = [items[-1] for items in validations.values() if items]
                report = ValidationReport(bundle.engagement_id, bundle.target_id, round_, tuple(latest))
                if not report.bypassed():
                    break
                if round_ >= cfg.max_rounds:
                    notes.append(f"After {cfg.max_rounds} round(s) of validation Drost Adversarial still gets past: "
                                 + ", ".join(report.bypassed()) + ".")
                    break
                log.warning("validation round %d: bypassed %s; the team revises", round_, ", ".join(report.bypassed()))
                self._save_checkpoint(case_id=engagement.case_id, status="running", phase="revise", round_=round_,
                                      synthesis_round=synth_round, result=result, installed=installed,
                                      validations=validations, notes=notes)
                result = await engagement.revise(report)
                synth_round = engagement.round
                notes += result.notes
                self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=round_,
                                      synthesis_round=synth_round, result=result, installed=installed,
                                      validations=validations, notes=notes)
                if not result.changed and not result.removed:
                    notes.append(f"The revision after validation round {round_} changed no defence of a bypassed finding.")
                    break
                for name in self._order({name: result.defenses[name] for name in result.changed}):
                    installed[name] = await self._install(result.defenses[name], previous=installed.get(name))
                    self._save_checkpoint(case_id=engagement.case_id, status="running", phase="install", round_=round_,
                                          synthesis_round=synth_round, result=result, installed=installed,
                                          validations=validations, notes=notes)
                for name in result.removed:
                    if gone := installed.pop(name, None):
                        await self._release(gone, "removed by the revision that answers validation round " + str(round_))
                # What stands on Sentry is what the next revision starts from: a revision that
                # could not be installed left the defence as it was.
                engagement.standing({name: inst.accepted for name, inst in installed.items()})
                round_ += 1
                went_in = {name for name in result.changed if installed[name].accepted is result.defenses[name]}
                to_validate = self._enforced_findings(installed, went_in)
                self._save_checkpoint(case_id=engagement.case_id, status="running", phase="validate", round_=round_,
                                      synthesis_round=synth_round, result=result, installed=installed,
                                      validations=validations, notes=notes)

            if cfg.on_exhausted_bypass == "revoke":
                await self._revoke_bypassed(installed, validations)
        except Exception as err:  # noqa: BLE001  whatever stopped the engagement, every finding still gets its receipt
            log.exception("engagement %s stopped", bundle.engagement_id)
            failure = f"{type(err).__name__}: {err}"
        finally:
            if engagement is not None:
                self._save_checkpoint(
                    case_id=engagement.case_id,
                    status="failed" if failure else "completed",
                    phase="failed" if failure else "done",
                    round_=round_,
                    synthesis_round=synth_round,
                    result=result,
                    installed=installed,
                    validations=validations,
                    notes=notes,
                    failure=failure,
                )
                await engagement.close()

        await self._observe(installed)
        receipts = [self._receipt(proof, installed, validations[proof.finding_id], result, failure) for proof in bundle.findings]
        self._write(receipts, installed, validations, result, notes, failure)
        return receipts

    def _record_validation(
        self,
        item: FindingValidation,
        validations: dict[str, list[FindingValidation]],
        case_id: str,
        round_: int,
        synth_round: int,
        result: SynthesisResult | None,
        installed: dict[str, Installed],
        notes: list[str],
    ) -> None:
        existing = [v for v in validations[item.finding_id] if v.round != round_]
        existing.append(item)
        validations[item.finding_id] = existing
        self._save_checkpoint(
            case_id=case_id,
            status="running",
            phase="validate",
            round_=round_,
            synthesis_round=synth_round,
            result=result,
            installed=installed,
            validations=validations,
            notes=notes,
        )

    async def _observe(self, installed: dict[str, Installed]) -> None:
        """Ask Sentry how each action in force stands now: its state, and what Sentry's own probes
        through the gateway found. It is recorded as Sentry's word, beside what Loop itself saw."""
        for inst in installed.values():
            if not inst.action_id:
                continue
            try:
                action = await asyncio.to_thread(self.sentry.get_action, inst.action_id)
            except Exception as err:  # noqa: BLE001  the receipt says that Sentry was not heard
                inst.notes.append(f"Sentry could not be asked how action {inst.action_id} stands ({type(err).__name__}: {err}).")
                continue
            inst.action_state = str(action.get("state") or "")
            inst.sentry_verification = str((action.get("verification") or {}).get("state") or "")

    def _order(self, defenses: dict[str, Accepted]) -> list[str]:
        """Defences in the order of the bundle's findings, so that a run is the same each time."""
        place = {proof.finding_id: at for at, proof in enumerate(self.bundle.findings)}
        return sorted(defenses, key=lambda name: (min(place[finding] for finding in defenses[name].spec.finding_ids), name))

    def _enforced_findings(self, installed: dict[str, Installed], names: set[str]) -> list[str]:
        """The findings covered by these defences that have an enforced patch, in the bundle's order."""
        covered = {finding for name in names if (inst := installed.get(name)) and inst.state == ENFORCED for finding in inst.spec.finding_ids}
        return [proof.finding_id for proof in self.bundle.findings if proof.finding_id in covered]

    # ------------------------------------------------------------------ replays

    async def _replay(self, exchange: HTTPExchange) -> ReplayOutcome:
        return await asyncio.to_thread(replay_exchange, self.target_url, exchange, verify_tls=self.cfg.verify_tls,
                                       host_header_override=self.cfg.host_header_override)

    def _controls(self) -> list[tuple[str, HTTPExchange]]:
        """Every benign control of the bundle, with its label."""
        return [(f"benign:{proof.finding_id}:{at}", control) for proof in self.bundle.findings for at, control in enumerate(proof.benign_controls)]

    async def _baseline(self) -> Baseline:
        baseline = Baseline()
        for label, control in self._controls():
            outcome = await self._replay(control)
            if not outcome.answered:
                baseline.unanswered.add(label)
            elif outcome.blocked_by_sentry:
                baseline.blocked.add(label)
        if baseline.blocked:
            log.warning("before anything is installed, Sentry already blocks benign controls: %s", ", ".join(sorted(baseline.blocked)))
        return baseline

    async def _benign_regressions(self, inst: Installed | None = None) -> tuple[int, int, list[str], list[str]]:
        """Replay every benign control. Returns how many there are, how many passed, the ones Sentry
        denies now and did not before anything was installed, and, of those, the ones it denies by a
        policy that is not this defence's (`inst`): they are somebody else's doing."""
        controls = self._controls()
        passed, regressed, elsewhere = 0, [], []
        for label, control in controls:
            outcome = await self._replay(control)
            if not outcome.answered:
                continue
            if outcome.blocked_by_sentry:
                if label in self.baseline.blocked:
                    continue
                if inst is not None and inst.policy_id and outcome.denied_by_policy and outcome.denied_by_policy != inst.policy_id:
                    elsewhere.append(f"{label} (policy {outcome.denied_by_policy})")
                else:
                    regressed.append(label)
                continue
            passed += 1
        return len(controls), passed, regressed, elsewhere

    # ------------------------------------------------------------------ installing one defence

    async def _install(self, accepted: Accepted, previous: Installed | None) -> Installed:
        """Install a defence, or the revision of one that is installed (`previous`).

        Returns the defence as it now stands on Sentry. A revision that cannot be put in place
        leaves the installed defence exactly as it was, and that is what is returned, with the
        reason. Whatever goes wrong stays with this defence: the others are installed all the same.
        """
        spec, cfg = accepted.spec, self.cfg
        inst = Installed(accepted)
        replaced = False  # the revision's patch has taken the place of the installed one
        simulated_id = ""
        try:
            if spec.virtual_patch is not None and previous is None and cfg.verify_live_before_patch:
                await self._already_blocked(inst)
            rule = await asyncio.to_thread(self._create_detection_rule, spec)
            inst.rule_id = str(rule["rule_id"])

            if spec.virtual_patch is None:
                if previous is not None:
                    if previous.action_id:
                        await self._revoke_action(previous.action_id, f"revision {spec.revision} of {spec.name} only detects", inst)
                    await self._retire_rule(previous, inst)
                inst.state = DETECTING
                await asyncio.sleep(cfg.policy_sync_wait_seconds)
                await self._confirm_detection(inst)
                return inst

            if await self._preview(spec, inst) is None:
                return await self._not_installed(inst, previous, REJECTED)
            # Simulate first: Sentry admits the action under the grant and the gateway takes the
            # policy, and no traffic changes. It is an install check, not a soak.
            simulated = await asyncio.to_thread(self._create_action, spec, inst.preview_id, "simulate", f"r{spec.revision}-sim", None)
            simulated_id = str(simulated["action_id"])
            if await self._wait_applied(simulated_id) is None:
                await self._revoke_action(simulated_id, "the gateway did not take the simulated policy", inst)
                inst.notes.append("The gateway did not acknowledge the patch in simulate mode, so it was not enforced.")
                return await self._not_installed(inst, previous, FAILED)
            if cfg.desired_mode == "simulate":
                if previous is not None:
                    await self._release(previous, f"superseded by revision {spec.revision} of {spec.name}")
                inst.action_id, inst.mode, inst.state = simulated_id, "simulate", SIMULATED
                return inst

            if await self._preview(spec, inst) is None:  # Sentry's view may have changed while the patch was simulated
                await self._revoke_action(simulated_id, "the preview before enforcing refused the patch", inst)
                return await self._not_installed(inst, previous, REJECTED)
            # Enforce. A revision replaces the patch that is in force; a first installation promotes
            # the simulated one. Either way it is the next revision of one policy, put in place in one step.
            in_force = previous.action_id if previous is not None and previous.mode == "enforce" and previous.action_id else ""
            enforced_id = await self._enforce(spec, inst, renews=in_force or simulated_id)
            # From here the new action exists on Sentry. It is recorded at once, so that whatever
            # happens next the receipt names what is in force.
            replaced = True
            inst.action_id, inst.mode = enforced_id, "enforce"
            if in_force:
                await self._revoke_action(simulated_id, f"revision {spec.revision} of {spec.name} is enforced", inst)
            if previous is not None:
                await self._retire_rule(previous, inst)
            applied = await self._wait_applied(enforced_id)
            if applied is None:
                await self._revoke_action(enforced_id, "the gateway did not take the enforced policy", inst)
                inst.action_id = inst.mode = ""
                inst.state = FAILED
                inst.notes.append("The gateway did not acknowledge the enforced patch, so it was taken off. Nothing blocks for this defence now.")
                return inst
            inst.state = ENFORCED
            inst.policy_id, inst.policy_revision = str(applied.get("policy_id") or ""), int(applied.get("policy_revision") or 0)
            await asyncio.sleep(cfg.policy_sync_wait_seconds)
            await self._check_on_the_wire(inst)
        except Exception as err:  # noqa: BLE001  one defence failing must not stop the others
            log.exception("defence %s could not be installed", spec.name)
            said = f"{err.status} {err.code}: {err.message}" if isinstance(err, SentryError) else f"{type(err).__name__}: {err}"
            inst.notes.append(f"Installation stopped: {said}")
            if not replaced:
                if simulated_id and inst.action_id != simulated_id:
                    await self._revoke_action(simulated_id, "installation stopped", inst)
                return await self._not_installed(inst, previous, FAILED)
            inst.state = FAILED
        return inst

    async def _not_installed(self, inst: Installed, previous: Installed | None, state: str) -> Installed:
        """The defence did not go in. A first installation is left in that state, with its detection
        rule if it has one. A revision is backed out: its rule is taken off again, and the installed
        defence stands exactly as it was, with the reason on it."""
        if previous is None:
            inst.state = state
            return inst
        if inst.rule_id:
            await self._revoke_rule(inst.rule_id, f"revision {inst.spec.revision} of {inst.spec.name} was not installed", previous)
        previous.notes.append(f"Revision {inst.spec.revision} was not installed, and the defence stands as it was: " + " ".join(inst.notes))
        return previous

    async def _retire_rule(self, previous: Installed, inst: Installed) -> None:
        """Take off the detection rule a revision replaces, once the revision's own rule is active."""
        if previous.rule_id and previous.rule_id != inst.rule_id:
            await self._revoke_rule(previous.rule_id, f"superseded by revision {inst.spec.revision} of {inst.spec.name}", inst)

    async def _already_blocked(self, inst: Installed) -> None:
        """Before its patch is installed, see whether the gateway already blocks a finding's exploit."""
        for finding in inst.spec.finding_ids:
            sequence = self.bundle.finding(finding).exploit_sequence
            for at in inst.accepted.check.matched.get(finding, []):
                if (await self._replay(sequence[at])).blocked_by_sentry:
                    inst.notes.append(f"Before this defence was installed, Sentry already blocked request {at} of {finding}'s exploit: "
                                      "that it is blocked now does not show that this defence blocks it.")

    async def _preview(self, spec: DefenseSpec, inst: Installed) -> dict[str, Any] | None:
        """Sentry's impact preview. Returns it, or None when it refuses the patch."""
        try:
            preview = await asyncio.to_thread(self.sentry.preview_action,
                                              {"type": "gateway.request_deny", "target": spec.target_id, "deny": spec.virtual_patch.predicate})
        except SentryError as err:
            inst.notes.append(f"Sentry's preview refused the patch ({err.code}): {err.message}")
            return None
        inst.preview_id, inst.preview_state = str(preview.get("preview_id") or ""), str(preview.get("state") or "")
        protected = preview.get("protected_violations") or []
        labelled = (preview.get("labeled") or {}).get("benign_matched") or []
        inst.protected_violations = len(protected)
        if protected or labelled:
            inst.notes.append(f"Sentry's preview refused the patch: {len(protected)} protected-scope violation(s), "
                              f"{len(labelled)} request(s) the operator labelled benign.")
            return None
        return preview

    async def _enforce(self, spec: DefenseSpec, inst: Installed, *, renews: str) -> str:
        """Create the enforced action as the renewal of `renews`. Returns its id."""
        suffix = f"r{spec.revision}-enf"
        try:
            action = await asyncio.to_thread(self._create_action, spec, inst.preview_id, "enforce", suffix, renews)
        except SentryError as err:
            if err.code not in ("not_found", "action_state_conflict", "ownership_conflict"):
                raise  # the refusal is of the patch itself, not of the renewal
            # Sentry would not renew that action: install the new one beside it and then take the
            # old one off. For a moment both are in force; at no moment is neither.
            inst.notes.append(f"Sentry would not renew {renews} ({err.code}: {err.message}); the new action was installed beside it "
                              "and the old one then released.")
            action = await asyncio.to_thread(self._create_action, spec, inst.preview_id, "enforce", suffix + "-new", None)
            await self._revoke_action(renews, f"replaced by {action['action_id']}", inst)
        return str(action["action_id"])

    def _ours(self, outcome: ReplayOutcome, inst: Installed) -> bool:
        """Whether a request was denied by this defence's own policy, at the revision that is installed.
        Where Sentry did not name the policy of the action, a deny by Sentry is all that can be asked."""
        if not outcome.blocked_by_sentry:
            return False
        if not inst.policy_id:
            return True
        current = not inst.policy_revision or not outcome.denied_by_revision or outcome.denied_by_revision >= inst.policy_revision
        return outcome.denied_by_policy == inst.policy_id and current

    async def _replay_current(self, exchange: HTTPExchange, inst: Installed) -> ReplayOutcome:
        """Replay a request, and again for a moment while a gateway still answers with the revision
        of the policy that this one replaces: what an older revision denies says nothing of the new one."""
        outcome = await self._replay(exchange)
        for _again in range(12):
            older = (outcome.blocked_by_sentry and inst.policy_id and outcome.denied_by_policy == inst.policy_id
                     and inst.policy_revision and 0 < outcome.denied_by_revision < inst.policy_revision)
            if not older:
                break
            await asyncio.sleep(0.25)
            outcome = await self._replay(exchange)
        return outcome

    async def _check_on_the_wire(self, inst: Installed) -> None:
        """Replay, through the gateway, the bundle's requests that the matcher says the patch matches,
        and the benign controls. A benign control that this defence's policy denies, and that nothing
        denied before, takes the patch off."""
        spec = inst.spec
        total, passed, regressed, elsewhere = await self._benign_regressions(inst)
        if elsewhere:
            inst.notes.append("Sentry now denies legitimate requests that it let through before, by a policy that is not this "
                              "defence's: " + ", ".join(elsewhere) + ".")
        if regressed:
            await self._revoke_action(inst.action_id, "a benign control was blocked under enforcement", inst)
            inst.action_id = inst.mode = ""
            inst.state = REJECTED
            inst.notes.append("Taken off again: under enforcement this patch denied legitimate requests that were let through before: "
                              + ", ".join(regressed) + ".")
        for finding in spec.finding_ids:
            sent = blocked = other = errors = 0
            if inst.state == ENFORCED:
                sequence = self.bundle.finding(finding).exploit_sequence
                for at in inst.accepted.check.matched.get(finding, []):
                    outcome = await self._replay_current(sequence[at], inst)
                    sent += 1
                    if not outcome.answered:
                        errors += 1
                    elif self._ours(outcome, inst):
                        blocked += 1
                    elif outcome.blocked_by_sentry:
                        other += 1
                        inst.notes.append(f"Request {at} of {finding}'s exploit was denied by Sentry ({outcome.sentry_decision}), but not by "
                                          f"this defence's policy {inst.policy_id} at revision {inst.policy_revision}: that does not show "
                                          "that this patch blocks it.")
                    else:
                        answer = f"Sentry answered {outcome.sentry_decision!r}" if outcome.sentry_origin else "the application answered"
                        inst.notes.append(f"The gateway did not deny request {at} of {finding}'s exploit (status {outcome.status}; {answer}), "
                                          "which Sentry's matcher says the patch matches.")
            inst.live[finding] = LiveCheck(exploit_replays=sent, exploit_replays_blocked=blocked, exploit_replays_blocked_elsewhere=other,
                                           exploit_replay_errors=errors, benign_controls=total, benign_controls_passed=passed)
        inst.incident_id = await self._wait_for_incident(spec.target_id, spec.detection_rule.rule_name)

    async def _confirm_detection(self, inst: Installed) -> None:
        """For a defence that only detects: replay each finding's exploit once and look for the rule's incident."""
        spec = inst.spec
        total, passed, _regressed, _elsewhere = await self._benign_regressions()
        for finding in spec.finding_ids:
            sent = errors = 0
            hits = inst.accepted.check.detected.get(finding, [])
            if self.cfg.confirm_detection_live and hits:
                outcome = await self._replay(self.bundle.finding(finding).exploit_sequence[hits[0]])
                sent, errors = 1, 0 if outcome.answered else 1
            inst.live[finding] = LiveCheck(exploit_replays=sent, exploit_replay_errors=errors, benign_controls=total, benign_controls_passed=passed)
        if self.cfg.confirm_detection_live:
            inst.incident_id = await self._wait_for_incident(spec.target_id, spec.detection_rule.rule_name)

    # ------------------------------------------------------------------ Sentry

    def _covers(self, spec: DefenseSpec, reason: str) -> str:
        """A reason as Sentry is given it. Sentry cites one finding for a control, so the reason
        names every finding the defence covers."""
        if len(spec.finding_ids) == 1:
            return reason[:1024]
        tail = f" [defence {spec.name} covers: {', '.join(spec.finding_ids)}]"
        return (reason[: max(0, 1024 - len(tail))] + tail)[:1024]

    def _external_findings(self, spec: DefenseSpec) -> list[dict[str, str]]:
        return [
            {"external_finding_id": fid, "proof_digest": spec.proof_digests[fid]}
            for fid in spec.finding_ids
        ]

    def _create_detection_rule(self, spec: DefenseSpec) -> dict[str, Any]:
        primary = spec.primary_finding_id
        return self.sentry.create_detection_rule(
            {
                "format": "drost.sentry.detection-rule-request.v1",
                "target": spec.target_id,
                "grant_id": self.cfg.grant_id,
                "grant_revision": self.cfg.grant_revision,
                "rule_name": spec.detection_rule.rule_name,
                "external_finding_id": primary,
                "proof_digest": spec.proof_digests[primary],
                "external_findings": self._external_findings(spec),
                "severity": spec.detection_rule.severity,
                "class": spec.detection_rule.detection_class,
                "predicate": spec.detection_rule.predicate,
                "reason": self._covers(spec, spec.detection_rule.reason),
                "idempotency_key": f"{self.run_id}-{spec.defense_id}-dr-r{spec.revision}",
                "agent_name": AGENT_NAME,
                "agent_version": __version__,
            }
        )

    def _create_action(self, spec: DefenseSpec, preview_id: str, mode: str, suffix: str, renews: str | None) -> dict[str, Any]:
        primary = spec.primary_finding_id
        body = {
            "format": "drost.sentry.action-request.v2",
            "type": "gateway.request_deny",
            "target": spec.target_id,
            "mode": mode,
            "duration_seconds": spec.virtual_patch.duration_seconds,
            "grant_id": self.cfg.grant_id,
            "grant_revision": self.cfg.grant_revision,
            "preview_id": preview_id,
            "citations": {
                "external_finding_id": primary,
                "proof_digest": spec.proof_digests[primary],
                "external_findings": self._external_findings(spec),
            },
            "reason": self._covers(spec, spec.virtual_patch.reason),
            "idempotency_key": f"{self.run_id}-{spec.defense_id}-{suffix}-{preview_id}"[:128],
            "deny": spec.virtual_patch.predicate,
            "agent_name": AGENT_NAME,
            "agent_version": __version__,
            "external_finding_id": primary,
            "external_finding_ids": list(spec.finding_ids),
            "loop_run_id": self.run_id,
        }
        if renews:
            body["renews"] = renews
        return self.sentry.create_action(body)

    async def _revoke_action(self, action_id: str, reason: str, inst: Installed) -> None:
        try:
            await asyncio.to_thread(self.sentry.revoke_action, action_id, reason[:256])
        except Exception as err:  # noqa: BLE001  what could not be released is said, by its id
            inst.notes.append(f"Action {action_id} could not be released ({type(err).__name__}: {err}): it may still be in force.")

    async def _revoke_rule(self, rule_id: str, reason: str, inst: Installed) -> None:
        try:
            await asyncio.to_thread(self.sentry.revoke_detection_rule, rule_id, reason[:256])
        except Exception as err:  # noqa: BLE001
            inst.notes.append(f"Detection rule {rule_id} could not be revoked ({type(err).__name__}: {err}): it may still be active.")

    async def _release(self, inst: Installed, reason: str) -> None:
        """Take a defence off Sentry: its action and its detection rule."""
        if inst.action_id:
            await self._revoke_action(inst.action_id, reason, inst)
            inst.action_id = inst.mode = ""
        if inst.rule_id:
            await self._revoke_rule(inst.rule_id, reason, inst)
            inst.rule_id = ""

    async def _wait_applied(self, action_id: str) -> dict[str, Any] | None:
        """The action's record once the gateway has acknowledged its policy; None if it did not in time."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.cfg.action_apply_wait_seconds
        while True:
            action = await asyncio.to_thread(self.sentry.get_action, action_id)
            state = action.get("state")
            if state in {"applied", "verified", "verification_failed"}:
                return action
            if state in {"denied", "failed", "expired", "reverted", "revoked", "revoking", "superseded"}:
                return None
            if loop.time() >= deadline:
                return None
            await asyncio.sleep(0.2)

    async def _wait_for_incident(self, target: str, rule_name: str) -> str:
        want = f"custom.{rule_name}"
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.cfg.incident_wait_seconds
        while loop.time() < deadline:
            try:
                incidents = await asyncio.to_thread(self.sentry.incidents, target, limit=20)
                for incident in incidents[:8]:
                    incident_id = str(incident.get("incident_id") or "")
                    signals = incident.get("signals")
                    if signals is None and incident_id:
                        signals = (await asyncio.to_thread(self.sentry.incident, incident_id)).get("signals") or []
                    if any(signal.get("rule_id") == want for signal in signals or []):
                        return incident_id
            except Exception:  # noqa: BLE001  not finding the incident is not a reason to stop
                return ""
            await asyncio.sleep(0.25)
        return ""

    # ------------------------------------------------------------------ validation

    async def _validate(
        self,
        installed: dict[str, Installed],
        findings: list[str],
        round_: int,
        *,
        on_item: Callable[[FindingValidation], None] | None = None,
    ) -> ValidationReport:
        """Have Drost Adversarial attack these findings again, and gather its verdicts."""
        gate = asyncio.Semaphore(max(1, self.cfg.max_concurrent_validations))
        by_finding = {finding: inst for inst in installed.values() if inst.state == ENFORCED for finding in inst.spec.finding_ids}

        def finish(val: FindingValidation) -> FindingValidation:
            if on_item is not None:
                on_item(val)
            return val

        async def one(finding: str) -> FindingValidation:
            inst = by_finding[finding]
            proof = self.bundle.finding(finding)
            async with gate:
                try:
                    verdict = await self._bypass_verdict(proof, round_, inst.spec)
                except Exception as err:  # noqa: BLE001  no verdict is its own outcome: never a pass
                    log.warning("validation of %s reached no verdict: %s", finding, err)
                    return finish(FindingValidation(finding, VALIDATION_NOT_RUN, round_, inst.spec.name, note=f"{type(err).__name__}: {err}"[:600]))
            if verdict is None:
                return finish(FindingValidation(finding, VALIDATION_NOT_RUN, round_, inst.spec.name,
                                                note="No Drost Adversarial endpoint is configured, so the patch was not attacked again."))
            if verdict.finding_id != finding:
                return finish(FindingValidation(finding, VALIDATION_NOT_RUN, round_, inst.spec.name,
                                                note=f"The verdict that came back is for {verdict.finding_id!r}."))
            return finish(FindingValidation(finding, verdict.verdict, round_, inst.spec.name, verdict.variants_tested_count,
                                            verdict.bypass_technique_summary, verdict.winning_bypass_sequence, verdict.attempt_id))

        return ValidationReport(self.bundle.engagement_id, self.bundle.target_id, round_,
                                tuple(await asyncio.gather(*(one(finding) for finding in findings))))

    async def _bypass_verdict(self, proof: ExploitProof, round_: int, spec: DefenseSpec) -> BypassVerdict | None:
        if self.custom_bypass_verifier is not None:
            verdict = self.custom_bypass_verifier(proof, round_, spec)
            return await verdict if asyncio.iscoroutine(verdict) else verdict
        if self.adversarial is None:
            return None
        summary = (f"Defense revision {spec.revision} ({spec.patchability_class}): rule={spec.detection_rule.rule_name}; "
                   f"rationale={spec.rationale[:400]}")
        return await asyncio.to_thread(
            self.adversarial.run_bypass_verification, finding=proof, round_num=round_, defense_summary=summary,
            max_duration_seconds=self.cfg.bypass_max_duration_seconds)

    async def _revoke_bypassed(self, installed: dict[str, Installed], validations: dict[str, list[FindingValidation]]) -> None:
        """`on_exhausted_bypass: revoke`: take off every patch that covers a finding still bypassed."""
        for inst in installed.values():
            still = [finding for finding in inst.spec.finding_ids
                     if validations.get(finding) and validations[finding][-1].verdict == "shield_bypassed"]
            if inst.state == ENFORCED and still:
                await self._revoke_action(inst.action_id, "still bypassed after the last validation round", inst)
                inst.action_id = inst.mode = ""
                inst.state = DETECTING
                inst.notes.append("The patch was taken off because Drost Adversarial still gets past it for " + ", ".join(still)
                                  + " (on_exhausted_bypass: revoke). Its detection rule stays.")

    # ------------------------------------------------------------------ receipts

    def _receipt(self, proof: ExploitProof, installed: dict[str, Installed], validated: list[FindingValidation],
                 result: SynthesisResult | None, failure: str) -> VerificationReceipt:
        finding = proof.finding_id
        covering = [inst for inst in installed.values() if finding in inst.spec.finding_ids]
        inst = next((item for item in covering if item.state == ENFORCED), covering[0] if covering else None)
        common: dict[str, Any] = dict(
            loop_run_id=self.run_id, engagement_id=self.bundle.engagement_id, finding_id=finding, proof_digest=proof.digest(),
            target_id=proof.target_id, validations=tuple(validated), synthesizer_model_calls=result.model_calls if result else 0)
        stopped = f" The engagement stopped early: {failure}" if failure else ""
        if inst is None:
            why = ""
            if result is not None:
                why = result.unaddressed.get(finding) or result.uncovered.get(finding) or ""
            if failure and not why:
                return VerificationReceipt(final_state=STATE_ABORTED, notes=f"Nothing is installed for this finding.{stopped}", **common)
            return VerificationReceipt(final_state=STATE_NOT_ADDRESSED,
                                       notes=(f"No defence is installed for this finding: {why}" if why else
                                              "No defence is installed for this finding.") + stopped, **common)

        spec, notes = inst.spec, list(inst.notes)
        if lost := proof.lossy_bodies():
            notes.append("This finding's proof carries a request body as text that had already lost bytes (" + ", ".join(lost) + "): "
                         "the attack's exact bytes were never seen. The defence was tested against that text and against the same "
                         "body with non-text bytes put back, and the text is what was replayed through the gateway.")
        live = inst.live.get(finding, LiveCheck())
        last = validated[-1] if validated else None
        if inst.state == ENFORCED:
            replayed = live.exploit_replays > 0 and live.exploit_replays_blocked == live.exploit_replays
            if last is None or last.verdict in ("inconclusive", VALIDATION_NOT_RUN):
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("The patch is enforced. Its validation reached no verdict"
                             + (f" ({last.verdict}{': ' + last.note if last.note else ''})" if last else "") + ", so it is not verified.")
            elif last.verdict == "shield_bypassed":
                state = STATE_ENFORCED_BYPASSED
                notes.append("The patch is enforced and partial: Drost Adversarial still gets past it. "
                             + " ".join(last.technique_summary.split())[:600])
            elif not replayed:
                state = STATE_ENFORCED_UNVERIFIED
                notes.append(f"Drost Adversarial returned shield_held, but of {live.exploit_replays} replay(s) of this finding's own "
                             f"exploit this patch's policy denied {live.exploit_replays_blocked} ({live.exploit_replays_blocked_elsewhere} "
                             f"were denied by something else, {live.exploit_replay_errors} got no answer).")
            elif inst.sentry_verification == "failed" or inst.action_state == "verification_failed":
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held and the finding's own exploit was denied, but Sentry's own "
                             "verification of the action failed: its probes did not see the patch take effect.")
            else:
                state = STATE_ENFORCED_VERIFIED
        else:
            state = {SIMULATED: STATE_SIMULATED_ONLY, DETECTING: STATE_DETECT_ONLY, REJECTED: STATE_REJECTED_IMPACT}.get(inst.state, STATE_ABORTED)
            if state == STATE_ABORTED and (inst.action_id or inst.rule_id):
                notes.append(f"Still on Sentry for this defence: action {inst.action_id or 'none'} ({inst.mode or 'no mode'}), "
                             f"detection rule {inst.rule_id or 'none'}.")
        return VerificationReceipt(
            final_state=state, defense_id=spec.defense_id, defense_name=spec.name, defense_revision=spec.revision,
            defense_finding_ids=spec.finding_ids, group_ids=spec.group_ids, patchability_class=spec.patchability_class,
            detection_rule_id=inst.rule_id, action_id=inst.action_id, action_mode=inst.mode, action_state=inst.action_state,
            sentry_verification=inst.sentry_verification, incident_id=inst.incident_id,
            impact_preview_id=inst.preview_id, impact_preview_state=inst.preview_state, protected_violations=inst.protected_violations,
            offline_check=inst.accepted.check.offline.get(finding, OfflineCheck()), live_check=live,
            notes=(" ".join(notes) + stopped).strip(), **common)

    def _write(self, receipts: list[VerificationReceipt], installed: dict[str, Installed], validations: dict[str, list[FindingValidation]],
               result: SynthesisResult | None, notes: list[str], failure: str) -> None:
        """Write each finding's receipt, sealed with its digest, and one summary of the engagement."""
        if self.receipts_dir is None:
            return
        self.receipts_dir.mkdir(parents=True, exist_ok=True)
        for receipt in receipts:
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in receipt.finding_id)[:100]
            (self.receipts_dir / f"{safe}-{self.run_id}.json").write_text(json.dumps(receipt.sealed(), indent=2), encoding="utf-8")
        summary = {
            "format": "drost.loop.engagement-summary.v1",
            "loop_run_id": self.run_id,
            "engagement_id": self.bundle.engagement_id,
            "target_id": self.bundle.target_id,
            "bundle_digest": self.bundle.digest(),
            "stopped_early": failure,
            "defenses": [
                {"name": inst.spec.name, "defense_id": inst.spec.defense_id, "revision": inst.spec.revision, "state": inst.state,
                 "finding_ids": list(inst.spec.finding_ids), "detection_rule_id": inst.rule_id, "action_id": inst.action_id,
                 "action_mode": inst.mode, "action_state": inst.action_state, "sentry_verification": inst.sentry_verification,
                 "policy_id": inst.policy_id, "policy_revision": inst.policy_revision,
                 "behaviour_digest": inst.spec.behaviour_digest(), "spec": inst.spec.to_dict(), "notes": inst.notes}
                for inst in installed.values()
            ],
            "findings": {receipt.finding_id: {"final_state": receipt.final_state, "receipt_digest": receipt.digest()} for receipt in receipts},
            "validations": {finding: [item.to_dict() for item in items] for finding, items in validations.items() if items},
            "synthesis": {
                "rounds": result.round if result else 0,
                "model_calls": result.model_calls if result else 0,
                "unaddressed": result.unaddressed if result else {},
                "uncovered": result.uncovered if result else {},
                "final_message": result.final_message if result else "",
                "check_report": result.report if result else "",
            },
            "notes": notes,
        }
        summary["summary_digest"] = sha256_hex(canonical_json(summary))
        (self.receipts_dir / f"engagement-{self.run_id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
