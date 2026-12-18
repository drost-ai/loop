"""The engagement, end to end: synthesize, install, validate, revise, and say how each finding stands.

Nothing here is a model. `LoopApplier` takes one findings bundle through:

1. Synthesis. The Synthesizer team returns the defences Loop's own check passed.
2. Installation, one defence at a time. A detection rule; then, for a defence with a virtual
   patch, Sentry's impact preview, the patch in simulate mode (Sentry admits it and the gateway
   takes it, with no effect on traffic), and its promotion to enforce. Promotion and every later
   replacement go through Sentry's `renews`, which puts the next revision of the same policy in
   place in one step: there is no moment in which the old patch is gone and the new one is not
   there. A defence that declares legitimate requests its patch denies stops at simulate mode
   until the operator accepts that cost.
3. A check on the wire. Every request of the bundle that Sentry's matcher says the patch matches
   is replayed through the gateway and must be denied by this patch's own policy, at its current
   revision: the gateway names the policy in its answer. So is every request that got past in an
   earlier round and that the patch now matches. Every benign control is replayed too, and one
   that this policy now denies, and nothing denied before, takes the patch off.
4. Validation. Drost Adversarial attacks every finding that has an enforced patch and returns a
   verdict for each. A verdict is a verdict on the actions that were in force from before the
   attack to after it: if a patch expired or was replaced meanwhile, there is none. A patch
   that would expire during a validation is renewed before it.
5. Revision. Where a finding was bypassed, the team revises its defences, the revised defences
   replace the installed ones, and the findings they cover are validated again. Defences whose
   findings all held are not touched.
6. A receipt for each finding, which says only what was observed.

A finding is `enforced_verified` when a patch for it is enforced and in force, its own exploit
was denied at the gateway by that patch's policy, Sentry's own probes did not contradict it,
Drost Adversarial returned `shield_held` against the actions that are in force now, and no
request that got past in an earlier round is left unstopped. Anything less has its own state.
A finding Drost Adversarial still gets past after the last round is `enforced_bypassed`: its
patch stays in force, because it still stops what it stops and may cover findings that held,
and the receipt says it is partial. A patch the red team reports denying legitimate use, which
nobody accepted, is not left in force when the rounds end: its action is taken off, at once and
whatever else fails, and it waits for the operator with what it was found to deny as its cost.
The operator accepts that as they would a declared cost, and what is accepted is what was
found: a cost found later is asked about again.

A run can be interrupted and taken up again (`--resume`). What it had decided comes from its
checkpoint. What is installed comes from Sentry: a patch that expired is installed again, and
an action an interrupted installation left behind, which the checkpoint never recorded, is
taken off.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import AGENT_NAME, __version__, variants
from .adversarial_client import AdversarialLoopClient, verdict_wait_seconds
from .previews import PreviewLimited, rate_limited
from .team.trial import route_block
from .checkpoint import COMPLETED, FAILED as RUN_FAILED, INTERRUPTED, RUNNING, InstalledSnapshot, RunCheckpoint
from .contracts import (
    STATE_ABORTED,
    STATE_AWAITING_OPERATOR,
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
    LegitimateDenial,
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
from .synthesizer import Accepted, EngagementSynthesis, LeftOpen, SynthesisResult, SynthesizerEngine
from .team.checks import defense_id
from .team.project import collect_grounding

log = logging.getLogger("drost_loop.applier")

BypassVerifierFn = Callable[[ExploitProof, int, DefenseSpec], Any]

# How a defence stands on Sentry.
ENFORCED, SIMULATED, DETECTING, REJECTED, FAILED = "enforced", "simulated", "detect_only", "rejected_impact", "aborted"
# An action in one of these states has its policy at the gateway; in one of the others it has not.
IN_FORCE = frozenset({"applied", "verified", "verification_failed"})
GONE = frozenset({"denied", "failed", "expired", "reverted", "revoked", "revoking", "superseded"})
_BYPASS_LABEL = re.compile(r"^bypass(\d+):(.+):(\d+)$")
# What a verdict says where the finding's effect was brought about from what the application already held.
_STORED_STATE = ("The red team brought this finding's effect about from what was stored in the application before the patch was in force "
                 "({n} request(s): {requests}). No request carried the attack through the shield: that is not a way past the patch, and "
                 "no patch at the gateway undoes what is already stored. Removing it is the application's to do.")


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
    # Enforce a patch whose defence declares legitimate requests that it denies. False: such a
    # patch stays in simulate mode, where it denies nothing, until the operator accepts the cost
    # (`drost-loop accept`). True is the operator accepting every such cost in advance.
    accept_availability_costs: bool = False
    # A patch is renewed before a validation when it would expire before the validation can
    # end, with this much to spare.
    renew_margin_seconds: int = 600
    # While a run validates or revises, which can take longer than a patch lasts, the patches it
    # has enforced are looked at this often, and one that is about to expire is renewed.
    keep_alive_seconds: float = 60.0
    # Sentry gives a target a limited number of previews of a body clause an hour, and a patch is
    # installed under a preview. Where none is to be had, an installation waits this long for the
    # hour to move on, asking again this often.
    preview_wait_seconds: float = 900.0
    preview_retry_seconds: float = 20.0
    # How many times in a round a finding is attacked again when the attack came back with no
    # answer at all: an error or a timeout on the red team's side, which is no verdict on a patch.
    validation_retries: int = 1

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
    # The other policies that answered a probe of that verification which did not pass: what a Sentry
    # that judges a probe by the first policy to answer makes of two patches that deny the same request.
    verification_answered_by: tuple[str, ...] = ()
    expires_at: str = ""  # when that action expires, as Sentry says
    granted_seconds: float = 0.0  # how long Sentry gave the action when Loop created it: it may be less than was asked
    # The actions this one renewed: the same patch, as earlier revisions of the same policy, with no
    # moment between them. A verdict reached against one of them is a verdict on this patch.
    same_patch: tuple[str, ...] = ()
    # In simulate mode because its defence declares legitimate requests the patch denies, and
    # the operator has not accepted that.
    awaiting_operator: bool = False
    # A newer revision of this defence was accepted by Loop's check and not installed, because it
    # declares legitimate requests it denies and the operator has not accepted that: its costs.
    held_back: tuple[dict[str, Any], ...] = ()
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


@dataclass
class Run:
    """One engagement as it goes: what was decided, what is installed, what was said of it."""

    engagement: EngagementSynthesis | None = None
    result: SynthesisResult | None = None  # the set that should be installed, as the last synthesis pass left it
    installed: dict[str, Installed] = field(default_factory=dict)
    validations: dict[str, list[FindingValidation]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    round: int = 1  # the validation round
    synthesis_round: int = 0
    pending: list[str] | None = None  # findings still to validate in this round; None: not yet worked out
    phase: str = "synthesis"
    accepted_costs: set[str] = field(default_factory=set)  # defences whose declared costs the operator accepted
    accepted_now: set[str] = field(default_factory=set)  # those the operator names in this invocation
    # What the red team reported as legitimate use that a patch was found to deny, and nobody had accepted, by defence:
    # each request with its record, the revision of the defence that denied it, and whether the operator has since
    # accepted it (`drost-loop accept`). A cost as a declared one is; until every one of them is accepted the patch
    # denies nothing. Accepting is of what was found by then: a request found later is not accepted by it.
    found_costs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # One renewal at a time, and none while a validation asks Sentry what is in force: in the middle
    # of a renewal the old action is already superseded and the new one is not yet recorded.
    renewing: asyncio.Lock = field(default_factory=asyncio.Lock)
    # The findings whose last attack came back with no answer at all, as against a verdict that could not be counted.
    unanswered: set[str] = field(default_factory=set)
    # The defences whose installed action a revision has taken the place of, or that are being taken
    # off, until the run's record says what stands in their place. The old action is not the run's to
    # renew any more: a renewal of it now would put an action on Sentry that nothing knows of.
    replacing: set[str] = field(default_factory=set)


def _said(exchange: HTTPExchange) -> str:
    """A request in a line, for the operator who is to weigh it: where it goes, and what it carries."""
    line = f"{exchange.method} {exchange.path}" + (f"?{exchange.raw_query}" if exchange.raw_query else "")
    size = len(exchange.body_bytes())
    carries = ", ".join(filter(None, [exchange.content_type.split(";")[0].strip(), f"{size} byte(s)" if size else ""]))
    return line + (f" ({carries})" if carries else "")


def _ways(predicate: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """The ways a predicate's body clause can match, where it has more than one: each with the
    predicate that keeps only that way.

    Everything else in a predicate is joined by AND, and narrows it. A body clause matches when
    one of its literals occurs, or its pattern matches, or its conditions on fields hold in the
    group for the body's encoding: those are alternatives, and a request denied by one is not
    denied for the reason of another. Groups that hold the same fields to the same rules in
    different encodings are one way: the same rule, wherever the field is carried. A clause with
    one way gives none here: whatever it matches, it matches by that."""
    body = predicate.get("body") or {}
    found: list[tuple[str, dict[str, Any]]] = []
    for literal in body.get("literals") or []:
        found.append(("literal:" + json.dumps(literal, sort_keys=True), {"literals": [literal]}))
    if body.get("pattern"):
        found.append(("pattern:" + json.dumps(body["pattern"], sort_keys=True), {"pattern": body["pattern"]}))
    for group in ("multipart", "json", "form"):
        if body.get(group):
            rules = sorted(json.dumps({("name" if key == "path" else key): value for key, value in condition.items() if value not in (None, False, "")},
                                      sort_keys=True) for condition in body[group])
            found.append(("fields:" + json.dumps(rules), {group: body[group]}))
    if len({way for way, _only in found}) < 2:
        return []
    kept = {key: value for key, value in body.items() if key not in ("literals", "pattern", "multipart", "json", "form")}
    return [(way, {**predicate, "body": {**kept, **only}}) for way, only in found]


def _on_these(action_ids: Iterable[str], enforced: Iterable[Installed]) -> bool:
    """Whether a verdict reached against these actions is a verdict on the patches that are enforced
    now: each is the action in force or one it renewed, and every patch in force is among them."""
    current = {old: inst.action_id for inst in enforced for old in (inst.action_id, *inst.same_patch)}
    return {current.get(action, action) for action in action_ids} == {inst.action_id for inst in enforced}


def _when(text: str) -> datetime | None:
    """A time as Sentry writes it."""
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")) if text else None
    except ValueError:
        return None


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
        self.run = Run()
        self.baseline = Baseline()

    # ------------------------------------------------------------------ the whole engagement

    async def process_findings_bundle(self, bundle: FindingsBundle | None = None, *, resume_run_id: str | None = None,
                                      accept_costs: Iterable[str] = ()) -> list[VerificationReceipt]:
        """Take a bundle through the loop, or take up a run that was interrupted (`resume_run_id`).
        `accept_costs` names defences whose declared availability costs the operator accepts."""
        cfg = self.cfg
        ckpt: RunCheckpoint | None = None
        if resume_run_id:
            ckpt = RunCheckpoint.load(self.runs_dir, resume_run_id)
            bundle, run_id = ckpt.bundle, ckpt.run_id
            log.info("resuming engagement %s (run %s, case %s, phase %s, round %d)", bundle.engagement_id, run_id, ckpt.case_id,
                     ckpt.phase, ckpt.round)
        else:
            if bundle is None:
                raise ValueError("a findings bundle is required unless a run is resumed")
            run_id = f"lr_{uuid.uuid4().hex[:16]}"
        bundle.validate()
        self.run_id, self.bundle = run_id, bundle
        self.target_url = (cfg.gateway_url or bundle.base_url).rstrip("/")
        accept_costs = tuple(accept_costs)
        run = self.run = Run(validations={finding.finding_id: [] for finding in bundle.findings}, accepted_costs=set(accept_costs),
                             accepted_now=set(accept_costs))
        failure, finished = "", False
        try:
            await self._open(run, ckpt)
            for name in run.accepted_now:  # the operator accepts what was found of these defences, as it stands now
                for item in run.found_costs.get(name, ()):
                    item["accepted"] = True
            if run.result is None:
                self._checkpoint(phase="synthesis")
                run.result = await run.engagement.synthesize()
                run.synthesis_round = 1
                run.notes += run.result.notes
                log.info("synthesis round 1: %d defence(s) accepted, %d finding(s) left without one", len(run.result.defenses),
                         len(run.result.unaddressed) + len(run.result.uncovered))
                self._checkpoint(phase="install")
            # An installation can wait for a preview longer than a patch that is in force has left.
            async with self._kept_alive(run):
                fresh = await self._bring_up(run)
            await self._rounds(run, fresh)
            if cfg.on_exhausted_bypass == "revoke":
                await self._revoke_bypassed(run.installed, run.validations)
            finished = True
        except Exception as err:  # noqa: BLE001  the engagement stops; what is installed is still reported
            log.exception("engagement %s stopped", bundle.engagement_id)
            failure = f"{type(err).__name__}: {err}"
        except BaseException:
            # Interrupted, not finished and not failed: the checkpoint says where, so that the run can be taken up again.
            self._checkpoint(status=INTERRUPTED)
            if run.engagement is not None:
                with contextlib.suppress(BaseException):
                    await run.engagement.close()
            raise

        self._checkpoint(phase="done" if finished else run.phase, status=COMPLETED if finished else RUN_FAILED, failure=failure)
        await self._observe(run.installed)
        left = await self._left_open(run)
        receipts = [self._receipt(proof, run, left, failure) for proof in bundle.findings]
        self._write(receipts, run, left, failure)
        self._checkpoint(phase="done" if finished else run.phase, status=COMPLETED if finished else RUN_FAILED, failure=failure)
        if run.engagement is not None:
            await run.engagement.close()
        return receipts

    async def _open(self, run: Run, ckpt: RunCheckpoint | None) -> None:
        """Open the engagement: fresh, or as its checkpoint left it and Sentry has it."""
        bundle, cfg = self.bundle, self.cfg
        grounding = await asyncio.to_thread(collect_grounding, self.sentry, bundle.target_id, cfg.grant_id,
                                            matcher_max_inspect_bytes=cfg.sentry_max_inspect_bytes)
        if ckpt is None:
            self.baseline = await self._baseline()
            run.engagement = await self.synthesizer.open(bundle, grounding, self.run_id)
            return

        # This run's own controls are not part of what the target had before it.
        mine = await self._own_actions()
        rule_names: set[str] = set()
        for text in [*(item.get("text", "") for item in ckpt.accepted_texts.values()), *(snap.accepted_text for snap in ckpt.installed.values())]:
            with contextlib.suppress(ValueError, AttributeError):
                if name := str((json.loads(text).get("detection_rule") or {}).get("rule_name") or ""):
                    rule_names.add(name)
        grounding = grounding.excluding_installed(
            rule_ids={snap.rule_id for snap in ckpt.installed.values() if snap.rule_id}, rule_names=rule_names,
            action_ids={snap.action_id for snap in ckpt.installed.values() if snap.action_id} | {str(action.get("action_id")) for action in mine})
        self.baseline = Baseline(blocked=set(ckpt.baseline_blocked), unanswered=set(ckpt.baseline_unanswered))
        for finding, items in ckpt.validations.items():
            if finding in run.validations:
                run.validations[finding] = list(items)
        run.round, run.synthesis_round, run.pending, run.phase = ckpt.round, ckpt.synthesis_round, ckpt.pending, ckpt.phase
        run.notes = list(ckpt.notes)
        run.accepted_costs |= set(ckpt.accepted_costs)
        run.found_costs = {name: list(items) for name, items in ckpt.found_costs.items()}
        engagement = run.engagement = await self.synthesizer.open(bundle, grounding, self.run_id, case_id=ckpt.case_id, reuse_existing=True)
        for items in run.validations.values():
            for item in items:
                engagement.learn(item)
        if ckpt.synthesis_round < 1:
            return

        engagement.round = ckpt.synthesis_round
        wanted = await engagement.rebuild_set(ckpt.accepted_texts)
        run.result = SynthesisResult(
            round=ckpt.synthesis_round, defenses=wanted, changed=set(ckpt.changed), removed=set(ckpt.removed),
            unaddressed=dict(ckpt.unaddressed), uncovered=dict(ckpt.uncovered), notes=[], model_calls=ckpt.model_calls,
            final_message=ckpt.final_message, report=ckpt.report)
        kept: set[str] = set()
        for name, snap in ckpt.installed.items():
            if (inst := await self._restore(run, snap)) is not None:
                run.installed[name] = inst
                kept.add(inst.action_id)
        # What an interrupted installation left on Sentry and the checkpoint never recorded: an
        # action of this run that no restored defence owns. It is taken off; its defence is installed anew.
        for action in mine:
            action_id = str(action.get("action_id") or "")
            if action_id and action_id not in kept:
                try:
                    await asyncio.to_thread(self.sentry.revoke_action, action_id, "left by an interrupted installation of this run")
                    run.notes.append(f"Action {action_id} ({action.get('mode')}) was left on Sentry by an installation of this run that was "
                                     "interrupted. It was taken off when the run was resumed.")
                except Exception as err:  # noqa: BLE001  it is named, so that someone can take it off
                    run.notes.append(f"Action {action_id} was left on Sentry by an interrupted installation of this run and could not "
                                     f"be taken off ({type(err).__name__}: {err}): it may still be in force.")
        self._recall_found(run)
        engagement.standing({name: inst.accepted for name, inst in run.installed.items()})

    def _recall_found(self, run: Run) -> None:
        """A run is taken up, and a patch it wants is not in force: it expired, or somebody took it off. If the
        run's own record says that this patch, at this revision, denies requests reported as legitimate use that
        nobody accepted, it is not put back in force as if nothing were known. Those requests become its cost, as
        when Loop takes such a patch off itself, and it waits for the operator. This is also what a run recorded
        before Loop took such patches off has to go on: an operator who revoked one by hand would otherwise see
        it installed again by the next `--resume`."""
        in_force = {f"{inst.spec.name}@{inst.spec.revision}" for inst in run.installed.values() if inst.state == ENFORCED}
        for name, want in (run.result.defenses if run.result is not None else {}).items():
            patch = f"{name}@{want.spec.revision}"
            if want.spec.virtual_patch is None or patch in in_force:
                continue  # what is in force is judged by the rounds, as it was
            known = {json.dumps(item["exchange"], sort_keys=True) for item in run.found_costs.get(name, ())}
            for items in run.validations.values():
                last = items[-1] if items else None
                for denial in (last.legitimate_denials if last else ()):
                    if denial.exchange is None or patch not in denial.denied_by or patch in denial.accepted or any(other in in_force for other in denial.accepted):
                        continue
                    record = denial.exchange.to_dict()
                    if (key := json.dumps(record, sort_keys=True)) not in known:
                        known.add(key)
                        run.found_costs.setdefault(name, []).append({
                            "request": _said(denial.exchange), "exchange": record, "finding": last.finding_id, "round": last.round,
                            "revision": want.spec.revision, "accepted": False})

    async def _own_actions(self) -> list[dict[str, Any]]:
        """This run's actions that Sentry has in force."""
        try:
            actions = await asyncio.to_thread(self.sentry.list_actions, self.bundle.target_id)
        except SentryError as err:
            log.warning("Sentry's actions could not be listed (%s): this run's own actions are known from its checkpoint only", err)
            return []
        return [action for action in actions if action.get("loop_run_id") == self.run_id and action.get("state") in IN_FORCE | {"authorized", "dispatched"}]

    async def _restore(self, run: Run, snap: InstalledSnapshot) -> Installed | None:
        """A defence as its checkpoint has it, if Sentry still has it so. None: it is to be installed again."""
        accepted = await run.engagement.rebuild_accepted(snap.name, snap.accepted_text, snap.revision)
        inst = Installed(
            accepted=accepted, state=snap.state, rule_id=snap.rule_id, action_id=snap.action_id, mode=snap.mode, policy_id=snap.policy_id,
            policy_revision=snap.policy_revision, action_state=snap.action_state, sentry_verification=snap.sentry_verification,
            expires_at=snap.expires_at, awaiting_operator=snap.awaiting_operator, same_patch=tuple(snap.same_patch),
            preview_id=snap.preview_id, preview_state=snap.preview_state,
            protected_violations=snap.protected_violations, incident_id=snap.incident_id, live=snap.live_checks(), notes=list(snap.notes))
        if inst.state == FAILED:
            run.notes.append(f"`{snap.name}` had not been installed when the run was interrupted. It is installed again.")
            return None
        if not inst.action_id:
            return inst
        try:
            action = await asyncio.to_thread(self.sentry.get_action, inst.action_id)
        except SentryError as err:
            if err.status != 404:
                raise
            action = {"state": "not found"}
        self._seen(inst, action)
        if inst.action_state not in IN_FORCE:
            run.notes.append(f"The patch of `{snap.name}` (action {inst.action_id}) was {inst.action_state or 'gone'} when the run was "
                             "resumed. The defence is installed again, and what was said of the old action is not said of the new one.")
            return None
        return inst

    def _seen(self, inst: Installed, action: dict[str, Any]) -> None:
        """Record what Sentry says of a defence's action."""
        inst.action_state = str(action.get("state") or "")
        verification = action.get("verification") or {}
        inst.sentry_verification = str(verification.get("state") or "")
        inst.verification_answered_by = tuple(sorted({
            str(probe["policy_id"]) for probe in verification.get("probes") or []
            if isinstance(probe, dict) and not probe.get("passed") and probe.get("policy_id") and probe["policy_id"] != action.get("policy_id")}))
        inst.expires_at = str(action.get("expires_at") or inst.expires_at or "")
        if action.get("policy_id"):
            inst.policy_id, inst.policy_revision = str(action["policy_id"]), int(action.get("policy_revision") or 0)

    def _granted(self, inst: Installed) -> None:
        """Note how long Sentry gave an action Loop has just created."""
        if (expires := _when(inst.expires_at)) is not None:
            inst.granted_seconds = max(0.0, (expires - self._now()).total_seconds())

    def _sibling(self, outcome: ReplayOutcome, inst: Installed, finding: str) -> Installed | None:
        """Another enforced defence of the same finding whose policy denied a request. A finding may
        have several patches that match the same request (two fields, either of which gives the
        attack away, are two predicates), and the gateway answers with the first policy that
        matches: the request is stopped by the finding's defence, if not by this part of it."""
        if not outcome.blocked_by_sentry or not outcome.denied_by_policy:
            return None
        for other in self.run.installed.values():
            if (other is not inst and other.spec.name != inst.spec.name and other.state == ENFORCED and other.policy_id
                    and finding in other.spec.finding_ids and self._ours(outcome, other)):
                return other
        return None

    def _gives_up(self, run: Run, have: Installed, want: Accepted | None) -> bool:
        """Whether the wanted set would take a defence's patch off and put none in its place: a patch
        that is in force, or one that waits for the operator. That is done where the patch is known
        to deny legitimate use. Otherwise it is the team giving up, which once took every patch of a
        finding off because Sentry had no preview to give that hour."""
        if not have.action_id or not (have.state == ENFORCED or have.awaiting_operator):
            return False
        if want is not None and want.spec.virtual_patch is not None:
            return False
        return not self._overblocking(run, [have])

    def _costs_accepted(self, spec: DefenseSpec) -> bool:
        if any(not item.get("accepted") for item in self._found_of(spec)):
            # Found out, not declared: nobody accepted it in advance, whatever is accepted in advance of what defences
            # declare, and whatever the operator accepted of this defence before it was found.
            return False
        return not spec.availability_costs or self.cfg.accept_availability_costs or spec.name in self.run.accepted_costs

    def _found_of(self, spec: DefenseSpec) -> list[dict[str, Any]]:
        """What this defence, at this revision, was found to deny of legitimate use. A later revision is another
        patch: Loop's check holds it to the same requests, which stand for legitimate use from the moment they
        were reported, and it says itself what it denies."""
        return [item for item in self.run.found_costs.get(spec.name, ()) if int(item.get("revision") or spec.revision) == spec.revision]

    def _found_costs(self, spec: DefenseSpec) -> list[dict[str, Any]]:
        """The costs a defence was found to have, in the form of a declared one, for the receipt and the operator."""
        return [{"denies": item["request"], "reason": f"Drost Adversarial reported it as legitimate use while it attacked {item['finding']} "
                 f"in round {item['round']}, and this patch denies it. The request is in that validation's `legitimate_denials`.",
                 "samples": [], "found": True, "accepted": bool(item.get("accepted"))} for item in self._found_of(spec)]

    def _found(self, run: Run, inst: Installed) -> list[dict[str, Any]]:
        """What the red team reported as legitimate use that this enforced patch denies as it stands, and that nobody
        accepted (as `_overblocking` counts it), each request with its record: from the latest validation of every finding."""
        name = f"{inst.spec.name}@{inst.spec.revision}"
        in_force = {f"{other.spec.name}@{other.spec.revision}" for other in run.installed.values() if other.state == ENFORCED}
        out: dict[str, dict[str, Any]] = {}
        for items in run.validations.values():
            last = items[-1] if items else None
            for denial in (last.legitimate_denials if last else ()):
                if denial.exchange is None or any(other in in_force for other in denial.accepted):
                    continue
                if name in denial.denied_by and name not in denial.accepted:
                    record = denial.exchange.to_dict()
                    out.setdefault(json.dumps(record, sort_keys=True), {
                        "request": _said(denial.exchange), "exchange": record, "finding": last.finding_id, "round": last.round,
                        "revision": inst.spec.revision, "accepted": False})
        return list(out.values())

    async def _hold_back(self, run: Run, overblocked: dict[str, list[str]]) -> None:
        """The rounds are over, and these enforced patches deny what the red team reported as legitimate use, which
        nobody accepted. A patch found to deny legitimate use is taken off until the operator accepts it. What it
        was found to deny is recorded first, as its cost, so that a run cut short here takes the patch off when it
        is next taken up; then the patch is taken off (`_take_off`)."""
        for name in overblocked:
            have = run.installed.get(name)
            if have is None or have.state != ENFORCED:
                continue
            known = {json.dumps(item["exchange"], sort_keys=True) for item in run.found_costs.get(name, ())}
            if not (new := [item for item in self._found(run, have) if json.dumps(item["exchange"], sort_keys=True) not in known]):
                continue
            run.found_costs.setdefault(name, []).extend(new)
            self._checkpoint(phase="install")
            await self._take_off(run, have)
            self._checkpoint(phase="install")

    async def _take_off(self, run: Run, have: Installed) -> None:
        """Take an enforced patch off because it denies legitimate use nobody accepted, and leave its defence
        waiting for the operator. Its action is revoked, and nothing else is asked of Sentry: no preview, of which
        there may be none to have this hour, and no second installation. Every minute it stays is a minute of
        legitimate requests denied. Its detection rule stays. If Sentry does not take the revocation, the patch is
        left recorded as in force, which it is, and the next time the run is taken up it is taken off again."""
        denies = "; ".join(self._overblocking(run, [have])[:4]) or "; ".join(item["request"] for item in self._found_of(have.spec) if not item.get("accepted"))
        accept = f"`drost-loop accept --run {self.run_id} --defense {have.spec.name}`"
        try:
            async with self._taking_over(have):  # not while it is being renewed: what is taken off is the action in force
                try:
                    await asyncio.to_thread(self.sentry.revoke_action, have.action_id, "it denies legitimate requests that the operator has not accepted")
                except Exception as err:  # noqa: BLE001  it is said, and it is tried again
                    have.notes.append(f"The patch denies legitimate requests that nobody accepted ({denies}) and could not be taken off "
                                      f"({type(err).__name__}: {err}): action {have.action_id} is still in force. Resume the run to take it off, "
                                      f"or accept what it denies with {accept}.")
                    return
                have.action_id = have.mode = ""
                have.state, have.awaiting_operator, have.action_state = DETECTING, True, "revoked"
        finally:
            run.replacing.discard(have.spec.name)
        have.notes.append(f"The patch that was in force was taken off: it denied legitimate requests already ({denies}), which nobody had "
                          f"accepted. Nothing blocks for this defence until the operator accepts that: {accept}. Its detection rule stays.")

    async def _bring_up(self, run: Run) -> set[str]:
        """Install every defence of the wanted set that is not installed as wanted, and take off
        what is no longer in the set. Returns the defences that went in now."""
        result, fresh = run.result, set()
        for name, have in list(run.installed.items()):
            want = result.defenses.get(name)
            if not self._gives_up(run, have, want):
                continue
            # The team gave a patch up: its revision only detects, or the defence is gone from the set. A patch is
            # taken off for what it costs, or because a better one takes its place. Not for what it fails to stop.
            what = f"Revision {want.spec.revision} of `{name}` only detects" if want is not None else f"The team took `{name}` out of the set of defences"
            stands = ("is in force and still stops what it stops" if have.state == ENFORCED
                      else "waits for the operator, who may still accept it")
            note = (f"{what}. Its patch was not taken off for that: it {stands}, and nothing shows that it denies legitimate use. To take off a "
                    f"patch for what it does not stop is the operator's decision (`on_exhausted_bypass`, or revoking action {have.action_id} on Sentry).")
            if note not in have.notes:
                have.notes.append(note)
            result.defenses[name] = have.accepted
            result.changed.discard(name)
            result.removed.discard(name)
        for name in self._order(result.defenses):
            want, have = result.defenses[name], run.installed.get(name)
            again = ""  # a second installation of the same revision: what sets its actions apart from the first's
            if have is not None and have.spec.revision == want.spec.revision and have.spec.behaviour_digest() == want.spec.behaviour_digest():
                if have.state == ENFORCED and not self._costs_accepted(want.spec):
                    # Found to deny legitimate use, and still in force: taking it off was cut short, or Sentry did not take it.
                    await self._take_off(run, have)
                    self._checkpoint(phase="install")
                    continue
                if not (have.awaiting_operator and self._costs_accepted(want.spec)):
                    continue
                # The operator accepted its cost: the patch that waited gives way to an enforced one.
                if have.action_id:
                    await self._revoke_action(have.action_id, "its cost was accepted: it is installed again, to be enforced", have)
                have = None
                # Each time a patch was taken off for what it was found to deny, the installation that follows is another.
                again = f"a{found}" if (found := len(self._found_of(want.spec))) else ""
            before = have
            try:
                run.installed[name] = now = await self._install(want, previous=have, again=again)
            finally:
                run.replacing.discard(name)  # the record holds what stands now: the revision, or the defence as it was
            if now is not before:
                fresh.add(name)
            self._checkpoint(phase="install")
        for name in [name for name in run.installed if name not in result.defenses]:
            async with run.renewing:  # not while it is being renewed: what is taken off is the action that is in force
                gone = run.installed.pop(name)
            await self._release(gone, "no longer in the set of defences")
        run.engagement.standing({name: inst.accepted for name, inst in run.installed.items()})
        return fresh

    def _causes(self, run: Run, finding: str) -> set[str]:
        """The requests of a finding's proof, and of the sequences that got past, that may bring its
        effect about, by their labels. In a sequence that holds a request which is more than a plain
        read, the plain reads are where the red team looked for the effect (it reads back what it
        stored), and the others cause it. In a sequence of plain reads only, the flaw is that the
        route answers, and each of them is the attack."""
        engagement = run.engagement
        sequences = [("exploit", self.bundle.finding(finding).exploit_sequence)]
        sequences += [(f"bypass{k}", sequence) for k, sequence in enumerate(engagement.team.bypasses.get(finding, []) if engagement is not None else [], 1)]
        out = set()
        for prefix, sequence in sequences:
            reads = [variants.plain_read(exchange) for exchange in sequence]
            out |= {f"exploit:{at}" if prefix == "exploit" else f"{prefix}:{finding}:{at}" for at, read in enumerate(reads) if not read or all(reads)}
        return out

    @staticmethod
    def _stops(inst: Installed, finding: str) -> set[str]:
        """The requests of a finding's proof and of the sequences that got past that a defence's patch matches, by their labels."""
        check = inst.accepted.check
        return {f"exploit:{at}" for at in check.matched.get(finding, [])} | {
            label for label in check.stops if (found := _BYPASS_LABEL.match(label)) and found.group(2) == finding}

    def _only_looks(self, run: Run, inst: Installed, finding: str) -> bool:
        """Whether all that a defence's patch stops of a finding is the reading back of what the
        attack stored. Such a patch adds nothing against the attack itself, which is stopped where
        it goes in or not at all: whether it is in force says nothing of how the finding stands."""
        stops = self._stops(inst, finding)
        return bool(stops) and not stops & self._causes(run, finding)

    @staticmethod
    def _owed(run: Run) -> set[str]:
        """The findings whose last validation is no verdict: the attack was not made or gave no answer
        (`not_validated`), or was cut short before it was complete (`inconclusive`). Neither says
        that the patch held or that it did not."""
        return {finding for finding, items in run.validations.items() if items and items[-1].verdict in (VALIDATION_NOT_RUN, "inconclusive")}

    def _attackable(self, run: Run, findings: list[str]) -> list[str]:
        """Of these findings, the ones to attack now. A finding is not attacked while a patch that
        waits for the operator is the only one of its patches that stops some request of its proof,
        or of a sequence that got past, that may cause its effect (`_causes`): the red team attacks
        a finding, not a patch, and gets past where that patch is not yet in force. That is known
        without asking, and a verdict of `shield_bypassed` for it would send the team to revise
        defences that have no fault. Where what is enforced stops all that the waiting patch stops,
        the attack says something, and is made."""
        out = []
        for finding in findings:
            covering = [inst for inst in run.installed.values() if finding in inst.spec.finding_ids]
            enforced = set().union(*(self._stops(inst, finding) for inst in covering if inst.state == ENFORCED))
            causes = self._causes(run, finding)
            waiting = [inst for inst in covering if inst.awaiting_operator and (self._stops(inst, finding) & causes) - enforced]
            if not waiting:
                out.append(finding)
                continue
            for inst in waiting:
                note = (f"{finding} is not attacked while this patch waits for the operator: it alone stops a request of the finding's "
                        "proof, so until it is in force an attack gets past there, which says nothing of the patches that are in force.")
                if note not in inst.notes:
                    inst.notes.append(note)
        return out

    def _counted(self, run: Run, finding: str) -> bool:
        """Whether this round already has a verdict on the finding that still stands: one reached
        against the actions that are in force now."""
        enforced = [inst for inst in run.installed.values() if inst.state == ENFORCED and finding in inst.spec.finding_ids]
        for item in reversed(run.validations.get(finding, [])):
            if item.round == run.round and item.verdict in ("shield_held", "shield_bypassed"):
                return not item.action_ids or _on_these(item.action_ids, enforced)
        return False

    def _decided_validations(self, run: Run, finding: str) -> int:
        return sum(1 for item in run.validations.get(finding, ()) if item.verdict in ("shield_held", "shield_bypassed"))

    async def _rounds(self, run: Run, fresh: set[str]) -> None:
        """Validate, and revise what was bypassed, until nothing is, or the rounds are used up."""
        cfg, bundle = self.cfg, self.bundle

        def went_in(names: Iterable[str]) -> set[str]:
            wanted = run.result.defenses
            return {name for name in names if name in run.installed and name in wanted
                    and run.installed[name].spec.revision == wanted[name].spec.revision}

        if run.synthesis_round > run.round:  # a revision had been accepted, and the round had not yet moved on
            run.round, base = run.synthesis_round, went_in(run.result.changed)
        elif run.pending is None:
            base = set(run.installed) if run.round == 1 else went_in(run.result.changed)
        else:
            base = set()
        # And what the run still owes a verdict: taken up again, or sent on by the operator's acceptance of a
        # patch, it attacks again what its last attempt left undecided. Where there is nobody to attack, nothing
        # is owed that asking again would settle.
        can_attack = self.custom_bypass_verifier is not None or self.adversarial is not None
        wanted = set(run.pending or []) | set(self._enforced_findings(run.installed, base | fresh)) | (self._owed(run) if can_attack else set())
        run.pending = [finding for finding in self._enforced_findings(run.installed, set(run.installed))
                       if finding in wanted and not self._counted(run, finding)]
        while True:
            run.pending = self._attackable(run, list(run.pending or []))
            just_validated = set(run.pending)
            if run.pending:
                self._checkpoint(phase="validate")
                async with self._kept_alive(run):
                    await self._validate(run, list(run.pending), run.round)
                    # An attack that came back with no answer at all (the red team's own machinery timed out) is
                    # asked for again, before the round is closed over a finding nobody looked at.
                    for _again in range(max(0, cfg.validation_retries)):
                        if not (unanswered := [finding for finding in run.pending if finding in run.unanswered]):
                            break
                        log.warning("validation round %d: no answer on %s; asked for again", run.round, ", ".join(unanswered))
                        await self._validate(run, unanswered, run.round)
                run.pending = []
                self._checkpoint(phase="validate")
            latest = [items[-1] for items in run.validations.values() if items]
            report = ValidationReport(bundle.engagement_id, bundle.target_id, run.round, tuple(latest))
            # A revision is called for by a way past, and by a patch that denies what the red team reports as
            # legitimate use: the finding held, and it cannot be verified as it stands.
            overblocked = self._overblocked(run)
            if not report.bypassed() and not overblocked:
                return
            what = "; ".join(filter(None, [
                "Drost Adversarial still gets past: " + ", ".join(report.bypassed()) if report.bypassed() else "",
                "these patches deny requests reported as legitimate use: " + ", ".join(sorted(overblocked)) if overblocked else ""]))
            revise_report, revise_overblocked = report, overblocked
            if run.round >= cfg.max_rounds:
                open_findings = {finding for finding in just_validated if self._decided_validations(run, finding) < cfg.max_rounds}
                revise_overblocked = {
                    name: said for name, said in overblocked.items()
                    if (inst := run.installed.get(name)) is not None and (set(inst.spec.finding_ids) & open_findings)
                }
                revise_report = ValidationReport(
                    bundle.engagement_id, bundle.target_id, run.round,
                    tuple(item for item in latest if item.finding_id in open_findings or item.verdict != "shield_bypassed"),
                )
                if not revise_report.bypassed() and not revise_overblocked:
                    note = f"After {run.round} round(s) of validation {what}."
                    if note not in run.notes:
                        run.notes.append(note)
                    await self._hold_back(run, overblocked)
                    return
                what = "; ".join(filter(None, [
                    "Drost Adversarial still gets past: " + ", ".join(revise_report.bypassed()) if revise_report.bypassed() else "",
                    "these patches deny requests reported as legitimate use: " + ", ".join(sorted(revise_overblocked)) if revise_overblocked else ""]))
            log.warning("validation round %d: %s; the team revises", run.round, what)
            self._checkpoint(phase="revise")
            async with self._kept_alive(run):  # a revision can take longer than a patch lasts
                run.result = await run.engagement.revise(revise_report, revise_overblocked)
            run.synthesis_round = run.engagement.round
            run.notes += run.result.notes
            self._checkpoint(phase="install")
            if not run.result.changed and not run.result.removed:
                run.notes.append(f"The revision after validation round {run.round} changed no defence that the validation called to be revised.")
                await self._hold_back(run, overblocked)
                return
            async with self._kept_alive(run):  # as for the first installation: what is in force stays so meanwhile
                await self._bring_up(run)
            run.round += 1
            # What the revision changed is attacked, and with it what an earlier round left without a verdict.
            owed = self._owed(run)
            run.pending = [finding for finding in self._enforced_findings(run.installed, set(run.installed))
                           if finding in owed or finding in self._enforced_findings(run.installed, went_in(run.result.changed))]
            self._checkpoint(phase="validate")
            if not self._attackable(run, list(run.pending)):
                return

    # ------------------------------------------------------------------ checkpointing

    def _checkpoint(self, *, phase: str | None = None, status: str = RUNNING, failure: str = "") -> None:
        run = self.run
        if phase is not None:
            run.phase = phase
        if self.runs_dir is None or run.engagement is None:
            return
        result = run.result
        RunCheckpoint(
            run_id=self.run_id, case_id=run.engagement.case_id, bundle=self.bundle, status=status, phase=run.phase, round=run.round,
            synthesis_round=run.synthesis_round, baseline_blocked=sorted(self.baseline.blocked), baseline_unanswered=sorted(self.baseline.unanswered),
            accepted_texts={name: {"text": accepted.text, "revision": accepted.spec.revision} for name, accepted in (result.defenses.items() if result else ())},
            changed=sorted(result.changed) if result else [], removed=sorted(result.removed) if result else [],
            unaddressed=dict(result.unaddressed) if result else {}, uncovered=dict(result.uncovered) if result else {},
            model_calls=result.model_calls if result else 0, final_message=result.final_message if result else "",
            report=result.report if result else "",
            installed={name: self._snapshot(inst) for name, inst in run.installed.items()},
            validations={finding: list(items) for finding, items in run.validations.items() if items},
            pending=list(run.pending) if run.pending is not None else None, accepted_costs=sorted(run.accepted_costs),
            found_costs={name: list(items) for name, items in run.found_costs.items()},
            notes=list(run.notes), failure=failure,
        ).save(self.runs_dir)

    def _snapshot(self, inst: Installed) -> InstalledSnapshot:
        return InstalledSnapshot(
            name=inst.spec.name, accepted_text=inst.accepted.text, revision=inst.spec.revision, state=inst.state, rule_id=inst.rule_id,
            action_id=inst.action_id, mode=inst.mode, policy_id=inst.policy_id, policy_revision=inst.policy_revision,
            action_state=inst.action_state, sentry_verification=inst.sentry_verification, preview_id=inst.preview_id,
            preview_state=inst.preview_state, protected_violations=inst.protected_violations, incident_id=inst.incident_id,
            expires_at=inst.expires_at, awaiting_operator=inst.awaiting_operator, same_patch=list(inst.same_patch),
            live={finding: asdict(check) for finding, check in inst.live.items()}, notes=list(inst.notes))

    async def _observe(self, installed: dict[str, Installed]) -> None:
        """Ask Sentry how each action stands now: its state, when it expires, and what Sentry's own
        probes through the gateway found. It is recorded as Sentry's word, beside what Loop itself saw."""
        for inst in installed.values():
            if not inst.action_id:
                continue
            try:
                self._seen(inst, await asyncio.to_thread(self.sentry.get_action, inst.action_id))
            except Exception as err:  # noqa: BLE001  the receipt says that Sentry was not heard
                inst.notes.append(f"Sentry could not be asked how action {inst.action_id} stands ({type(err).__name__}: {err}).")

    async def _left_open(self, run: Run) -> LeftOpen:
        """What the enforced defences leave open, against every sequence that ever got past."""
        if run.engagement is None:
            return LeftOpen()
        try:
            return await run.engagement.left_open({name: inst.accepted for name, inst in run.installed.items() if inst.state == ENFORCED},
                                                  [item for items in run.validations.values() for item in items])
        except Exception as err:  # noqa: BLE001  the receipts are written all the same, and say what is missing
            log.exception("what the defences leave open could not be worked out")
            run.notes.append(f"What the installed defences leave open could not be worked out ({type(err).__name__}: {err}).")
            return LeftOpen()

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
        policy that is not this defence's (`inst`): they are somebody else's doing. A control the
        defence declares as a cost, which the operator accepted, is expected to be denied and is
        not counted against it."""
        controls = self._controls()
        accepted_costs = inst.spec.cost_samples() if inst is not None else set()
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
                elif label not in accepted_costs:
                    regressed.append(label)
                continue
            passed += 1
        return len(controls), passed, regressed, elsewhere

    # ------------------------------------------------------------------ installing one defence

    async def _install(self, accepted: Accepted, previous: Installed | None, again: str = "") -> Installed:
        """Install a defence, or the revision of one that is installed (`previous`). `again` sets apart a second
        installation of the same revision (a patch taken off for what it was found to deny, and put back once the
        operator accepted that): its actions are new ones, not the first installation's, which Sentry would
        otherwise hand back for the same idempotency key.

        Returns the defence as it now stands on Sentry. A revision that cannot be put in place
        leaves the installed defence exactly as it was, and that is what is returned, with the
        reason. Whatever goes wrong stays with this defence: the others are installed all the same.
        """
        spec, cfg = accepted.spec, self.cfg
        inst = Installed(accepted)
        if accepted.spec.virtual_patch is not None and (block := route_block(accepted.spec.virtual_patch.predicate)):
            inst.notes.append(f"`{accepted.spec.name}` has no condition but the route: it denies {block}, whatever the request carries.")
        for finding, why in (getattr(accepted.check, "admitted", None) or {}).items():
            inst.notes.append(f"`{accepted.spec.name}` matches no request of {finding}'s proof. It is installed for {finding} because {why}. "
                              "It has not been tested against an attack on its own route.")
        replaced = False  # the revision's patch has taken the place of the installed one
        simulated_id = ""
        try:
            if spec.virtual_patch is not None and previous is None and cfg.verify_live_before_patch:
                await self._already_blocked(inst)
            rule = await asyncio.to_thread(self._create_detection_rule, spec)
            inst.rule_id = str(rule["rule_id"])

            if spec.virtual_patch is None:
                if previous is not None:
                    async with self._taking_over(previous):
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
            simulated = await asyncio.to_thread(self._create_action, spec, inst.preview_id, "simulate", f"r{spec.revision}-sim" + (f"-{again}" if again else ""), None)
            simulated_id = str(simulated["action_id"])
            if await self._wait_applied(simulated_id) is None:
                await self._revoke_action(simulated_id, "the gateway did not take the simulated policy", inst)
                inst.notes.append("The gateway did not acknowledge the patch in simulate mode, so it was not enforced.")
                return await self._not_installed(inst, previous, FAILED)
            if cfg.desired_mode == "simulate":
                if previous is not None:
                    async with self._taking_over(previous):
                        await self._release(previous, f"superseded by revision {spec.revision} of {spec.name}")
                inst.action_id, inst.mode, inst.state = simulated_id, "simulate", SIMULATED
                self._seen(inst, await asyncio.to_thread(self.sentry.get_action, simulated_id))
                return inst
            if not self._costs_accepted(spec):
                # Enforcing it denies legitimate requests, as its own defence says. That is the
                # operator's decision: until it is made, the patch denies nothing.
                costs = "; ".join([cost.denies for cost in spec.availability_costs] + [item["denies"] for item in self._found_costs(spec) if not item["accepted"]])
                # The patch in force may be the one that denies them: it was installed before anyone knew, and the red
                # team then saw it deny legitimate use. It is in the place of a patch that said so from the start.
                denies_now = self._overblocking(self.run, [previous]) if previous is not None and previous.state == ENFORCED else []
                if previous is not None and previous.state == ENFORCED and not denies_now:
                    await self._revoke_action(simulated_id, "its cost awaits the operator", inst)
                    inst.notes.append(f"It denies legitimate requests ({costs}), which the operator has not accepted. "
                                      f"Accept with `drost-loop accept --run {self.run_id} --defense {spec.name}`.")
                    previous.held_back = tuple(cost.to_dict() | {"revision": spec.revision} for cost in spec.availability_costs)
                    return await self._not_installed(inst, previous, SIMULATED)
                inst.action_id, inst.mode, inst.state, inst.awaiting_operator = simulated_id, "simulate", SIMULATED, True
                self._seen(inst, await asyncio.to_thread(self.sentry.get_action, simulated_id))
                inst.notes.append(f"The patch is installed in simulate mode and denies nothing. Enforcing it denies legitimate requests: "
                                  f"{costs}. That is the operator's to accept: `drost-loop accept --run {self.run_id} --defense {spec.name}`.")
                if denies_now:
                    # A patch that denies legitimate use is enforced when the operator has accepted that, whenever it
                    # was found out: the one in force is taken off, and the finding waits with its revision.
                    async with self._taking_over(previous):
                        await self._revoke_action(previous.action_id, "it denies legitimate requests that the operator has not accepted", inst)
                    await self._retire_rule(previous, inst)
                    inst.notes.append("The patch that was in force was taken off: it denied legitimate requests already ("
                                      + "; ".join(denies_now[:4]) + "), which nobody had accepted. Nothing blocks for this defence "
                                      "until the operator accepts.")
                await self._confirm_detection(inst)
                return inst

            if await self._preview(spec, inst) is None:  # Sentry's view may have changed while the patch was simulated
                await self._revoke_action(simulated_id, "the preview before enforcing refused the patch", inst)
                return await self._not_installed(inst, previous, REJECTED)
            # Enforce. A revision replaces the patch that is in force; a first installation promotes
            # the simulated one. Either way it is the next revision of one policy, put in place in one step.
            # The action in force is read at this moment and not before: while the revision was previewed and
            # simulated, which can take long, it was kept in force as every patch is, and may have been renewed.
            async with self._taking_over(previous):
                in_force = previous.action_id if previous is not None and previous.mode == "enforce" and previous.action_id else ""
                enforced_id = await self._enforce(spec, inst, renews=in_force or simulated_id, again=again)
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
            self._seen(inst, applied)
            self._granted(inst)
            await asyncio.sleep(cfg.policy_sync_wait_seconds)
            await self._check_on_the_wire(inst)
        except Exception as err:  # noqa: BLE001  one defence failing must not stop the others
            if not isinstance(err, PreviewLimited):
                log.exception("defence %s could not be installed", spec.name)
            said = f"{err.status} {err.code}: {err.message}" if isinstance(err, SentryError) else str(err) if isinstance(err, PreviewLimited) \
                else f"{type(err).__name__}: {err}"
            inst.notes.append(f"Installation stopped: {said}")
            if not replaced:
                if simulated_id and inst.action_id != simulated_id:
                    await self._revoke_action(simulated_id, "installation stopped", inst)
                return await self._not_installed(inst, previous, FAILED)
            inst.state = FAILED
        return inst

    @contextlib.asynccontextmanager
    async def _taking_over(self, previous: Installed | None):
        """The moment a defence's installed action is replaced or taken off. A renewal that is under
        way finishes first, so that the action named here is the one that is in force; and none
        of this defence begins afterwards, until the run's record holds what took its place. Without
        this a renewal and a replacement of one action cross: Sentry refuses to renew what was just
        renewed, the new patch is installed beside it, and the renewed action is left in force
        with nothing to answer for it."""
        async with self.run.renewing:
            if previous is not None:
                self.run.replacing.add(previous.spec.name)
            yield

    async def _not_installed(self, inst: Installed, previous: Installed | None, state: str) -> Installed:
        """The defence did not go in. A first installation is left in that state, with its detection
        rule if it has one. A revision is backed out: its rule is taken off again, and the installed
        defence stands exactly as it was, with the reason on it."""
        if previous is None:
            inst.state = state
            return inst
        if inst.rule_id and inst.rule_id != previous.rule_id:  # a second installation of the same revision shares its rule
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

    async def _fresh_preview(self, spec: DefenseSpec, wait_seconds: float = 0.0) -> dict[str, Any]:
        """A preview of a defence's patch that an action can be created under now. Raises `SentryError`."""
        engagement = self.run.engagement
        if engagement is None:  # no engagement is open (`drost-loop renew`): Sentry is asked outright
            return await asyncio.to_thread(self.sentry.preview_action,
                                           {"type": "gateway.request_deny", "target": spec.target_id, "deny": spec.virtual_patch.predicate})
        return await engagement.previews.fresh(spec.virtual_patch.predicate, wait_seconds=wait_seconds, every=self.cfg.preview_retry_seconds)

    async def _preview(self, spec: DefenseSpec, inst: Installed) -> dict[str, Any] | None:
        """Sentry's impact preview. Returns it, or None when it refuses the patch. Where Sentry has no
        preview to give this hour, that is no refusal of the patch: it is waited for, and if it does
        not come the installation stops, to be taken up again (`PreviewLimited`)."""
        try:
            preview = await self._fresh_preview(spec, self.cfg.preview_wait_seconds)
        except SentryError as err:
            if rate_limited(err):
                raise PreviewLimited(f"Sentry gave no preview of the patch in {int(self.cfg.preview_wait_seconds)} s: its hourly limit on previews "
                                     f"of a body clause was reached ({err.message}). Nothing is wrong with the patch. Resume the run "
                                     f"(`drost-loop run --resume {self.run_id}`) to install it, or raise the target's "
                                     "`body_inspection.max_body_previews_per_hour`") from err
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

    async def _enforce(self, spec: DefenseSpec, inst: Installed, *, renews: str, again: str = "") -> str:
        """Create the enforced action as the renewal of `renews`. Returns its id."""
        suffix = f"r{spec.revision}-enf" + (f"-{again}" if again else "")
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
            sent = blocked = shared = other = errors = 0
            if inst.state == ENFORCED:
                sequence = self.bundle.finding(finding).exploit_sequence
                for at in inst.accepted.check.matched.get(finding, []):
                    outcome = await self._replay_current(sequence[at], inst)
                    sent += 1
                    if not outcome.answered:
                        errors += 1
                    elif self._ours(outcome, inst):
                        blocked += 1
                    elif (sibling := self._sibling(outcome, inst, finding)) is not None:
                        shared += 1
                        inst.notes.append(f"Request {at} of {finding}'s exploit is denied by `{sibling.spec.name}`, another defence of this "
                                          "finding, whose policy the gateway reaches first. The finding's defence stops the request; "
                                          f"`{spec.name}`'s own policy was not itself seen to deny it.")
                    elif outcome.blocked_by_sentry:
                        other += 1
                        inst.notes.append(f"Request {at} of {finding}'s exploit was denied by Sentry ({outcome.sentry_decision}), but not by "
                                          f"this defence's policy {inst.policy_id} at revision {inst.policy_revision}: that does not show "
                                          "that this patch blocks it.")
                    else:
                        answer = f"Sentry answered {outcome.sentry_decision!r}" if outcome.sentry_origin else "the application answered"
                        inst.notes.append(f"The gateway did not deny request {at} of {finding}'s exploit (status {outcome.status}; {answer}), "
                                          "which Sentry's matcher says the patch matches.")
            again, still = (await self._replay_earlier_bypasses(inst, finding)) if inst.state == ENFORCED else (0, 0)
            inst.live[finding] = LiveCheck(exploit_replays=sent, exploit_replays_blocked=blocked, exploit_replays_blocked_by_sibling=shared,
                                           exploit_replays_blocked_elsewhere=other,
                                           exploit_replay_errors=errors, benign_controls=total, benign_controls_passed=passed,
                                           earlier_bypasses_replayed=again, earlier_bypasses_still_open=still)
        inst.incident_id = await self._wait_for_incident(spec.target_id, spec.detection_rule.rule_name)

    async def _replay_earlier_bypasses(self, inst: Installed, finding: str) -> tuple[int, int]:
        """Replay the requests that got past this finding's defences in earlier rounds and that the
        matcher says this patch now matches. Each must be denied by this patch's policy. Only
        those are sent: a request no patch matches would reach the application as an attack.
        Returns how many were sent and how many were not denied."""
        engagement = self.run.engagement
        sequences = engagement.team.bypasses.get(finding, []) if engagement is not None else []
        sent = still = 0
        for label in sorted(inst.accepted.check.stops):
            found = _BYPASS_LABEL.match(label)
            if not found or found.group(2) != finding:
                continue
            k, at = int(found.group(1)), int(found.group(3))
            if k > len(sequences) or at >= len(sequences[k - 1]):
                continue
            outcome = await self._replay_current(sequences[k - 1][at], inst)
            if not outcome.answered:
                continue
            sent += 1
            if not self._ours(outcome, inst) and self._sibling(outcome, inst, finding) is None:
                still += 1
                inst.notes.append(f"Request {at} of the sequence that got past {finding}'s defence in an earlier round was not denied by "
                                  f"this patch on the wire (status {outcome.status}), though Sentry's matcher says the patch matches it.")
        return sent, still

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

    # ------------------------------------------------------------------ lifetime

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    async def _renew_if_short(self, inst: Installed, need: float, why: str) -> bool:
        """Renew an enforced patch that has less than `need` seconds left, unless it has nearly all
        the time a patch is given here: a fresh one gains nothing by being renewed."""
        expires = _when(inst.expires_at)
        if inst.state != ENFORCED or not inst.action_id or expires is None:
            return False
        left = (expires - self._now()).total_seconds()
        if left >= need or left >= 0.9 * (inst.granted_seconds or inst.spec.virtual_patch.duration_seconds):
            return False
        return await self._renew(inst, f"it would expire in {max(0, int(left))} s, {why}")

    @contextlib.asynccontextmanager
    async def _kept_alive(self, run: Run):
        """While the body runs, keep what the run has enforced in force. A validation of several
        findings, a revision by the team and an installation that waits for a preview each take
        longer than a patch may last, and a patch that runs out meanwhile leaves its findings open
        until somebody notices.

        A defence that is being revised is kept in force like any other until the moment its
        revision takes its place (`_taking_over`): the wait is before that moment, not after."""
        stop = asyncio.Event()

        async def keep() -> None:
            every = max(0.01, self.cfg.keep_alive_seconds)
            while True:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(stop.wait(), timeout=every)
                if stop.is_set():
                    return
                try:
                    async with run.renewing:
                        renewed = False
                        for inst in list(run.installed.values()):
                            if inst.spec.name in run.replacing:
                                continue  # its action has been replaced or is being taken off: it is not this record's to renew
                            renewed |= await self._renew_if_short(inst, max(self.cfg.renew_margin_seconds, 3 * every), "while the run was still at work")
                        if renewed:
                            self._checkpoint()
                except Exception as err:  # noqa: BLE001  the run goes on; a patch that expires is said to have, on its receipt
                    log.warning("keeping the patches in force: %s: %s", type(err).__name__, err)

        task = asyncio.create_task(keep())
        try:
            yield
        finally:
            # Not cancelled: a renewal that is under way is finished, so that no action is left that the run does not know.
            stop.set()
            await task

    async def _renew(self, inst: Installed, why: str) -> bool:
        """Put a fresh action in the place of a defence's action, with the same patch: the next
        revision of the same policy, in one step. Returns whether it was done."""
        spec = inst.spec
        try:
            preview = await self._fresh_preview(spec)
            action = await asyncio.to_thread(self._create_action, spec, str(preview.get("preview_id") or ""), inst.mode,
                                             f"r{spec.revision}-renew", inst.action_id)
            applied = await self._wait_applied(str(action["action_id"]))
            if applied is None:
                raise RuntimeError("the gateway did not acknowledge the renewed action")
        except Exception as err:  # noqa: BLE001  the patch stands as it was, and the receipt says when it ends
            said = f"{err.status} {err.code}: {err.message}" if isinstance(err, SentryError) else f"{type(err).__name__}: {err}"
            note = f"The patch could not be renewed ({said}): it expires at {inst.expires_at}."
            if note not in inst.notes:  # it is tried again for as long as the run keeps its patches alive
                inst.notes.append(note)
            return False
        before = inst.action_id
        inst.action_id, inst.same_patch = str(action["action_id"]), (*inst.same_patch, before)
        self._seen(inst, applied)
        self._granted(inst)
        inst.notes.append(f"The patch was renewed ({why}): action {before} was replaced by {inst.action_id}, which expires at {inst.expires_at}.")
        return True

    async def renew_run(self, run_id: str) -> list[dict[str, Any]]:
        """`drost-loop renew`: renew every patch a finished run left in force. Returns, for each
        defence, what was done. The run's receipts are not rewritten: they say how each finding
        stood when the run ended. The checkpoint is, so that a later renewal finds the new actions."""
        ckpt = RunCheckpoint.load(self.runs_dir, run_id)
        self.run_id, self.bundle = ckpt.run_id, ckpt.bundle
        settings, done = self.synthesizer.settings, []
        for name, snap in ckpt.installed.items():
            entry: dict[str, Any] = {"defense": name, "action_id": snap.action_id, "mode": snap.mode}
            done.append(entry)
            if not snap.action_id:
                entry["renewed"], entry["why"] = False, "it has no action"
                continue
            action = await asyncio.to_thread(self.sentry.get_action, snap.action_id)
            if action.get("state") not in IN_FORCE:
                entry["renewed"], entry["why"] = False, f"its action is {action.get('state')}: resume the run to install it again"
                continue
            spec = DefenseSpec.from_file(
                json.loads(snap.accepted_text), bundle=ckpt.bundle, defense_id=defense_id(ckpt.bundle.engagement_id, name),
                revision=snap.revision, desired_mode=settings.desired_mode, duration_seconds=settings.duration_seconds, synthesizer_mode="renewal")
            inst = Installed(accepted=Accepted(spec, None, snap.accepted_text), state=snap.state, action_id=snap.action_id, mode=snap.mode or "enforce",
                             same_patch=tuple(snap.same_patch))
            entry["renewed"] = await self._renew(inst, "renewed by the operator")
            entry["why"] = "" if entry["renewed"] else inst.notes[-1]
            if entry["renewed"]:
                snap.action_id, snap.policy_revision, snap.expires_at, snap.action_state = inst.action_id, inst.policy_revision, inst.expires_at, inst.action_state
                snap.same_patch = list(inst.same_patch)
                snap.notes.append(inst.notes[-1])
                entry["action_id"], entry["expires_at"] = inst.action_id, inst.expires_at
        ckpt.save(self.runs_dir)
        return done

    # ------------------------------------------------------------------ validation

    def _covering(self, installed: dict[str, Installed], finding: str) -> list[Installed]:
        """The enforced defences that list a finding, the one that stops its own exploit first."""
        enforced = [inst for inst in installed.values() if inst.state == ENFORCED and finding in inst.spec.finding_ids]
        return sorted(enforced, key=lambda inst: (not inst.accepted.check.matched.get(finding), inst.spec.name))

    async def _in_force(self, defences: list[Installed]) -> tuple[tuple[str, ...], str]:
        """The actions of these defences, each with its policy revision, if every one is in force:
        otherwise, why one is not."""
        seen = []
        for inst in defences:
            try:
                action = await asyncio.to_thread(self.sentry.get_action, inst.action_id)
            except Exception as err:  # noqa: BLE001  not knowing is not knowing that it held
                return (), f"Sentry could not say how action {inst.action_id} stands ({type(err).__name__}: {err})"
            if action.get("state") not in IN_FORCE:
                return (), f"action {inst.action_id} of `{inst.spec.name}` is {action.get('state')}"
            seen.append(f"{inst.action_id}@{int(action.get('policy_revision') or 0)}")
        return tuple(sorted(seen)), ""

    async def _validate(self, run: Run, findings: list[str], round_: int) -> None:
        """Have Drost Adversarial attack these findings again, and record its verdict on each."""
        gate = asyncio.Semaphore(max(1, self.cfg.max_concurrent_validations))

        def record(item: FindingValidation) -> None:
            run.validations[item.finding_id] = [
                old for old in run.validations[item.finding_id]
                if old.round != round_ or (old.verdict in ("shield_held", "shield_bypassed") and old.action_ids and old.action_ids != item.action_ids)
            ] + [item]
            self._checkpoint(phase="validate")

        def none_for(finding: str, name: str, note: str) -> None:
            record(FindingValidation(finding, VALIDATION_NOT_RUN, round_, name, note=note[:600]))

        def summary_of(covering: list[Installed]) -> str:
            return "; ".join(
                f"Defense revision {inst.spec.revision} ({inst.spec.patchability_class}): "
                f"rule={inst.spec.detection_rule.rule_name}; rationale={inst.spec.rationale[:320]}"
                for inst in covering
            )

        async def finish(
            finding: str,
            covering: list[Installed],
            before: tuple[str, ...],
            began: dict[str, tuple[str, int]],
            verdict: BypassVerdict | None,
        ) -> None:
            name = covering[0].spec.name
            async with run.renewing:
                _after, gone = await self._in_force(covering)
            if verdict is None:
                return none_for(finding, name, "No Drost Adversarial endpoint is configured, so the patch was not attacked again.")
            if verdict.finding_id != finding:
                return none_for(finding, name, f"The verdict that came back is for {verdict.finding_id!r}.")
            # A patch renewed while it was attacked is the same patch, with no moment between the two actions: the
            # verdict is on it. One that expired, was taken off or was replaced by another revision is not.
            same = all(inst.spec.revision == began[inst.spec.name][1] and began[inst.spec.name][0] in (inst.action_id, *inst.same_patch) for inst in covering)
            if gone or not same:
                return none_for(
                    finding, name,
                    f"Drost Adversarial returned {verdict.verdict}, and it is not counted: the patch was not the same from before "
                    f"the attack to after it ({gone or 'its action or revision changed'}).",
                )
            said, note, flaws = verdict.verdict, "", ()
            if said == "shield_held" and not verdict.attempt_complete:
                said, note = "inconclusive", "The attempt was cut short before it was complete: that nothing got past so far is not a verdict."
            denials: tuple[LegitimateDenial, ...] = ()
            if verdict.legitimate_requests_denied:
                # What was on the wire, and was denied, is from now on a request no patch may deny without saying so:
                # the engagement takes it in with the verdict (`learn`), now and when the run is resumed.
                denials = await self._attribute(run, verdict.legitimate_requests_denied)
                note = (note + " " + self._denials_said(denials)).strip()
            if verdict.stored_state_triggered:
                note = (note + " " + _STORED_STATE.format(n=len(verdict.stored_state_triggered), requests=", ".join(
                    f"{x.method} {x.path}" for x in verdict.stored_state_triggered[:6]))).strip()
            if said == "shield_bypassed":
                flaws = await self._proof_flaws(covering, finding, verdict.winning_bypass_sequence)
                if flaws:
                    note = (note + f" Request(s) {', '.join(map(str, flaws))} of the winning sequence, as recorded, are denied by the "
                            "installed patch: the record of them is not the request that got through.").strip()
            item = FindingValidation(finding, said, round_, name, verdict.variants_tested_count, verdict.bypass_technique_summary,
                                     verdict.winning_bypass_sequence, verdict.attempt_id, note=note[:900],
                                     action_ids=tuple(entry.split("@")[0] for entry in before), inconsistent_requests=flaws,
                                     legitimate_requests_denied=len(verdict.legitimate_requests_denied), legitimate_denials=denials,
                                     stored_state_triggered=tuple(f"{x.method} {x.path}" for x in verdict.stored_state_triggered))
            run.engagement.learn(item)
            record(item)

        # A patch that runs short while it is attacked is renewed under the attack (`_kept_alive`). So before an
        # attack a patch is renewed only if it would not last until the run next looks at it. A renewal costs a
        # preview, of which Sentry gives a limited number an hour: renewing every patch before every attack, as
        # one must where nothing keeps them alive, spends them on patches that had most of their time left.
        if self.cfg.keep_alive_seconds > 0:
            need = max(self.cfg.renew_margin_seconds, 3 * self.cfg.keep_alive_seconds)
        else:  # nothing renews it later: it must last the longest Loop waits for a verdict, and a margin
            need = verdict_wait_seconds(self.cfg.bypass_max_duration_seconds) + self.cfg.renew_margin_seconds

        # Over the red-team protocol, every ready finding of the round is attacked together in one target-wide job.
        if self.custom_bypass_verifier is None and self.adversarial is not None and hasattr(self.adversarial, "run_round_bypass_verification"):
            async with run.renewing:
                seen_inst: set[str] = set()
                for finding in findings:
                    for inst in self._covering(run.installed, finding):
                        if inst.spec.name not in seen_inst:
                            seen_inst.add(inst.spec.name)
                            await self._renew_if_short(inst, need, "before a validation can end")
                self._checkpoint(phase="validate")

            ready: dict[str, tuple[list[Installed], tuple[str, ...], dict[str, tuple[str, int]]]] = {}
            for finding in findings:
                covering = self._covering(run.installed, finding)
                name = covering[0].spec.name
                async with run.renewing:
                    before, gone = await self._in_force(covering)
                if gone:
                    none_for(finding, name, f"The patch was not in force when the validation was to begin: {gone}.")
                    continue
                began = {inst.spec.name: (inst.action_id, inst.spec.revision) for inst in covering}
                run.unanswered.discard(finding)
                ready[finding] = (covering, before, began)

            if not ready:
                return
            proofs = [self.bundle.finding(finding) for finding in ready]
            summaries = {finding: summary_of(covering) for finding, (covering, _before, _began) in ready.items()}
            try:
                verdicts = await asyncio.to_thread(
                    self.adversarial.run_round_bypass_verification,
                    findings=proofs,
                    round_num=round_,
                    defense_summaries=summaries,
                    max_duration_seconds=self.cfg.bypass_max_duration_seconds,
                )
            except Exception as err:  # noqa: BLE001  no verdict is its own outcome: never a pass
                log.warning("validation round %d (%s) reached no verdict: %s", round_, ", ".join(ready), err)
                for finding, (covering, _before, _began) in ready.items():
                    run.unanswered.add(finding)
                    none_for(finding, covering[0].spec.name, f"{type(err).__name__}: {err}")
                return

            for finding, (covering, before, began) in ready.items():
                verdict = verdicts.get(finding)
                if verdict is None:
                    run.unanswered.add(finding)
                    none_for(finding, covering[0].spec.name, "No verdict came back for this finding.")
                    continue
                await finish(finding, covering, before, began, verdict)
            return

        async def one(finding: str) -> None:
            # One at a time, as configured, and each verdict is recorded before the next attack begins:
            # an interruption loses at most the validation that was running.
            async with gate:
                async with run.renewing:
                    for inst in self._covering(run.installed, finding):
                        await self._renew_if_short(inst, need, "before a validation can end")
                    self._checkpoint(phase="validate")
                await attack(finding)

        async def attack(finding: str) -> None:
            covering = self._covering(run.installed, finding)
            name = covering[0].spec.name
            proof = self.bundle.finding(finding)

            async with run.renewing:  # not while a renewal is half done: its old action is superseded before the new one is known
                before, gone = await self._in_force(covering)
            if gone:
                return none_for(finding, name, f"The patch was not in force when the validation was to begin: {gone}.")
            began = {inst.spec.name: (inst.action_id, inst.spec.revision) for inst in covering}
            run.unanswered.discard(finding)
            try:
                verdict = await self._bypass_verdict(proof, round_, covering[0].spec)
            except Exception as err:  # noqa: BLE001  no verdict is its own outcome: never a pass
                log.warning("validation of %s reached no verdict: %s", finding, err)
                run.unanswered.add(finding)
                return none_for(finding, name, f"{type(err).__name__}: {err}")
            await finish(finding, covering, before, began, verdict)

        await asyncio.gather(*(one(finding) for finding in findings))

    async def _attribute(self, run: Run, reported: tuple[HTTPExchange, ...]) -> tuple[LegitimateDenial, ...]:
        """What to make of the requests a verdict reports as legitimate use the shield denied.

        The red team sees a denial while it attacks one finding. Every patch of the run is in force
        at that moment, so the request is put to each of them: the patch that denies it is the one
        the denial is about, whichever finding was being attacked. Two kinds of request are
        evidence of nothing, and are set aside. One that cannot have been on the wire as it is
        recorded (a description where the body should be). And a request of a finding's own proof
        that a patch of the run is there to stop: to deny it is what the patch is for, whatever
        the request looks like to somebody who sends it without meaning harm.

        A defence may have said what its patch denies, and the operator accepted that. A request the
        patch denies for the same reason is that cost, and is recorded as accepted: it is not held
        against the defence again. The same reason, and not the same bytes: a live request never
        has the boundary, the wording or the object id of the sample the cost was declared with.
        The reason is how the patch comes to deny the request (`_denials`): by which of the ways
        its body clause can match, or, where it could not decide the request, for what cause. A
        request denied in a way no declared request was denied is another cost, which nobody
        accepted, and is held against the defence."""
        faults = [exchange.wire_fault() or self._own_proof(run, exchange) for exchange in reported]
        usable = [(at, exchange) for at, exchange in enumerate(reported) if not faults[at]]
        denied_by: dict[int, list[str]] = {at: [] for at, _exchange in usable}
        accepted: dict[int, list[str]] = {at: [] for at, _exchange in usable}
        samples = [exchange.sample(f"reported:{at}") for at, exchange in usable]
        tried = run.engagement.project.trial() if samples else None
        declared = {label: exchange for label, exchange in [*tried.benign, *((label, exchange) for label, exchange, _n in tried.traffic)]} if tried else {}
        for inst in run.installed.values():
            if inst.state != ENFORCED or not samples:
                continue
            agreed = bool(inst.spec.availability_costs) and self._costs_accepted(inst.spec)
            # A cost found out and then accepted is accepted as the requests it was found with stand.
            found = [HTTPExchange.from_dict(item["exchange"]) for item in self._found_of(inst.spec) if item.get("accepted")]
            # The requests the defence declared as its cost are put to the patch beside the reported ones: how the
            # patch denies each of them is what the operator accepted.
            costs = ([declared[label].sample(f"cost:{n}") for n, label in enumerate(sorted(inst.spec.cost_samples())) if label in declared] if agreed else []) \
                + [exchange.sample(f"cost:found:{n}") for n, exchange in enumerate(found)]
            agreed = agreed or bool(found)
            try:
                denials = await self._denials(inst.spec.virtual_patch.predicate, samples + costs)
            except Exception:  # noqa: BLE001  not knowing which patch denied it is said, not guessed
                continue
            if denials is None:
                continue
            agreed_to = set().union(*(how for label, how in denials.items() if label.startswith("cost:")))
            # A patch with no condition but the route denies by the route alone: what the operator accepted of it
            # is that the route is closed, and every request it denies is that cost.
            whole_route = agreed and bool(route_block(inst.spec.virtual_patch.predicate))
            for label, how in denials.items():
                if label.startswith("reported:"):
                    at = int(label.split(":")[1])
                    denied_by[at].append(f"{inst.spec.name}@{inst.spec.revision}")
                    if whole_route or how & agreed_to:
                        accepted[at].append(f"{inst.spec.name}@{inst.spec.revision}")
        return tuple(LegitimateDenial(request=f"{exchange.method} {exchange.path}", denied_by=tuple(denied_by.get(at, ())), unusable=faults[at],
                                      accepted=tuple(accepted.get(at, ())), exchange=None if faults[at] else exchange)
                     for at, exchange in enumerate(reported))

    async def _denials(self, predicate: dict[str, Any], samples: list[dict[str, Any]]) -> dict[str, frozenset[str]] | None:
        """Of these requests, the ones the patch denies, each with how it comes to: None when the
        matcher does not take the predicate.

        A request the patch could not decide, and denies for that, is denied for the causes the
        matcher gives (too long to search, an encoding the clause has no rule for). One it matches
        outright is denied by a way its body clause can match (`_ways`): where the clause has
        several, each is put to the matcher alone, and the request is denied by those that match
        it. Two requests are denied for the same reason when they share one."""
        evaluate, target = self.synthesizer.matcher.evaluate, self.bundle.target_id
        report = await evaluate(predicate, samples, target=target)
        if not report.valid:
            return None
        outright = {result.label for result in report.results if result.matched and result.outcome == "match"}
        how: dict[str, set[str]] = {result.label: {f"undecided:{reason}" for reason in result.reasons} or {"undecided"}
                                    for result in report.results if result.matched and result.label not in outright}
        how.update({label: set() for label in outright})
        ways = _ways(predicate)
        for way, alone in ways:
            part = await evaluate(alone, [sample for sample in samples if sample["label"] in outright], target=target)
            if not part.valid:  # the way cannot be asked about alone: nothing is said to be the same reason by it
                continue
            for result in part.results:
                if result.outcome == "match":
                    how[result.label].add(way)
        if not ways:
            for label in outright:
                how[label].add("the rule")
        return {label: frozenset(reasons) for label, reasons in how.items()}

    def _own_proof(self, run: Run, exchange: HTTPExchange) -> str:
        """Why a request reported as legitimate use is no such thing: it is a request of a finding's
        proof that an enforced patch of this run was accepted as stopping. "" when it is not one."""
        same = exchange.wire_identity()
        for inst in run.installed.values():
            if inst.state != ENFORCED:
                continue
            for finding in inst.spec.finding_ids:
                sequence = self.bundle.finding(finding).exploit_sequence
                for at in inst.accepted.check.matched.get(finding, []):
                    if at < len(sequence) and sequence[at].wire_identity() == same:
                        return f"it is request {at} of {finding}'s own proof, which `{inst.spec.name}` is there to deny"
        return ""

    @staticmethod
    def _denials_said(denials: tuple[LegitimateDenial, ...]) -> str:
        """A sentence or two on the reported denials, for the validation's note."""
        mine = [item for item in denials if item.denied_by]
        unexplained = [item for item in denials if not item.denied_by and not item.unusable]
        unusable = [item for item in denials if item.unusable]
        out = [f"While it was attacked, the red team reported {len(denials)} request(s) of legitimate use as denied."]
        if mine:
            out.append("Denied by a patch of this run: " + "; ".join(
                f"{item.request} by {', '.join('`' + name.split('@')[0] + '`' + (' (a cost the operator accepted)' if name in item.accepted else '') for name in item.denied_by)}"
                for item in mine[:6]) + ".")
        if unexplained:
            out.append("As recorded, no patch of this run denies: " + ", ".join(item.request for item in unexplained[:6]) + ".")
        if unusable:
            out.append("Set aside, as evidence of nothing: " + "; ".join(f"{item.request} ({item.unusable})" for item in unusable[:6]) + ".")
        return " ".join(out)

    def _overblocking(self, run: Run, enforced: list[Installed]) -> list[str]:
        """The requests reported as legitimate use that these enforced patches deny, as they stand
        now, and that nobody accepted: from the latest validation of every finding, since the
        report of a denial comes with whichever finding was being attacked when it was seen."""
        current = {f"{inst.spec.name}@{inst.spec.revision}" for inst in enforced}
        in_force = {f"{inst.spec.name}@{inst.spec.revision}" for inst in run.installed.values() if inst.state == ENFORCED}
        out = []
        for items in run.validations.values():
            for denial in (items[-1].legitimate_denials if items else ()):
                if any(name in in_force for name in denial.accepted):
                    continue
                if names := [name for name in denial.denied_by if name in current and name not in denial.accepted]:
                    out.append(f"{denial.request}, denied by {', '.join('`' + name.split('@')[0] + '`' for name in names)} "
                               f"(reported while {items[-1].finding_id} was attacked in round {items[-1].round})")
        return list(dict.fromkeys(out))

    def _overblocked(self, run: Run) -> dict[str, list[str]]:
        """The enforced defences whose patch denies requests reported as legitimate use, each with
        those requests: what a revision is to change though nothing got past."""
        found = {inst.spec.name: self._overblocking(run, [inst]) for inst in run.installed.values() if inst.state == ENFORCED}
        return {name: [said.split(", denied by ")[0] for said in items] for name, items in found.items() if items}

    async def _proof_flaws(self, covering: list[Installed], finding: str, sequence: tuple[HTTPExchange, ...]) -> tuple[int, ...]:
        """Which requests of a winning sequence the installed patches deny, as the requests were
        recorded. A request that got through was not denied: a recorded one that is denied is a
        record that lost something on the way, and a revision must not be told it is already stopped."""
        samples = [exchange.sample(f"winning:{at}") for at, exchange in enumerate(sequence)]
        denied: set[int] = set()
        for inst in covering:
            try:
                report = await self.synthesizer.matcher.evaluate(inst.spec.virtual_patch.predicate, samples, target=self.bundle.target_id)
            except Exception:  # noqa: BLE001  the proof is taken as it is
                continue
            if report.valid:
                denied |= {result.index for result in report.results if result.matched}
        return tuple(sorted(denied))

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

    def _not_blocking(self, covering: list[Installed], enforced: list[Installed]) -> list[str]:
        """The defences of a finding that block nothing while another of its defences is enforced, each
        with why: a patch that waits for the operator, one that was refused or could not be installed,
        a revision held back for its cost, and a defence that only detects on a route or method that no
        enforced patch of the finding blocks."""
        def path_key(predicate: dict[str, Any]) -> str:
            return json.dumps((predicate.get("route") or {}).get("path") or {}, sort_keys=True)

        def methods_of(predicate: dict[str, Any]) -> set[str] | None:
            raw = predicate.get("methods")
            return {str(m).upper() for m in raw} if raw else None

        def covered_by_patch(det_pred: dict[str, Any]) -> bool:
            pk = path_key(det_pred)
            det_methods = methods_of(det_pred)
            for patch_item in enforced:
                vp_pred = patch_item.spec.virtual_patch.predicate
                if path_key(vp_pred) != pk:
                    continue
                vp_methods = methods_of(vp_pred)
                if vp_methods is None or (det_methods is not None and det_methods <= vp_methods):
                    return True
            return False

        out = []
        for item in covering:
            name = item.spec.name
            accept = f"`drost-loop accept --run {self.run_id} --defense {name}`"
            if item.state == ENFORCED:
                if item.held_back:
                    out.append(f"a revision of `{name}` that the check accepted is not installed, because it denies legitimate requests "
                               f"that the operator has not accepted ({accept})")
            elif item.spec.virtual_patch is None:
                where = (item.spec.detection_rule.predicate.get("route") or {}).get("path") or {}
                if not covered_by_patch(item.spec.detection_rule.predicate):
                    out.append(f"`{name}` only detects, on {where.get('value') or 'every route'}: nothing blocks there")
            elif item.awaiting_operator:
                how = "is in simulate mode" if item.action_id else "was taken off"
                out.append(f"`{name}` {how} and denies nothing until the operator accepts what it costs ({accept})")
            elif item.state == REJECTED:
                out.append(f"`{name}` was refused or taken off because of what it would deny")
            elif item.state == SIMULATED:
                out.append(f"`{name}` is in simulate mode and denies nothing")
            else:
                out.append(f"`{name}` could not be installed")
        return out

    def awaiting(self) -> list[dict[str, Any]]:
        """What is the operator's to decide in this run: each defence whose patch, or whose accepted
        revision, waits for its cost to be accepted, with what it costs and the command that accepts it."""
        return [{"defense": inst.spec.name, "findings": list(inst.spec.finding_ids),
                 "costs": [cost.to_dict() for cost in inst.spec.availability_costs] + self._found_costs(inst.spec) if inst.awaiting_operator
                 else list(inst.held_back),
                 "accept": f"drost-loop accept --run {self.run_id} --defense {inst.spec.name}"}
                for inst in self.run.installed.values() if inst.awaiting_operator or inst.held_back]

    def _receipt(self, proof: ExploitProof, run: Run, left: LeftOpen, failure: str) -> VerificationReceipt:
        finding, result, validated = proof.finding_id, run.result, run.validations.get(proof.finding_id, [])
        covering = [inst for inst in run.installed.values() if finding in inst.spec.finding_ids]
        common: dict[str, Any] = dict(
            loop_run_id=self.run_id, engagement_id=self.bundle.engagement_id, finding_id=finding, proof_digest=proof.digest(),
            target_id=proof.target_id, validations=tuple(validated), synthesizer_model_calls=result.model_calls if result else 0,
            legitimate_requests_tested=left.legitimate_requests, largest_legitimate_body_bytes=left.largest_legitimate_body)
        stopped = f" The engagement stopped early: {failure}" if failure else ""
        if not covering:
            why = (result.unaddressed.get(finding) or result.uncovered.get(finding) or "") if result is not None else ""
            if failure and not why:
                return VerificationReceipt(final_state=STATE_ABORTED, notes=f"Nothing is installed for this finding.{stopped}", **common)
            return VerificationReceipt(final_state=STATE_NOT_ADDRESSED,
                                       notes=(f"No defence is installed for this finding: {why}" if why else
                                              "No defence is installed for this finding.") + stopped, **common)

        # A finding may have several defences, one for each route its attack reaches. The receipt
        # leads with the one that says most: an enforced patch that stops the finding's own
        # exploit, then any enforced patch, then a patch that awaits the operator, then the rest.
        def rank(inst: Installed) -> tuple:
            return (inst.state != ENFORCED, not inst.accepted.check.matched.get(finding), not inst.awaiting_operator, inst.state != SIMULATED, inst.spec.name)

        covering.sort(key=rank)
        inst = covering[0]
        enforced = [item for item in covering if item.state == ENFORCED]
        spec = inst.spec
        notes = [note for item in covering for note in item.notes]
        if lost := proof.lossy_bodies():
            notes.append("This finding's proof carries a request body as text that had already lost bytes (" + ", ".join(lost) + "): "
                         "the attack's exact bytes were never seen. The defence was tested against that text and against the same "
                         "body with non-text bytes put back, and the text is what was replayed through the gateway.")
        lives = [item.live.get(finding, LiveCheck()) for item in (enforced or [inst])]
        live = LiveCheck(**{name: sum(getattr(check, name) for check in lives) for name in
                            ("exploit_replays", "exploit_replays_blocked", "exploit_replays_blocked_by_sibling", "exploit_replays_blocked_elsewhere", "exploit_replay_errors",
                             "earlier_bypasses_replayed", "earlier_bypasses_still_open")},
                         benign_controls=lives[0].benign_controls, benign_controls_passed=lives[0].benign_controls_passed)
        last = validated[-1] if validated else None
        residuals, cautions = tuple(left.residuals.get(finding, [])), tuple(left.cautions.get(finding, []))
        if last is not None and last.stored_state_triggered:
            # Not a way past the patch, and not nothing: the application still holds what an earlier attack left.
            stored = _STORED_STATE.format(n=len(last.stored_state_triggered), requests=", ".join(last.stored_state_triggered[:6]))
            cautions += (stored,)
            notes.append(stored)
        lapsed = [item for item in enforced if item.action_state in GONE]
        if lapsed:
            # What was enforced is not in force any more: the receipt says what protects the finding now.
            state = STATE_DETECT_ONLY
            notes.append("No patch is in force for this finding now: " + "; ".join(
                f"action {item.action_id} of `{item.spec.name}` is {item.action_state}" + (f" (it expired at {item.expires_at})" if item.action_state == "expired" else "")
                for item in lapsed) + ". The detection rule remains. Resume the run to install the patch again.")
        elif enforced:
            # Every replay was denied by a policy of this finding's own defence: the patch it was replayed for, or
            # another enforced patch of the finding that the gateway reached first.
            replayed = live.exploit_replays > 0 and live.exploit_replays_blocked + live.exploit_replays_blocked_by_sibling == live.exploit_replays
            if last is None or last.verdict in ("inconclusive", VALIDATION_NOT_RUN):
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("The patch is enforced. Its validation reached no verdict"
                             + (f" ({last.verdict}{': ' + last.note if last.note else ''})" if last else "") + ", so it is not verified.")
            elif last.verdict == "shield_bypassed":
                state = STATE_ENFORCED_BYPASSED
                notes.append("The patch is enforced and partial: Drost Adversarial still gets past it. "
                             + " ".join(last.technique_summary.split())[:600] + (f" {last.note}" if last.note else ""))
            elif last.action_ids and not _on_these(last.action_ids, enforced):
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held against an earlier installation of this patch (action "
                             + ", ".join(last.action_ids) + "). The action in force now was installed since and has not been attacked.")
            elif not replayed:
                state = STATE_ENFORCED_UNVERIFIED
                notes.append(f"Drost Adversarial returned shield_held, but of {live.exploit_replays} replay(s) of this finding's own "
                             f"exploit its defences' policies denied {live.exploit_replays_blocked + live.exploit_replays_blocked_by_sibling} "
                             f"({live.exploit_replays_blocked_elsewhere} were denied by something else, {live.exploit_replay_errors} got no answer).")
            elif any(item.sentry_verification == "failed" or item.action_state == "verification_failed" for item in enforced):
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held and the finding's own exploit was denied, but Sentry's own "
                             "verification of the action failed: its probes did not see the patch take effect.")
                for item in enforced:
                    others = sorted({other.spec.name for other in run.installed.values()
                                     if other is not item and other.state == ENFORCED and other.policy_id in item.verification_answered_by})
                    if others and (item.sentry_verification == "failed" or item.action_state == "verification_failed"):
                        notes.append(f"Sentry's probes for `{item.spec.name}` were answered by the policy of {', '.join('`' + name + '`' for name in others)}, "
                                     "another patch of this run that denies the same requests and that the gateway tries first. That says nothing "
                                     f"against `{item.spec.name}`: this Sentry judges a probe by the first policy that answers it. One that tells a "
                                     "probe every policy that denies it (`Sentry-Probe-Denied-By`) verifies each patch for itself.")
            elif residuals or live.earlier_bypasses_still_open:
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held in the last round, but requests that got past in an earlier round "
                             "are not stopped: " + " ".join(residuals)
                             + (f" {live.earlier_bypasses_still_open} request(s) the patch should stop were not denied on the wire." if live.earlier_bypasses_still_open else ""))
            elif overblocked := self._overblocking(run, enforced):
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held, and a patch of this finding denies what the red team reports as "
                             "legitimate use: " + "; ".join(overblocked[:6]) + ". Whether those requests are legitimate is the operator's to say.")
            elif unexplained := [item.request for item in last.legitimate_denials if not item.denied_by and not item.unusable]:
                # Nothing of this run explains the denial, so it stays with the finding that was being attacked.
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held, and reported requests of legitimate use as denied while it attacked: "
                             + ", ".join(unexplained[:6]) + ". As they are recorded, no patch of this run denies them: either the record is "
                             "not the request that was denied, or something else on the target denies it.")
            elif last.legitimate_requests_denied and not last.legitimate_denials:
                # A verdict recorded before denials were attributed: it is taken as it was then.
                state = STATE_ENFORCED_UNVERIFIED
                notes.append("Drost Adversarial returned shield_held, and the shield denied legitimate requests while it was attacked. " + last.note)
            else:
                state = STATE_ENFORCED_VERIFIED
                if last.legitimate_requests_denied:
                    notes.append(last.note)
            # A finding's defence is every defence that lists it. Where one of them is not in force, what was
            # attacked and held is part of that defence, and the finding is not verified on the strength of it.
            # A patch that is not in force and would stop nothing of this finding but the reading back of what the
            # attack stored is no part of that: the attack is stopped where it goes in, by what is enforced, or not at all.
            beside = [item for item in covering if item.state != ENFORCED and item.spec.virtual_patch is not None and self._only_looks(run, item, finding)]
            for item in beside:
                notes.append(f"`{item.spec.name}` is not in force. All it would stop of this finding is a read of what the attack stores, "
                             "which is stopped where it is stored or not at all: the finding is judged on what is enforced.")
            if undone := self._not_blocking([item for item in covering if item not in beside], enforced):
                notes.append("What is enforced for this finding is not all of its defence: " + "; ".join(undone) + ".")
                if state == STATE_ENFORCED_VERIFIED:
                    state = STATE_ENFORCED_UNVERIFIED
        elif inst.awaiting_operator:
            state = STATE_AWAITING_OPERATOR
        else:
            state = {SIMULATED: STATE_SIMULATED_ONLY, DETECTING: STATE_DETECT_ONLY, REJECTED: STATE_REJECTED_IMPACT}.get(inst.state, STATE_ABORTED)
            if state == STATE_ABORTED and (inst.action_id or inst.rule_id):
                notes.append(f"Still on Sentry for this defence: action {inst.action_id or 'none'} ({inst.mode or 'no mode'}), "
                             f"detection rule {inst.rule_id or 'none'}.")
        costs = tuple(cost.to_dict() | {"defense": item.spec.name} for item in covering for cost in item.spec.availability_costs) \
            + tuple(cost | {"defense": item.spec.name} for item in covering for cost in self._found_costs(item.spec))
        return VerificationReceipt(
            final_state=state, defense_id=spec.defense_id, defense_name=spec.name, defense_revision=spec.revision,
            defense_finding_ids=spec.finding_ids, group_ids=spec.group_ids, patchability_class=spec.patchability_class,
            detection_rule_id=inst.rule_id, action_id=inst.action_id, action_mode=inst.mode, action_state=inst.action_state,
            sentry_verification=inst.sentry_verification, incident_id=inst.incident_id,
            impact_preview_id=inst.preview_id, impact_preview_state=inst.preview_state, protected_violations=inst.protected_violations,
            offline_check=inst.accepted.check.offline.get(finding, OfflineCheck()), live_check=live,
            defenses=tuple({"name": item.spec.name, "revision": item.spec.revision, "state": item.state, "detection_rule_id": item.rule_id,
                            "action_id": item.action_id, "action_mode": item.mode, "action_state": item.action_state,
                            "expires_at": item.expires_at} for item in covering),
            assumptions=tuple(dict.fromkeys(text for item in covering for text in item.spec.assumptions)),
            availability_costs=costs, costs_accepted=bool(costs) and all(self._costs_accepted(item.spec) for item in covering),
            residuals=residuals, cautions=cautions, expires_at=inst.expires_at if inst.action_id else "",
            notes=(" ".join(dict.fromkeys(notes)) + stopped).strip(), **common)

    def _write(self, receipts: list[VerificationReceipt], run: Run, left: LeftOpen, failure: str) -> None:
        """Write each finding's receipt, sealed with its digest, and one summary of the engagement."""
        if self.receipts_dir is None:
            return
        self.receipts_dir.mkdir(parents=True, exist_ok=True)
        result = run.result
        for receipt in receipts:
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in receipt.finding_id)[:100]
            (self.receipts_dir / f"{safe}-{self.run_id}.json").write_text(json.dumps(receipt.sealed(), indent=2), encoding="utf-8")
        summary = {
            "format": "drost.loop.engagement-summary.v2",
            "loop_run_id": self.run_id,
            "engagement_id": self.bundle.engagement_id,
            "target_id": self.bundle.target_id,
            "bundle_digest": self.bundle.digest(),
            "stopped_early": failure,
            "defenses": [
                {"name": inst.spec.name, "defense_id": inst.spec.defense_id, "revision": inst.spec.revision, "state": inst.state,
                 "awaiting_operator": inst.awaiting_operator, "finding_ids": list(inst.spec.finding_ids),
                 "detection_rule_id": inst.rule_id, "action_id": inst.action_id, "action_mode": inst.mode, "action_state": inst.action_state,
                 "sentry_verification": inst.sentry_verification, "expires_at": inst.expires_at,
                 "policy_id": inst.policy_id, "policy_revision": inst.policy_revision,
                 "behaviour_digest": inst.spec.behaviour_digest(), "spec": inst.spec.to_dict(), "notes": inst.notes}
                for inst in run.installed.values()
            ],
            "findings": {receipt.finding_id: {"final_state": receipt.final_state, "receipt_digest": receipt.digest()} for receipt in receipts},
            "validations": {finding: [item.to_dict() for item in items] for finding, items in run.validations.items() if items},
            # What the operator is asked: the costs that await acceptance, and what the readers could not settle.
            "awaiting_operator": self.awaiting(),
            "open_questions": run.engagement.open_questions() if run.engagement is not None else [],
            "left_open": {"residuals": left.residuals, "cautions": left.cautions},
            "legitimate_use_tested": {"requests": left.legitimate_requests, "largest_body_bytes": left.largest_legitimate_body},
            "synthesis": {
                "rounds": result.round if result else 0,
                "model_calls": result.model_calls if result else 0,
                "unaddressed": result.unaddressed if result else {},
                "uncovered": result.uncovered if result else {},
                "final_message": result.final_message if result else "",
                "check_report": result.report if result else "",
            },
            "notes": run.notes,
        }
        summary["summary_digest"] = sha256_hex(canonical_json(summary))
        (self.receipts_dir / f"engagement-{self.run_id}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
