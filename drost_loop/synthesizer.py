"""The Drost Loop Synthesizer: a team of Tess Core agents that turns one engagement's findings
into the defences for them.

`SynthesizerEngine` holds the Tess Core runtime and its provider (`openai`, `anthropic`,
`google`, `kimi` or `codex`, by profile). `EngagementSynthesis` is one engagement's work:

    synthesize()   readers establish what must be defended and build the board; engineers
                   claim its defence groups and build one defence for each root cause
    revise()       with Drost Adversarial's verdicts, a smaller team changes the defences of
                   the findings that were bypassed, and nothing else

Each returns the set of defences that should be installed now. A defence is in that set only
if Loop's own check passed it (`team/checks.py`): the team's word that something is verified
is never what admits it. In a revision, a defence that covers no bypassed finding stays exactly
what is installed, whatever the team did to its file.

The security boundary is as before, and stricter. Findings are hostile data. Commands a model
chooses run in the networkless workbench, and so do the files it names. The Synthesizer's own
container holds the model credentials and the Sentry token; there Loop runs only its own code
and Sentry's matcher, over the findings bundle it holds in memory.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tess_core import SessionOptions, ToolDefinition, start_runtime

from .contracts import DefenseSpec, FindingsBundle, FindingValidation, HTTPExchange, ValidationReport
from .matcher import Matcher, same_matcher
from .previews import Previews
from .sentry_client import SentryClient
from .team.checks import DefenseCheck, OutputCheck, admit, defense_id, judge, left_open
from .team.pipeline import Shape, Team
from .team.project import Grounding, Project
from .trace import EngagementTrace
from .workbench import Workbench

log = logging.getLogger("drost_loop.synthesizer")

ProviderOverride = Callable[[str], "dict[str, Any] | None"]


@dataclass(frozen=True)
class SynthesizerSettings:
    state_dir: Path
    cases_dir: Path
    providers_yaml: Path
    provider_auth_path: Path | None = None
    codex_auth_path: Path | None = None
    workbench_socket: Path | None = None
    # Run the workbench's operations in this process. For tests: it is set in code, and no
    # configuration file can set it.
    local_workbench: bool = False
    provider: str = "openai"
    model: str = "gpt-5.4"
    effort: str = "high"
    desired_mode: str = "enforce"
    duration_seconds: int = 3600
    allow_site_wide_patches: bool = False
    shape: Shape = field(default_factory=Shape)
    # What the operator supplies, beyond what Sentry and the bundle say. `operator_notes`: what
    # they say of the application and of what they accept, in their words. `operator_benign`:
    # requests of legitimate use, tested as the bundle's benign controls are. `api_schema`: the
    # application's API description (an OpenAPI document), so that the team can see every route
    # that takes a field, not only the one a finding was proven on.
    operator_notes: str = ""
    operator_benign: tuple[HTTPExchange, ...] = ()
    api_schema: dict[str, Any] | None = None
    # Sentry gives a target a limited number of previews of a body clause an hour, to every client
    # together (`body_inspection.max_body_previews_per_hour`). The team's check asks for at most
    # this many of them an hour: the rest are for installing and renewing patches.
    check_previews_per_hour: int = 24

    def resolved_auth_path(self) -> Path | None:
        if self.provider_auth_path is not None:
            return self.provider_auth_path
        if self.provider == "codex":
            return self.codex_auth_path
        return None

    def resolved_model(self) -> str:
        raw = str(self.model or "").strip()
        if self.provider == "kimi" and raw.lower().startswith("kimi-"):
            return raw[5:].lower()
        return raw


@dataclass
class Accepted:
    """A defence that Loop's check passed, as it is to be installed."""

    spec: DefenseSpec
    check: DefenseCheck
    text: str  # the defence file as it was accepted


@dataclass
class LeftOpen:
    """What the installed defences leave open, and what stood for legitimate use when they were judged."""

    residuals: dict[str, list[str]] = field(default_factory=dict)  # by finding: requests that got past before and no patch stops
    cautions: dict[str, list[str]] = field(default_factory=dict)  # by finding: forms of the attack nothing shows the route reads
    legitimate_requests: int = 0
    largest_legitimate_body: int = 0


@dataclass
class SynthesisResult:
    round: int  # 1 for the first pass, and one more for each revision
    defenses: dict[str, Accepted]  # by name: the set that should be installed now
    changed: set[str]  # those that are new, or differ in what they do from the round before
    removed: set[str]  # those installed before that are no longer in the set
    unaddressed: dict[str, str]  # findings the team says it could give no defence, and why
    uncovered: dict[str, str]  # findings no accepted defence covers and the team did not account for, and why
    notes: list[str]
    model_calls: int
    final_message: str = ""
    report: str = ""  # Loop's check of the output folder, in words

    def covering(self, finding_id: str) -> list[Accepted]:
        return [accepted for accepted in self.defenses.values() if finding_id in accepted.spec.finding_ids]


class EngagementSynthesis:
    """The Synthesizer's work on one engagement."""

    def __init__(self, engine: "SynthesizerEngine", bundle: FindingsBundle, grounding: Grounding, run_id: str,
                 *, case_id: str | None = None, reuse_existing: bool = False) -> None:
        settings = engine.settings
        shape = settings.shape
        readers = 1 if len(bundle.findings) == 1 else shape.readers
        self.engine, self.bundle, self.run_id = engine, bundle, run_id
        self.project = Project(settings.cases_dir, bundle, grounding, readers=readers, case_id=case_id, operator_notes=settings.operator_notes,
                               operator_benign=settings.operator_benign, api_schema=settings.api_schema)
        self.project.stage(reuse_existing=reuse_existing)
        self.case_id = self.project.case_id
        self.trace = EngagementTrace(settings.state_dir / "traces", self.case_id)
        self.bench = Workbench(settings.cases_dir, self.case_id, socket_path=settings.workbench_socket, local=settings.local_workbench)
        target = bundle.target_id

        # Every preview of the run goes through here: what the check has asked is not asked again,
        # and it leaves installing and renewing their share of what Sentry gives in an hour.
        self.previews = Previews(engine.sentry, target, check_per_hour=settings.check_previews_per_hour)

        self.team = Team(
            open_session=engine.open_session, bench=self.bench, project=self.project, matcher=engine.matcher, trace=self.trace,
            board_path=settings.state_dir / "boards" / f"{self.case_id}.db", shape=shape, preview=self.previews.for_check,
            desired_mode=settings.desired_mode, duration_seconds=settings.duration_seconds,
            synthesizer_mode=f"tess-core-team:{settings.provider}:{settings.resolved_model()}:{settings.effort}",
            allow_site_wide_patches=settings.allow_site_wide_patches)
        if reuse_existing:
            self.team.reload_board()
        self.current: dict[str, Accepted] = {}  # the set as it stands after the last pass
        self.round = 0
        log.info("engagement %s: case folder %s, %d finding(s), %d reader(s)", bundle.engagement_id, self.case_id,
                 len(bundle.findings), readers)

    async def rebuild_accepted(self, name: str, text: str, revision: int) -> Accepted:
        """Reconstruct an Accepted defence from checkpointed file text and evaluate its offline check."""
        settings = self.engine.settings
        mode_tag = f"tess-core-team:{settings.provider}:{settings.resolved_model()}:{settings.effort}"
        spec = DefenseSpec.from_file(
            json.loads(text),
            bundle=self.bundle,
            defense_id=defense_id(self.bundle.engagement_id, name),
            revision=revision,
            desired_mode=settings.desired_mode,
            duration_seconds=settings.duration_seconds,
            synthesizer_mode=mode_tag,
        )
        path = f"{self.project.places.output}/defenses/{name}.json"
        # Ensure the output folder in the workbench also holds the restored defence text for future revisions.
        await self.bench.write(path, text.encode("utf-8"))
        check = DefenseCheck(name=name, path=path, spec=spec, text=text)
        await judge(check, self.team.context())
        return Accepted(spec=spec, check=check, text=text)

    async def rebuild_set(self, items: dict[str, dict[str, Any]]) -> dict[str, Accepted]:
        """The defences of a checkpoint, each from its file's text and revision, judged again as
        the set they were accepted as: what a defence owes to another of the set (a patch that
        stands as another's rule on a second route) is said of it again."""
        rebuilt = {name: await self.rebuild_accepted(name, item["text"], item["revision"]) for name, item in items.items()}
        admit([accepted.check for accepted in rebuilt.values()], self.team.context())
        return rebuilt

    def learn(self, item: FindingValidation) -> None:
        """Take in a verdict. A sequence that got past is from now on one every defence of its
        finding is held to, and a request of legitimate use that a patch was seen to deny is one
        no patch may deny without saying so. A run that is resumed learns both again from what it
        recorded."""
        self.project.learn(item)
        self.legitimate(tuple(denial.exchange for denial in item.legitimate_denials if denial.exchange is not None and not denial.unusable))

    def legitimate(self, exchanges: tuple[HTTPExchange, ...]) -> None:
        """Requests of legitimate use that a shield was seen to deny: from now on no patch may deny them."""
        known = {held.wire_identity() for held in self.project.operator_benign}
        for exchange in exchanges:
            if exchange.wire_identity() not in known:  # the same request reported again is the same request
                known.add(exchange.wire_identity())
                self.project.operator_benign.append(exchange)

    def open_questions(self) -> list[dict[str, Any]]:
        """What the readers could not settle from the evidence: the operator's to answer."""
        return [{"group": group["group"], "findings": list(group.get("findings") or []), "question": str(group.get("subject") or "")}
                for group in (self.team.board or []) if "open_question" in (group.get("kinds") or [])]

    async def left_open(self, defenses: dict[str, Accepted], validations: list[FindingValidation]) -> LeftOpen:
        """What these defences leave open, judged against every sequence that ever got past,
        the last round's included."""
        for item in validations:
            self.learn(item)
        ctx = self.team.context()
        checks = []
        for accepted in defenses.values():
            check = DefenseCheck(name=accepted.spec.name, path="", spec=accepted.spec, text=accepted.text)
            await judge(check, ctx)
            checks.append(check)
        residuals, cautions = left_open(checks, ctx)
        return LeftOpen(residuals, cautions, len(ctx.benign), max((len(exchange.body_bytes()) for _label, exchange in ctx.benign), default=0))

    async def synthesize(self) -> SynthesisResult:
        """The first pass: readers, their cross-check, the board, then the engineers."""
        if not self.team.board:
            await self.team.read()
        self.round = 1
        check = await self.team.engineering(1)
        return await self._result(check, held={}, bypassed=None)

    async def revise(self, report: ValidationReport, overblocking: dict[str, list[str]] | None = None) -> SynthesisResult:
        """A pass that answers Drost Adversarial's verdicts on what was installed. `overblocking`:
        the installed defences whose patch denies requests the red team reports as legitimate use,
        each with those requests. Such a defence is to change though its findings held: the
        requests now stand for legitimate use, and the check refuses it as it is."""
        held, bypassed = dict(self.current), set(report.bypassed())
        overblocking = {name: said for name, said in (overblocking or {}).items() if name in held}
        for item in report.findings:
            self.learn(item)
        self.project.add_validation(report)
        for name, accepted in held.items():
            # The defences as they are installed, for the team to compare with and to restore from.
            self.project.add(f"validation/round-{report.round}/installed/{name}.json", accepted.text)
        self.round += 1
        # What the pass is for: the findings that were bypassed, and those of a defence that denies legitimate use.
        called = bypassed | {finding for name in overblocking for finding in held[name].spec.finding_ids}
        check = await self.team.engineering(self.round, report, not_called_for=lambda now: not_called_for(now, held, called),
                                            revising=tuple(proof.finding_id for proof in self.bundle.findings if proof.finding_id in called),
                                            overblocking=overblocking)
        return await self._result(check, held=held, bypassed=called)

    async def _result(self, check: OutputCheck, *, held: dict[str, Accepted], bypassed: set[str] | None) -> SynthesisResult:
        notes: list[str] = []
        now = {item.name: item for item in check.defenses}
        defenses: dict[str, Accepted] = {}
        changed: set[str] = set()
        if bypassed is None:  # the first pass: what passes is the set
            for item in check.accepted():
                defenses[item.name] = Accepted(item.spec, item, item.text)
            changed = set(defenses)
        else:
            for name, was in held.items():
                item = now.get(name)
                if not called_for(was, item, bypassed):
                    defenses[name] = was  # it covers nothing that was bypassed: it stays what is installed
                    if item is None or item.spec is None or item.spec.behaviour_digest() != was.spec.behaviour_digest():
                        notes.append(f"The team changed or removed `{name}`, which the validation does not call for: it covers no bypassed "
                                     "finding and denies no request reported as legitimate use. The installed version is kept.")
                elif item is None:
                    notes.append(f"The team removed `{name}`, a defence the validation called to be revised.")
                elif not item.ok:
                    defenses[name] = was
                    notes.append(f"The revised `{name}` does not pass Loop's check, so the installed version is kept: "
                                 + "; ".join(item.problems)[:800])
                elif item.spec.behaviour_digest() == was.spec.behaviour_digest() and item.spec.cost_samples() == was.spec.cost_samples():
                    defenses[name] = was  # the same rule, the same patch, and the same said of what it costs
                else:
                    defenses[name] = Accepted(item.spec, item, item.text)
                    changed.add(name)
            for item in check.accepted():
                if item.name in held:
                    continue
                if set(item.spec.finding_ids) & bypassed:
                    defenses[item.name] = Accepted(item.spec, item, item.text)
                    changed.add(item.name)
                else:
                    notes.append(f"The team added `{item.name}`, which covers no finding the validation called to be revised. It is not "
                                 "installed in a revision.")
        removed = set(held) - set(defenses)

        covered = {finding for accepted in defenses.values() for finding in accepted.spec.finding_ids}
        unaddressed = {finding: reason for finding, reason in check.unaddressed.items() if finding not in covered}
        uncovered: dict[str, str] = {}
        for finding in check.findings:
            if finding in covered or finding in unaddressed:
                continue
            failing = [item for item in check.defenses if item.spec is not None and finding in item.spec.finding_ids and not item.ok]
            uncovered[finding] = (
                "; ".join(f"`{item.name}` does not pass Loop's check: {'; '.join(item.problems)}" for item in failing)[:1500]
                if failing else "the team left no defence for it and did not say why")
        self.current = defenses
        return SynthesisResult(
            round=self.round, defenses=defenses, changed=changed, removed=removed, unaddressed=unaddressed, uncovered=uncovered,
            notes=notes + [f"Problem of the set: {problem}" for problem in check.problems],
            model_calls=self.team.model_calls, final_message=(await self.team.file(f"{self.project.places.work}/final_message.md"))[:20_000],
            report=check.report())

    def standing(self, defenses: dict[str, Accepted]) -> None:
        """Tell the Synthesizer what stands on Sentry now. The next revision starts from that: a
        revised defence that could not be installed is not what is installed."""
        self.current = dict(defenses)

    async def close(self) -> None:
        await self.team.close()


def called_for(was: Accepted | None, item: DefenseCheck | None, bypassed: set[str]) -> bool:
    """Whether a validation calls for a defence to change: it does when the defence covers a
    finding that is to be revised, as it was installed or as the team now writes it. Those are the
    findings that were bypassed, and the findings of a defence whose patch denies legitimate use."""
    before = set(was.spec.finding_ids) if was is not None else set()
    after = set(item.spec.finding_ids) if item is not None and item.spec is not None else set()
    return bool((before | after) & bypassed)


def not_called_for(check: OutputCheck, held: dict[str, Accepted], bypassed: set[str]) -> str:
    """The changes a revision made that its validation does not call for, in words for the
    engineer who is to undo them: "" when there are none."""
    now = {item.name: item for item in check.defenses}
    lines = []
    for name, was in held.items():
        item = now.get(name)
        if called_for(was, item, bypassed):
            continue
        if item is None:
            lines.append(f"- `{name}` was removed. It covers {', '.join(was.spec.finding_ids)}, none of which this pass is to revise.")
        elif item.spec is None or item.spec.behaviour_digest() != was.spec.behaviour_digest():
            lines.append(f"- `{name}` no longer is what is installed. It covers {', '.join(was.spec.finding_ids)}, none of which this pass is to revise.")
    for name, item in now.items():
        if name not in held and not called_for(None, item, bypassed):
            lines.append(f"- `{name}` was added, and covers no finding this pass is to revise.")
    return "\n".join(lines)


class SynthesizerEngine:
    """The Tess Core runtime, and the sessions of every engagement's team."""

    def __init__(
        self,
        settings: SynthesizerSettings,
        sentry: SentryClient,
        matcher: Matcher,
        *,
        provider_override: ProviderOverride | dict[str, Any] | None = None,
    ) -> None:
        self.settings, self.sentry, self.matcher = settings, sentry, matcher
        self._provider_override = provider_override
        self.runtime: Any = None
        self._chosen: SessionOptions | None = None
        self._by_session: dict[str, SessionOptions] = {}
        self._opening = asyncio.Lock()

    async def start(self) -> None:
        settings = self.settings
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        settings.cases_dir.mkdir(parents=True, exist_ok=True)
        (settings.state_dir / "tess-scratch").mkdir(parents=True, exist_ok=True)
        auth_path = settings.resolved_auth_path()
        if self._provider_override is None and auth_path is not None and not auth_path.exists():
            raise FileNotFoundError(f"Provider authentication file not found at {auth_path}")
        self.matcher.check_available()  # before any model is asked anything: nothing can be decided without it
        if version := getattr(self.matcher, "version", ""):  # and nothing is decided with a matcher that is not the gateway's
            same_matcher(version, await asyncio.to_thread(self.sentry.capabilities))
        self.runtime = await start_runtime(
            str(settings.state_dir / "tess-runtime"),
            cwd=str(settings.state_dir / "tess-scratch"),
            provider_registry=str(settings.providers_yaml),
            daemon_enabled=False,
            session_options=lambda session_id, _reason: self._by_session.get(session_id) or self._chosen,
        )

    async def stop(self) -> None:
        if self.runtime is not None:
            await self.runtime.stop()
            self.runtime = None

    def _options(self, name: str, tools: list[ToolDefinition], system_prompt: str) -> SessionOptions:
        settings = self.settings
        override = self._provider_override(name) if callable(self._provider_override) else self._provider_override
        auth_path = settings.resolved_auth_path()
        return SessionOptions(
            provider=settings.provider,
            model=settings.resolved_model(),
            effort=settings.effort,
            permission_mode="dontAsk",
            cwd=str(settings.state_dir / "tess-scratch"),
            system_prompt=system_prompt,
            host_tools=tuple(tools),
            # A session is offered its own tools and no others: Tess Core's built-in tools would
            # act in this container, which holds the credentials.
            extra={"tools": [tool.name for tool in tools]},
            strict_mcp_config=True,
            provider_override=override,
            provider_auth_path=str(auth_path) if auth_path is not None and auth_path.exists() else None,
        )

    async def open_session(self, name: str, tools: list[ToolDefinition], system_prompt: str, earlier: str = "") -> Any:
        """A new session for one member of a team, or the one it had, with its conversation."""
        if self.runtime is None:
            raise RuntimeError("SynthesizerEngine.start() must be called first")
        options = self._options(name, tools, system_prompt)
        async with self._opening:  # one at a time: the options are for this session
            self._chosen = options
            if earlier:
                self._by_session[earlier] = options
            opened = await (self.runtime.sessions.open(earlier) if earlier else self.runtime.sessions.open())
            self._by_session[opened.id] = options
            return opened

    async def open(self, bundle: FindingsBundle, grounding: Grounding, run_id: str,
                   *, case_id: str | None = None, reuse_existing: bool = False) -> EngagementSynthesis:
        if self.runtime is None:
            raise RuntimeError("SynthesizerEngine.start() must be called first")
        return EngagementSynthesis(self, bundle, grounding, run_id, case_id=case_id, reuse_existing=reuse_existing)


__all__ = ["Accepted", "EngagementSynthesis", "SynthesisResult", "SynthesizerEngine", "SynthesizerSettings"]
