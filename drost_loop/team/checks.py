"""Loop's own check of what the team left in its output folder.

This is the check that decides what may be installed. It runs on Loop's side of the workbench:

- a defence file is fetched from the workbench as bytes and read strictly: nothing in it is
  repaired, renamed or dropped;
- the requests a predicate is tested against are built from the findings bundle Loop holds in
  memory, as exact bytes, never from a file the team could have written;
- the verdicts are those of Sentry's own compiler and matcher (`matcher.py`).

What a defence is tested against is more than the bundle's own requests (`variants.py`). A red
team sends a small file where a real upload is megabytes, and one encoding of a form where the
application may read two. So each attack is also tried with its payload behind a file larger
than the gateway's inspection limit, and with its fields in the other form encoding; and each
legitimate upload is also tried with a file larger than that limit.

What it asks of one defence:

- both predicates compile, within the grant's limits, and a body clause inspects all the grant
  allows: the inspection limit is not the team's to lower;
- its patch does something for every finding it lists: it matches a request of that finding's
  proof, or of a sequence that got past that finding's defences before;
- its patch matches no legitimate request (the bundle's benign controls, the operator's samples,
  and the large uploads made from them), except those it declares under `availability_costs`.
  A declared cost is the operator's to accept: until then the patch is installed in simulate mode;
- its patch names a route, unless the operator has allowed patches for the whole site;
- where Sentry can be asked, its own preview accepts the patch, with no protected route and
  no labelled benign sample in it;
- its detection rule has a name of its own: not another defence's, and not that of a rule that
  was active on the target before the engagement.

What it asks of the set:

- every finding has a stated outcome: it is covered by a defence that passes, or it is listed in
  `unaddressed.json` with the reason. "Detect only" is a defence, and a valid one;
- for every finding, the patches of the defences that list it stop, between them, the proof and
  every sequence that got past before, in each form they are tried in. A finding whose attack
  reaches several routes is covered by several defences, one for each route.

And what it reports without refusing: every request of a sequence that got past which no patch
stops and which is not on a route the bundle's legitimate requests use. Such a request may be a
step that carries nothing, or it may be the way past. It is named, for the team and on the
finding's receipt, and a finding with one is not called verified.
"""
from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .. import variants
from ..contracts import (
    DEFENSE_NAME_RE,
    DefenseSpec,
    FindingsBundle,
    HTTPExchange,
    OfflineCheck,
    sha256_hex,
)
from ..matcher import Matcher, MatchReport, SampleResult
from ..previews import PreviewLimited, rate_limited
from ..sentry_client import SentryError
from ..workbench import FileRefused, Workbench
from .project import Limits, Places
from .trial import Context, brief, context, real_use_of, route_block

MAX_DEFENSES = 64  # defence files one output folder may hold
MAX_FILE = 262_144  # bytes of one defence file
Preview = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass
class DefenseCheck:
    """How one defence file stands."""

    name: str  # the file's name without .json
    path: str
    spec: DefenseSpec | None = None
    text: str = ""  # the file as it was read
    problems: list[str] = field(default_factory=list)  # why it cannot be installed as it is
    notes: list[str] = field(default_factory=list)  # worth knowing, and not a reason to refuse it
    # For each finding it covers: the requests of the finding's own exploit sequence that its
    # virtual patch matches (its detection rule, when it has no patch), by their place in it.
    matched: dict[str, list[int]] = field(default_factory=dict)
    detected: dict[str, list[int]] = field(default_factory=dict)  # the same, for the detection rule
    offline: dict[str, OfflineCheck] = field(default_factory=dict)
    preview: dict[str, Any] | None = None
    # Every request of the check each predicate matches, by its label, with the matcher's answer.
    stops: dict[str, SampleResult] = field(default_factory=dict)
    detects: dict[str, SampleResult] = field(default_factory=dict)
    costs_matched: list[str] = field(default_factory=list)  # the declared legitimate requests its patch does deny
    # The matcher's answer for every request each predicate was put to, matched or not: "patch" and "detection".
    answers: dict[str, dict[str, SampleResult]] = field(default_factory=dict)
    # The findings it lists whose requests its patch matches none of. That is a defence that does
    # nothing for the finding, unless it is another defence's rule on another route that takes the
    # same field (`admitted`, with why): which the set decides, not the defence alone.
    unproven: list[str] = field(default_factory=list)
    admitted: dict[str, str] = field(default_factory=dict)
    blocks: str = ""  # what its patch denies when it has no condition but the route, in words

    def answered(self, labels: list[str]) -> str:
        """What the matcher said of these requests, for the predicate that acts: in words, for a report."""
        mine = self.answers.get("patch" if self.spec is not None and self.spec.virtual_patch is not None else "detection", {})
        return said([mine[label] for label in labels if label in mine])

    @property
    def ok(self) -> bool:
        return self.spec is not None and not self.problems

    @property
    def stopper(self) -> dict[str, SampleResult]:
        """What counts as this defence acting on a request: its patch, or its rule when it only detects."""
        return self.stops if self.spec is not None and self.spec.virtual_patch is not None else self.detects


@dataclass
class OutputCheck:
    findings: list[str]  # the bundle's findings, in its order
    defenses: list[DefenseCheck] = field(default_factory=list)
    unaddressed: dict[str, str] = field(default_factory=dict)  # findings the team says it left, and why
    problems: list[str] = field(default_factory=list)  # problems of the set, not of one defence
    # By finding: requests that got past before and that no patch stops, and attacks in another
    # form that no patch stops. Not refused; named, and the finding is not called verified.
    residuals: dict[str, list[str]] = field(default_factory=dict)
    # By finding: attacks in an encoding nothing shows the route reads, which no patch stops. Named, and no more.
    cautions: dict[str, list[str]] = field(default_factory=dict)

    def accepted(self) -> list[DefenseCheck]:
        return [check for check in self.defenses if check.ok]

    def covering(self, finding: str) -> list[DefenseCheck]:
        """The passing defences that cover a finding."""
        return [check for check in self.accepted() if finding in check.spec.finding_ids]

    def without_outcome(self) -> list[str]:
        """Findings no passing defence covers and the team did not list as left."""
        return [finding for finding in self.findings if not self.covering(finding) and finding not in self.unaddressed]

    @property
    def ok(self) -> bool:
        return not self.problems and all(check.ok for check in self.defenses) and not self.without_outcome()

    def report(self) -> str:
        """The check in words, for the engineer who has to put it right."""
        lines = ["CHECK OF THE OUTPUT FOLDER", "Run by Loop with Sentry's own matcher over the exact requests of the findings bundle.", ""]
        for check in self.defenses:
            state = "passes" if check.ok else f"{len(check.problems)} problem{'s' if len(check.problems) != 1 else ''}"
            lines.append(f"defence `{check.name}` ({check.path}): {state}")
            if check.spec is not None:
                lines.append(f"  covers: {', '.join(check.spec.finding_ids)}"
                             + ("" if check.spec.virtual_patch else " | detects only: no virtual patch"))
            lines += [f"  - {problem}" for problem in check.problems]
            if check.spec is not None and check.spec.availability_costs:
                lines += [f"  declared cost: denies {cost.denies} ({', '.join(cost.samples) or 'no sample of the check'})"
                          for cost in check.spec.availability_costs]
                lines.append("  a defence with a declared cost is installed in simulate mode until the operator accepts the cost")
            lines += [f"  note: {note}" for note in check.notes]
        if not self.defenses:
            lines.append("There is no defence file in the output folder.")
        if self.unaddressed:
            lines += ["", "LEFT WITHOUT A DEFENCE, AS THE TEAM SAYS"] + [f"  {finding}: {reason}" for finding, reason in self.unaddressed.items()]
        set_problems = list(self.problems)
        if missing := self.without_outcome():
            set_problems.append("these findings have no outcome: no defence that passes covers them, and unaddressed.json does not "
                                "list them: " + ", ".join(missing))
        if set_problems:
            lines += ["", "PROBLEMS OF THE SET"] + [f"  - {problem}" for problem in set_problems]
        if any(self.residuals.values()):
            lines += ["", "NOT STOPPED BY ANY PATCH",
                      "These are not refused. Each is named on its finding's receipt, and a finding with one is not called verified. "
                      "Stop it with a defence for its route, or leave it and say in your final message what it is."]
            lines += [f"  {finding}: {item}" for finding, items in self.residuals.items() for item in items]
        if any(self.cautions.values()):
            lines += ["", "NOT TESTED AGAINST A PATCH THAT STOPS IT"]
            lines += [f"  {finding}: {item}" for finding, items in self.cautions.items() for item in items]
        covered = sum(1 for finding in self.findings if self.covering(finding))
        lines += ["", f"RESULT: {'the output passes' if self.ok else 'the output does not pass'}. "
                      f"{len(self.accepted())} of {len(self.defenses)} defences pass; {covered} of {len(self.findings)} findings "
                      "are covered by a defence that passes."]
        return "\n".join(lines)


def unscoped(predicate: dict[str, Any], *, allow_site_wide: bool = False) -> str:
    """Why a virtual patch is not scoped to a route: "" when it is.

    A patch is installed for the route its findings are on. A deny with no route clause, or for
    everything under `/`, acts on the whole site, and the requests it is tested against stand
    only for the routes the findings are on. Only the operator can say that a patch for the
    whole site is wanted (`allow_site_wide_patches`): which header or parameter a predicate
    names does not make it safe."""
    if allow_site_wide:
        return ""
    route = predicate.get("route")
    if not isinstance(route, dict) or not route:
        return ("virtual_patch.predicate names no route. A patch is installed for the route its findings are on, never for the "
                "whole site: give it `route`. A flaw that every route exposes gets a detection rule, and the operator decides "
                "about a site-wide block (`allow_site_wide_patches`).")
    path = route.get("path")
    if isinstance(path, dict) and path.get("op") == "prefix" and str(path.get("value") or "").strip() in ("", "/"):
        return ("virtual_patch.predicate has the prefix `/`, which is the whole site. A patch is installed for the route its "
                "findings are on: name that route. Only the operator can allow a site-wide patch (`allow_site_wide_patches`).")
    return ""


def defense_id(engagement_id: str, name: str) -> str:
    """A defence's id: the same through its revisions."""
    return "def_" + sha256_hex(f"{engagement_id}/{name}")[:16]


def said(results: list[SampleResult]) -> str:
    return "; ".join(result.said() for result in results) or "no request"


async def check_output(
    bench: Workbench,
    bundle: FindingsBundle,
    matcher: Matcher,
    limits: Limits,
    *,
    places: Places,
    revision: int,
    desired_mode: str,
    duration_seconds: int,
    synthesizer_mode: str,
    bypasses: dict[str, list[tuple[HTTPExchange, ...]]] | None = None,
    preview: Preview | None = None,
    taken_rule_names: set[str] | None = None,
    allow_site_wide: bool = False,
    operator_benign: list[HTTPExchange] | None = None,
    route_content_types: dict[tuple[str, str], set[str]] | None = None,
    operations: dict[tuple[str, str], variants.Operation] | None = None,
    route_traffic: list[tuple[str, str, int]] | None = None,
) -> OutputCheck:
    """Check the output folder as it stands. `bypasses` are, for each finding, the request
    sequences that got past its defences in earlier rounds: the set must stop those too."""
    findings = [proof.finding_id for proof in bundle.findings]
    out = OutputCheck(findings=findings)
    folder = f"{places.output}/defenses"
    ctx = context(bundle, matcher, inspect_limit=limits.inspect_limit(), max_conditions=limits.max_predicate_conditions, bypasses=bypasses,
                  operator_benign=operator_benign, route_content_types=route_content_types, allow_site_wide=allow_site_wide,
                  operations=operations, route_traffic=route_traffic)

    listed = await bench.exec(f"ls -1A {folder} 2>/dev/null | head -n {MAX_DEFENSES * 4}", timeout=60)
    entries = [line for line in str(listed.get("output") or "").splitlines() if line.strip()]
    names = []
    for entry in entries:
        stem = entry[:-5] if entry.endswith(".json") else ""
        if DEFENSE_NAME_RE.match(stem):
            names.append(stem)
        else:
            out.problems.append(f"{folder}/{entry[:80]} is not a defence file: a defence is `<name>.json`, its name matching "
                                f"{DEFENSE_NAME_RE.pattern}. Keep working files in the work folder.")
    if len(names) > MAX_DEFENSES:
        out.problems.append(f"the output folder holds {len(names)} defence files: at most {MAX_DEFENSES} are read")
        names = names[:MAX_DEFENSES]

    for name in sorted(names):
        check = DefenseCheck(name=name, path=f"{folder}/{name}.json")
        out.defenses.append(check)
        try:
            raw, size = await bench.read(check.path, MAX_FILE)
        except FileRefused as err:
            check.problems.append(f"the file could not be read: {err}")
            continue
        if size > len(raw):
            check.problems.append(f"the file is {size:,} bytes: a defence file is at most {MAX_FILE:,}")
            continue
        check.text = raw.decode("utf-8", errors="replace")
        try:
            check.spec = DefenseSpec.from_file(
                json.loads(check.text), bundle=bundle, defense_id=defense_id(bundle.engagement_id, name), revision=revision,
                desired_mode=desired_mode, duration_seconds=duration_seconds, synthesizer_mode=synthesizer_mode)
        except (ValueError, KeyError, TypeError) as err:
            check.problems.append(f"the file is not a usable defence: {err}")
            continue
        if check.spec.name != name:
            check.problems.append(f"`defense` is {check.spec.name!r}: it must be the file's name, {name!r}")
        await judge(check, ctx)

    rules: dict[str, str] = {}
    for check in out.defenses:
        if check.spec is None:
            continue
        rule = check.spec.detection_rule.rule_name
        if rule in rules:
            check.problems.append(f"detection rule name {rule!r} is also used by defence `{rules[rule]}`: each rule has its own name")
        elif rule in (taken_rule_names or ()):
            check.problems.append(f"detection rule name {rule!r} is the name of a rule that was already active on this target before "
                                  "this engagement (grounding/active_controls.json): give this rule a name of its own")
        rules.setdefault(rule, check.name)

    cover(out, ctx)
    for check in out.defenses:
        if check.ok and check.spec.virtual_patch is not None and preview is not None:
            await previewed(check, preview)
    if any(not check.ok for check in out.defenses):
        cover(out, ctx)  # a defence the preview refused stops nothing

    await left_out(out, bench, places)
    for finding, reason in out.unaddressed.items():
        if covering := out.covering(finding):
            out.problems.append(f"{finding} is listed in unaddressed.json ({reason[:80]}) and is also covered by defence "
                                f"`{covering[0].name}`: it is one or the other")
    return out


def _unread_encodings(predicate: dict[str, Any], ctx: Context) -> list[str]:
    """The encodings a patch's route is known to take that its body clause has conditions on
    fields for none of. Empty for a clause with no conditions on fields, and for a route named
    by a prefix."""
    body, path = predicate.get("body") or {}, ((predicate.get("route") or {}).get("path") or {})
    groups = {kind for key, kind in (("multipart", "multipart/form-data"), ("form", variants.FORM), ("json", "application/json")) if body.get(key)}
    if not groups or path.get("op") != "exact":
        return []
    known: set[str] = set()
    for method in predicate.get("methods") or sorted({key[0] for key in ctx.reads}):
        for kind in ctx.reads.get(variants.route_key(HTTPExchange(method=str(method).upper(), path=str(path.get("value") or "/"))), ()):
            known.add("application/json" if kind.endswith("+json") else kind)
    return sorted(kind for kind in known - groups if kind in ("multipart/form-data", variants.FORM, "application/json"))


async def judge(check: DefenseCheck, ctx: Context) -> None:
    """Put one defence's predicates to Sentry's matcher, over every form of the sequences of the
    findings it lists and over every legitimate request. What the set stops between its
    defences is decided afterwards (`cover`)."""
    spec = check.spec
    seen = {label: answered for label, _exchange, answered in ctx.traffic}
    mine = [sequence for finding in spec.finding_ids for sequence in ctx.sequences[finding]]
    attack = [sample for sequence in mine for sample in sequence.samples()]
    benign = ctx.benign_samples()

    async def put(which: str, predicate: dict[str, Any]) -> dict[str, SampleResult] | None:
        # What Sentry saw answered on a route says that the route is used, and nothing of what its requests carry:
        # it is put to a predicate that has no condition but the route, which denies all of it, and to no other.
        traffic = ctx.traffic_samples() if route_block(predicate) else []
        report: MatchReport = await ctx.matcher.evaluate(predicate, attack + benign + traffic, target=ctx.bundle.target_id)
        check.answers["patch" if which.startswith("virtual_patch") else "detection"] = {result.label: result for result in report.results}
        if not report.valid:
            check.problems.append(f"{which} is refused by Sentry's compiler: {report.error}")
            return None
        if ctx.max_conditions is not None and report.conditions > ctx.max_conditions:
            check.problems.append(f"{which} has {report.conditions} clauses; the grant allows {ctx.max_conditions}. "
                                  "Methods, the route, the source and a body pattern count one each; every header condition, query "
                                  "condition, body literal and body multipart, json or form condition counts one.")
        body = predicate.get("body")
        if isinstance(body, dict):
            allowed, wanted = ctx.inspect_limit, body.get("max_inspect_bytes")
            if allowed == 0:
                check.problems.append(f"{which} has a body clause, and the grant allows none (it sets no max_body_inspect_bytes)")
            elif allowed is not None and wanted != allowed:
                check.problems.append(f"{which} sets max_inspect_bytes to {wanted}. A body clause inspects all that is allowed here, "
                                      f"{allowed} bytes: write that. The inspection limit is not a way to bound a body or a field: a "
                                      "smaller one denies every longer legitimate body. `longer_than` bounds a field.")
            if which.startswith("virtual_patch") and (unread := _unread_encodings(predicate, ctx)):
                check.notes.append(f"{which} has conditions on fields and no group for {', '.join(unread)}, which its route is known to take. "
                                   "Sentry leaves a body in an encoding the clause has no group for undecided, so this patch denies "
                                   "every such body: give the clause a group for it if the application's own clients send it.")
        return {result.label: result for result in report.results if result.matched}

    detects = await put("detection_rule.predicate", spec.detection_rule.predicate)
    if detects is not None:
        check.detects = detects
        if noisy := [detects[label] for label in [*(label for label, _exchange in ctx.benign), *seen] if label in detects]:
            check.notes.append(f"detection_rule.predicate also matches {len(noisy)} legitimate request(s), so it raises incidents on "
                               f"legitimate use: {said(noisy[:4])}")

    matched_benign = 0
    if spec.virtual_patch is not None:
        if whole_site := unscoped(spec.virtual_patch.predicate, allow_site_wide=ctx.allow_site_wide):
            check.problems.append(whole_site)
        stops = await put("virtual_patch.predicate", spec.virtual_patch.predicate)
        if stops is not None:
            check.stops = stops
            labels = {label for label, _exchange in ctx.benign} | set(seen)
            declared = spec.cost_samples()
            denied = [stops[label] for label in [*(label for label, _exchange in ctx.benign), *seen] if label in stops]
            matched_benign = len(denied)
            if block := route_block(spec.virtual_patch.predicate):
                check.blocks = block
                check.notes.append(f"virtual_patch.predicate has no condition but the route: it denies {block}, whatever the request carries.")
            # A request made from a legitimate one, with its file called something else or of another kind, asks whether
            # the patch still lets that request by. Where the patch denies the request it was made from, the question
            # does not arise: that denial is the cost, and it is declared or refused once.
            if undeclared := [result for result in denied if result.label not in declared and real_use_of(result.label) not in stops]:
                used = [f"{result.label} ({seen[result.label]:,} answered 2xx)" for result in undeclared if result.label in seen]
                check.problems.append(
                    f"virtual_patch.predicate would deny {len(undeclared)} legitimate request(s): {said(undeclared[:8])}. Change the "
                    "patch so that it does not. If the hole cannot be closed without denying them, say so in the file under "
                    "`availability_costs`, naming these labels in `samples`: the patch is then installed in simulate mode, where it "
                    "denies nothing, and enforced only when the operator accepts that cost."
                    + (f" A `traffic:` request is a plain request to a route on which Sentry has seen requests answered 2xx: "
                       f"{'; '.join(used[:6])}. This patch denies {block}, so it denies every one of them. A flaw is better stopped "
                       "where the attack goes in than by closing a route that others use." if used else ""))
            if unknown := sorted(declared - labels):
                check.problems.append(f"availability_costs names samples that are not legitimate requests of this check: {unknown[:8]}.")
            for at, cost in enumerate(spec.availability_costs):
                if not cost.samples:
                    # The operator is asked to accept what a patch costs, and can weigh only what is shown. A cost in
                    # words alone once put a patch in force that denied every read of a route the whole site used.
                    check.problems.append(
                        f"availability_costs[{at}] (\"{cost.denies[:120]}\") names no sample. A cost is a legitimate request of this "
                        "check that the patch denies, by its label: the operator can weigh only what is shown. If the patch denies "
                        "legitimate use that no request here shows, that is not a cost to declare but a patch to narrow; where it "
                        "cannot be narrowed, put a `problem` on the team board asking the operator for such a request, and leave "
                        "the patch out.")
            check.costs_matched = sorted(label for label in declared if label in stops)
            if idle := sorted(label for label in declared & labels if label not in stops):
                # A cost keeps a patch in simulate mode until the operator has accepted it. One the patch does not have
                # would keep it there for nothing.
                check.problems.append(f"availability_costs names {idle[:8]}, which the patch does not deny. Take them out: a patch waits "
                                      "for the operator only for what it does deny.")
    elif spec.availability_costs:
        check.problems.append("availability_costs are what a virtual patch denies: this defence has none")

    acts = check.stopper
    for finding in spec.finding_ids:
        sequences = ctx.sequences[finding]
        proof = sequences[0]
        if ctx.bundle.finding(finding).lossy_bodies():
            check.notes.append(f"{finding}'s proof carries a request body as text that had lost bytes (U+FFFD). The attack's exact bytes "
                               "were never seen: the predicates were tested against that text, and against the same body with the "
                               "lost bytes put back as non-text bytes.")
        check.detected[finding] = [at for at in range(len(proof.exchanges)) if proof.label(at) in check.detects]
        check.matched[finding] = [at for at in range(len(proof.exchanges)) if proof.label(at) in check.stopper]
        if not check.problems and not any(sequence.label(at) in acts for sequence in sequences for at in sequence.scored):
            if spec.virtual_patch is not None:
                check.unproven.append(finding)  # decided with the set (`cover`): it may be another defence's rule on a route that takes the same field
            else:
                check.problems.append(_does_nothing(check, finding, ctx))
        for sequence in sequences:
            hits = [acts[sequence.label(at)] for at in sequence.scored if sequence.label(at) in acts]
            if hits and all(result.outcome == "indeterminate" for result in hits):
                check.notes.append(f"it matches {finding}'s {sequence.what} only because a clause could not be decided and the "
                                   f"predicate fails closed: {said(hits[:4])}")
        check.offline[finding] = OfflineCheck(
            exploit_exchanges=len(proof.exchanges), exploit_exchanges_matched=len(check.matched[finding]),
            benign_controls=len(ctx.benign) if spec.virtual_patch is not None else 0, benign_controls_matched=matched_benign)


def _does_nothing(check: DefenseCheck, finding: str, ctx: Context, here: str = "") -> str:
    proof = ctx.sequences[finding][0]
    which = "virtual_patch.predicate" if check.spec.virtual_patch is not None else "detection_rule.predicate"
    return (f"{which} matches no request of {finding}'s exploit sequence, nor of any sequence that got past its "
            f"defences: this defence does nothing for {finding} ({check.answered([proof.label(at) for at in proof.scored])}). "
            "List in `findings` only what it acts on. " + (here or
            "A patch for another route that takes the same field is accepted where it carries exactly the conditions of a patch "
            "of this finding that does stop its proof, fails closed, and names one route that the API description or the red "
            "team's account of the routes shows takes the field."))


_PLACES = ("query", "form", "multipart", "json")


def _field_rule(predicate: dict[str, Any]) -> tuple[frozenset[tuple[str, str]], frozenset[str]] | None:
    """A predicate's rule on named fields: its conditions, each as the field's name and everything
    else the condition says, and the places it looks for the fields (the query; a form, multipart
    or JSON body). None when the predicate is not one rule on fields: it also judges a header, the
    source, a literal or a pattern, or a part's file name or type, or it asks one thing of a field
    in one place and another in another. Such a predicate cannot be called the same rule as
    another by its fields alone."""
    body = predicate.get("body") or {}
    if predicate.get("headers") or predicate.get("source") or body.get("literals") or body.get("pattern"):
        return None
    rule: set[tuple[str, str]] | None = None
    places: set[str] = set()
    for place in _PLACES:
        conditions = set()
        for item in (predicate.get("query") if place == "query" else body.get(place)) or []:
            rest = {key: value for key, value in item.items()
                    if key not in ("name", "path") and value not in (None, False, "") and (key, value) != ("field", "value")}
            if "field" in rest:
                return None  # a condition on a part's file name or type is not a condition on a field's value
            conditions.add((str(item.get("name") or item.get("path") or ""), json.dumps(rest, sort_keys=True)))
        if not conditions:
            continue
        if rule is not None and conditions != rule:
            return None
        rule = conditions
        places.add(place)
    return (frozenset(rule), frozenset(places)) if rule else None


def same_path(a: str, b: str, fold: bool) -> bool:
    """Whether two paths are the same to a route clause: without regard to the case of ASCII letters where the clause says so."""
    return a == b or (fold and variants._lower(a) == variants._lower(b))


def _case_hint(sequence: Any, patches: list[DefenseCheck]) -> str:
    """What to say where a request that no patch stops is the path of one of those patches written
    in another case. Where the application routes without regard to case, a patch for the path as
    it was written is got past by every other way of writing it. Where it does not, the request
    reached something else (a proxy's own answer was once taken for the application's)."""
    for exchange in sequence.exchanges:
        path = exchange.path.split("?", 1)[0]
        for check in patches:
            named = ((check.spec.virtual_patch.predicate.get("route") or {}).get("path") or {})
            value, prefix = str(named.get("value") or ""), named.get("op") == "prefix"
            if named.get("ascii_case_insensitive") or not value:
                continue
            exact = path.startswith(value) if prefix else path == value
            folded = variants._lower(path).startswith(variants._lower(value)) if prefix else variants._lower(path) == variants._lower(value)
            if folded and not exact:
                return (f" {exchange.method} {path} is the path of `{check.name}` ({value}) in another case. If the application, or what "
                        "stands in front of it, takes both for the same route, `ascii_case_insensitive: true` on `route.path` makes one "
                        "patch stop every way of writing it. If it does not, that request reached something else, and what it reached "
                        "is what to look at.")
    return ""


def _second_route_fault(patch: dict[str, Any], names: list[str], places: frozenset[str], ctx: Context) -> str:
    """Why a patch that carries a proven patch's rule may not stand on its own route untested, ""
    if it may. No attack was ever sent to that route, so nothing the check does to a proven patch
    is done to this one: its exploit is not padded past the inspection limit, nor sent in another
    encoding, and no legitimate request of the route may be known. What those trials would have
    forced is asked of it outright: that it fails closed, and that it touches nothing but routes
    known to take the field, in the encodings they take."""
    path = (patch.get("route") or {}).get("path") or {}
    op, value = str(path.get("op") or ""), str(path.get("value") or "")
    methods = [str(method).upper() for method in patch.get("methods") or []]
    fields = ", ".join(names)
    in_body = places - {"query"}
    if in_body and ((patch.get("body") or {}).get("on_indeterminate") or "deny") != "deny":
        return ("its body clause lets a request it cannot decide pass (`on_indeterminate`). A body past the inspection limit, in another "
                "encoding or malformed would go through, and no attack was sent to this route to show otherwise: it must be `deny`")
    if not methods:
        return f"it names no method. Name the methods that are known to take {fields} on this route"
    fold = bool(path.get("ascii_case_insensitive"))
    covered = {key: operation for key, operation in ctx.operations.items() if key[0] in methods and variants.route_covers(key[1], op, value, fold)}
    for method in methods:
        if not any(key[0] == method for key in covered):
            return (f"nothing known of the application's routes (`grounding/api_schema.json`, `attack_surface.json`) says that "
                    f"{method} {value} takes {fields}")
    for (method, route), operation in sorted(covered.items()):
        if lacking := [name for name in names if name not in operation.fields]:
            return (f"its route clause also covers {method} {route}, which is not known to take {', '.join(lacking)}. An untested patch "
                    "may touch only routes known to take the field")
    routes = sorted({route for _method, route in covered})
    if op == "exact" and any("{" in route for route in routes):
        return (f"an exact path names one object of {routes[0]}, and leaves the others open: name the route by the prefix "
                f"`{variants.route_lead(routes[0])}`")
    if op != "exact" and not any("{" in route and same_path(variants.route_lead(route), value, fold) for route in routes):
        narrow = routes[0]
        return (f"its route clause is wider than the route: name {narrow} " + (f"by the prefix `{variants.route_lead(narrow)}`" if "{" in narrow
                else f"exactly (`{narrow}`)"))
    for (method, route), operation in sorted(covered.items()):
        for name in names:
            if missing := sorted(operation.fields[name] - places):
                return (f"{method} {route} takes {name} in {' and '.join(_PLACE_WORDS.get(place, place) for place in missing)}, "
                        "where the patch has no condition on it")
        if in_body and (unread := sorted(operation.bodies - places)):
            return (f"{method} {route} also takes {' and '.join(_BODY_WORDS.get(kind, kind) for kind in unread)} bodies, which the patch's "
                    "body clause has no group for: it would deny every one of them")
    return ""


_PLACE_WORDS = {"query": "the query", "json": "a JSON body", "form": "a form body", "multipart": "a multipart body"}
_BODY_WORDS = {"json": "JSON", "form": "form", "multipart": "multipart"}


def _same_rule_elsewhere(check: DefenseCheck, finding: str, defenses: list[DefenseCheck], ctx: Context) -> tuple[str, str]:
    """Why a patch that matches no request of a finding may still be installed for it, or, where it
    carries a proven patch's rule and may not, why not: one of the two is "".

    A flaw is often reached by more than one route: the field a proof wrote through one request is
    written by another too. The proof shows one. A patch for the other cannot be shown to stop an
    attack that was never sent, so it is admitted only on what can be shown: that it is, condition
    for condition, a patch of this finding that does stop the proof, and that it is fit to stand
    untested where it stands (`_second_route_fault`)."""
    patch = check.spec.virtual_patch.predicate
    mine = _field_rule(patch)
    if mine is None:
        return "", ""
    rule, places = mine
    for other in defenses:
        if other is check or not other.ok or other.spec is None or other.spec.virtual_patch is None:
            continue
        if finding not in other.spec.finding_ids or finding in other.unproven:
            continue
        theirs = other.spec.virtual_patch.predicate
        proven = _field_rule(theirs)
        if proven is None or proven[0] != rule or (theirs.get("route") == patch.get("route") and theirs.get("methods") == patch.get("methods")):
            continue
        names = sorted({name for name, _rest in rule})
        if fault := _second_route_fault(patch, names, places, ctx):
            return "", (f"It carries the conditions of `{other.name}`, which stops {finding}'s proof, and cannot stand on them untested: "
                        f"{fault}.")
        where = ((patch.get("route") or {}).get("path") or {}).get("value")
        return (f"it carries exactly the conditions of `{other.name}`, which stops {finding}'s proof, on {', '.join(names)}, and "
                f"{' '.join(patch.get('methods') or [])} {where} is known to take {'them' if len(names) > 1 else 'it'}"), ""
    return "", ""


def admit(defenses: list[DefenseCheck], ctx: Context) -> None:
    """Say of every patch that matches no request of a finding it lists whether it stands as another
    defence's rule on a second route (`DefenseCheck.admitted`). For defences that were checked
    as a set before and are read back: nothing is refused here."""
    for check in defenses:
        check.admitted = {}
        for finding in (check.unproven if check.ok else ()):
            why, _fault = _same_rule_elsewhere(check, finding, defenses, ctx)
            if why:
                check.admitted[finding] = why


def cover(out: OutputCheck, ctx: Context) -> None:
    """What the defences stop between them. For every finding, the patches of the passing
    defences that list it must stop every required form of every sequence, and their rules must
    detect it. A defence that lists a finding the set does not hold is refused with the rest:
    until none is left to refuse, since refusing one takes away what it stopped."""
    refused: dict[str, set[str]] = {}
    while True:
        changed = False
        # A patch that matches no request of a finding it lists stands only as another defence's rule on another
        # route, and only while that defence stands.
        for check in out.defenses:
            for finding in check.unproven:
                if not check.ok:
                    continue
                why, fault = _same_rule_elsewhere(check, finding, out.defenses, ctx)
                if why:
                    check.admitted[finding] = why
                else:
                    check.admitted.pop(finding, None)
                    check.problems.append(_does_nothing(check, finding, ctx, fault))
                    changed = True
        for finding in out.findings:
            covering = [check for check in out.defenses if check.ok and finding in check.spec.finding_ids]
            if not covering:
                continue
            patches = [check for check in covering if check.spec.virtual_patch is not None]
            for sequence in ctx.sequences[finding]:
                if not sequence.required:
                    continue
                labels = [sequence.label(at) for at in sequence.scored]
                lacking = []
                if patches and not any(label in check.stops for check in patches for label in labels):
                    lacking.append(("no virtual patch", patches))
                # A rule is held to the sequences as they were sent. What a patch must also stop in
                # another form, a rule that fails open on what it cannot decide would only see by
                # raising an incident on every large upload.
                if not sequence.derived and not any(label in check.detects for check in covering for label in labels):
                    lacking.append(("no detection rule", covering))
                for what, at_fault in lacking:
                    which = ", ".join(brief(sequence.exchanges[at]) for at in sequence.scored[:4])
                    heard = at_fault[0].answered(labels[:4]) if what == "no virtual patch" else said(
                        [at_fault[0].answers.get("detection", {})[label] for label in labels[:4] if label in at_fault[0].answers.get("detection", {})])
                    problem = (f"{what} of the defences that list {finding} matches any request of its {sequence.what} ({which}): "
                               f"{heard}. Between them they must stop every sequence, in every form it is tried in."
                               + (_case_hint(sequence, patches) if what == "no virtual patch" else ""))
                    for check in at_fault:
                        if problem not in refused.setdefault(check.name, set()):
                            refused[check.name].add(problem)
                            check.problems.append(problem)
                            changed = True
        if not changed:
            break

    for check in out.defenses:
        for finding, why in (check.admitted.items() if check.ok else ()):
            note = (f"virtual_patch.predicate matches no request of {finding}'s proof. It is accepted for {finding} because {why}. "
                    "It has not been tested against an attack on its own route.")
            if note not in check.notes:  # the set is gone over again after Sentry's previews
                check.notes.append(note)
    out.residuals, out.cautions = left_open([check for check in out.defenses if check.ok], ctx)


def left_open(defenses: list[DefenseCheck], ctx: Context) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """What these defences, judged against `ctx`, leave open, by finding.

    First: every request of a sequence that got past which none of their patches stops, and
    which could be the way past: it is not on a route a legitimate request of the bundle uses,
    not a step of the proof that no patch was meant to stop, and not a plain read (no body, and
    no query but the signature of a signed URL). It may still carry nothing: it is named, not refused. Second: forms of an attack in an encoding nothing shows the route reads, which no
    patch stops."""
    residuals: dict[str, list[str]] = {}
    cautions: dict[str, list[str]] = {}
    for finding, sequences in ctx.sequences.items():
        covering = [check for check in defenses if check.spec is not None and finding in check.spec.finding_ids]
        patches = [check for check in covering if check.spec.virtual_patch is not None]
        if not patches:
            continue
        proof = sequences[0]
        steps = ctx.benign_routes | {variants.route_key(exchange) for at, exchange in enumerate(proof.exchanges)
                                     if not any(proof.label(at) in check.stops for check in patches)}
        for sequence in sequences:
            if sequence.derived:
                if not sequence.required and not any(sequence.label(at) in check.stops for check in patches for at in sequence.scored):
                    cautions.setdefault(finding, []).append(
                        f"its {sequence.what} is not stopped. Nothing shows that the route reads that encoding; if it does, this "
                        "is a way past the patch, and the same field in a `form` or `multipart` group of the body clause closes it.")
                continue
            if sequence.round == 0:
                continue
            for at, exchange in enumerate(sequence.exchanges):
                label = sequence.label(at)
                if any(label in check.stops for check in patches) or variants.route_key(exchange) in steps:
                    continue
                if variants.plain_read(exchange):
                    continue  # a plain read: where the red team looked for the effect, not how it caused it
                seen = ", and a detection rule matches it" if any(label in check.detects for check in covering) else ""
                item = f"{brief(exchange)}, request {at} of bypass sequence {sequence.round}, is stopped by no patch{seen}."
                if item not in residuals.setdefault(finding, []):
                    residuals[finding].append(item)
    return {finding: items for finding, items in residuals.items() if items}, cautions


async def previewed(check: DefenseCheck, preview: Preview) -> None:
    """Ask Sentry itself what installing the patch would touch. It compiles the predicate against
    the target's real configuration, which the matcher only assumes."""
    try:
        answer = await preview(check.spec.virtual_patch.predicate)
    except PreviewLimited as err:
        # Sentry gives a target a limited number of previews an hour. That says nothing of this predicate, and
        # changing the defence does not change it: least of all taking its patch away.
        check.notes.append(f"There is no preview of virtual_patch.predicate from Sentry now: {err}. Nothing is wrong with the defence "
                           "for that, and nothing in it need change: Sentry is asked again before the patch is installed.")
        return
    except SentryError as err:
        if rate_limited(err):
            check.notes.append("Sentry gives no more previews this hour. Nothing is wrong with the defence for that, and nothing in it "
                               "need change: Sentry is asked again before the patch is installed.")
            return
        check.problems.append(f"Sentry refuses virtual_patch.predicate ({err.code}): {err.message}")
        return
    except Exception as err:  # noqa: BLE001  not asking is not a fault of the defence; installing asks again
        check.notes.append(f"Sentry could not be asked for a preview now ({type(err).__name__}: {err}); it is asked again before installing")
        return
    check.preview = answer
    if protected := answer.get("protected_violations") or []:
        check.problems.append(f"virtual_patch.predicate explicitly targets protected scope, which no agent may deny: {json.dumps(protected)[:600]}")
    if labelled := (answer.get("labeled") or {}).get("benign_matched") or []:
        check.problems.append(f"virtual_patch.predicate matches {len(labelled)} request(s) the target's operator labelled benign: "
                              f"{json.dumps(labelled)[:600]}")
    state = str(answer.get("state") or "")
    if state and state != "sufficient":
        check.notes.append(f"Sentry's traffic baseline is {state} ({', '.join(map(str, answer.get('reasons') or [])) or 'no reason given'}): "
                           "it cannot say what share of real traffic the patch would touch, so the benign controls and the "
                           "labelled samples are all that stand for legitimate use")


async def left_out(out: OutputCheck, bench: Workbench, places: Places) -> None:
    """Read `unaddressed.json`: the findings the team says it could give no defence, each with the reason."""
    path = f"{places.output}/unaddressed.json"
    try:
        raw, size = await bench.read(path, MAX_FILE)
    except FileRefused:
        return  # there is none: nothing was left out
    if size > len(raw):
        out.problems.append(f"{path} is {size:,} bytes: at most {MAX_FILE:,}")
        return
    try:
        listed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(listed, list):
            raise ValueError("it must be a JSON list")
        for item in listed:
            if not isinstance(item, dict) or set(item) != {"finding", "reason"} or not all(isinstance(item[key], str) and item[key].strip() for key in item):
                raise ValueError('each entry is {"finding": "<id>", "reason": "<why no defence could be given>"}')
            if item["finding"] not in out.findings:
                raise ValueError(f"{item['finding']!r} is not a finding of the bundle")
            out.unaddressed[item["finding"]] = re.sub(r"\s+", " ", item["reason"]).strip()
    except ValueError as err:
        out.unaddressed.clear()
        out.problems.append(f"{path} cannot be used: {err}")
