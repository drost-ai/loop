"""Loop's own check of what the team left in its output folder.

This is the check that decides what may be installed. It runs on Loop's side of the workbench:

- a defence file is fetched from the workbench as bytes and read strictly: nothing in it is
  repaired, renamed or dropped;
- the requests a predicate is tested against are built from the findings bundle Loop holds in
  memory, as exact bytes, never from a file the team could have written;
- the verdicts are those of Sentry's own compiler and matcher (`matcher.py`).

What it asks of a defence:

- both predicates compile, within the grant's limits;
- the detection rule matches at least one request of the exploit sequence of every finding
  the defence covers, and the virtual patch does too;
- the virtual patch matches no benign control of any finding in the bundle, so no defence of
  the set breaks legitimate use that another finding recorded;
- the virtual patch names a route: a deny for the whole site is never installed, because the
  requests it is tested against stand only for the routes the findings are on;
- in a revision, the same holds of every request sequence that got past the defence before;
- where Sentry can be asked, its own preview accepts the patch, with no protected route and
  no labelled benign sample in it;
- its detection rule has a name of its own: not another defence's, and not that of a rule that
  was active on the target before the engagement.

And of the set: every finding of the bundle has a stated outcome. It is covered by a defence, or
it is listed in `unaddressed.json` with the reason. "Detect only" is a defence, and a valid one.
"""
from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from ..contracts import (
    DEFENSE_NAME_RE,
    DefenseSpec,
    FindingsBundle,
    HTTPExchange,
    OfflineCheck,
    sha256_hex,
)
from ..matcher import Matcher, MatchReport, SampleResult
from ..sentry_client import SentryError
from ..workbench import FileRefused, Workbench
from .project import Limits, Places, proof_samples, restored, sequence_samples, with_binary_multipart

MAX_DEFENSES = 64  # defence files one output folder may hold
MAX_FILE = 262_144  # bytes of one defence file
Preview = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]

STANDARD_REQUEST_HEADERS = frozenset({
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "authorization",
    "cache-control",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "date",
    "dnt",
    "expect",
    "forwarded",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "origin",
    "pragma",
    "proxy-authorization",
    "range",
    "referer",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "via",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-requested-with",
})


@dataclass
class DefenseCheck:
    """How one defence file stands."""

    name: str  # the file's name without .json
    path: str
    spec: DefenseSpec | None = None
    text: str = ""  # the file as it was read
    problems: list[str] = field(default_factory=list)  # why it cannot be installed as it is
    notes: list[str] = field(default_factory=list)  # worth knowing, and not a reason to refuse it
    # For each finding it covers: the requests of the exploit sequence that its virtual patch
    # matches (its detection rule, when it has no patch), by their place in the sequence.
    matched: dict[str, list[int]] = field(default_factory=dict)
    detected: dict[str, list[int]] = field(default_factory=dict)  # the same, for the detection rule
    offline: dict[str, OfflineCheck] = field(default_factory=dict)
    preview: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.spec is not None and not self.problems


@dataclass
class OutputCheck:
    findings: list[str]  # the bundle's findings, in its order
    defenses: list[DefenseCheck] = field(default_factory=list)
    unaddressed: dict[str, str] = field(default_factory=dict)  # findings the team says it left, and why
    problems: list[str] = field(default_factory=list)  # problems of the set, not of one defence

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
        covered = sum(1 for finding in self.findings if self.covering(finding))
        lines += ["", f"RESULT: {'the output passes' if self.ok else 'the output does not pass'}. "
                      f"{len(self.accepted())} of {len(self.defenses)} defences pass; {covered} of {len(self.findings)} findings "
                      "are covered by a defence that passes."]
        return "\n".join(lines)


def _is_specific_exploit_header_guard(predicate: dict[str, Any]) -> bool:
    """Whether an unscoped/site-wide predicate safely targets only a specific non-standard exploit
    header (such as `x-middleware-subrequest` or `x-original-url`) with no query or body clause."""
    if predicate.get("query") or predicate.get("body"):
        return False
    headers = predicate.get("headers")
    if not isinstance(headers, list) or not headers:
        return False
    has_nonstandard_positive = False
    for cond in headers:
        if not isinstance(cond, dict):
            return False
        name = str(cond.get("name") or "").strip().lower()
        op = str(cond.get("op") or "").strip()
        if not name:
            return False
        if op in ("present", "equals", "contains", "regex") and name not in STANDARD_REQUEST_HEADERS and not name.startswith("sec-"):
            has_nonstandard_positive = True
    return has_nonstandard_positive


def unscoped(predicate: dict[str, Any], *, allow_site_wide: bool = False) -> str:
    """Why a virtual patch is not scoped to a route: "" when it is.

    A patch is installed for the route its findings are on. A deny with no route clause, or for
    everything under `/`, would act on the whole site, and the requests it is tested against
    stand only for the routes the findings are on — except when `allow_site_wide` is set or the
    predicate blocks only a specific non-standard exploit header across the site."""
    if allow_site_wide:
        return ""
    route = predicate.get("route")
    if not isinstance(route, dict) or not route:
        if _is_specific_exploit_header_guard(predicate):
            return ""
        return ("virtual_patch.predicate names no route. A patch is installed for the route its findings are on, never for the "
                "whole site: give it `route` (only a specific non-standard exploit-header guard may omit `route`). A flaw that "
                "every route exposes otherwise gets a detection rule, and the operator decides about a site-wide block.")
    path = route.get("path")
    if isinstance(path, dict) and path.get("op") == "prefix" and str(path.get("value") or "").strip() in ("", "/"):
        if _is_specific_exploit_header_guard(predicate):
            return ""
        return ("virtual_patch.predicate has the prefix `/`, which is the whole site. A patch is installed for the route its "
                "findings are on: name that route (unless guarding only a specific non-standard exploit header).")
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
) -> OutputCheck:
    """Check the output folder as it stands. `bypasses` are, for each finding, the request
    sequences that got past its defence in earlier rounds: a defence must stop those too."""
    findings = [proof.finding_id for proof in bundle.findings]
    out = OutputCheck(findings=findings)
    folder = f"{places.output}/defenses"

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

    benign: list[dict[str, Any]] = []  # the benign controls of every finding
    for proof in bundle.findings:
        benign += proof_samples(proof)[1]
        # A control whose body had lost its bytes is also tried as it was on the wire: not valid
        # UTF-8. A patch that denies whatever it cannot decide would deny that upload.
        benign += [control.with_lost_bytes_restored().sample(f"benign-bytes:{proof.finding_id}:{at}")
                   for at, control in enumerate(proof.benign_controls) if control.body_is_lossy()]
        benign += [sib.sample(f"benign-multipart-bytes:{proof.finding_id}:{at}")
                   for at, control in enumerate(proof.benign_controls)
                   if (sib := control.with_binary_multipart_sibling()) is not None]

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
        await judge(check, bundle, matcher, limits, benign, bypasses or {}, allow_site_wide=allow_site_wide)
        if check.ok and check.spec.virtual_patch is not None and preview is not None:
            await previewed(check, preview)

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

    await left_out(out, bench, places)
    for finding, reason in out.unaddressed.items():
        if covering := out.covering(finding):
            out.problems.append(f"{finding} is listed in unaddressed.json ({reason[:80]}) and is also covered by defence "
                                f"`{covering[0].name}`: it is one or the other")
    return out


async def judge(check: DefenseCheck, bundle: FindingsBundle, matcher: Matcher, limits: Limits, benign: list[dict[str, Any]],
                bypasses: dict[str, list[tuple[HTTPExchange, ...]]], *, allow_site_wide: bool = False) -> None:
    """Put a defence's predicates to Sentry's matcher, over the requests of the findings it covers."""
    spec = check.spec
    # The request sequences each predicate must stop: for every covered finding its exploit
    # sequence, and every sequence that got past this finding's defence before.
    sequences: list[tuple[str, str, list[dict[str, Any]]]] = []  # (finding, what it is, its requests)
    lost = "with the bytes its text body had lost put back as non-text bytes"
    for finding in spec.finding_ids:
        proof = bundle.finding(finding)
        sequences.append((finding, "exploit sequence", proof_samples(proof)[0]))
        # A body that came as text with U+FFFD in it was binary on the wire. The predicate must
        # stop the request as it was there, not only its rendering as text.
        if (whole := restored(proof.exploit_sequence)) is not None:
            sequences.append((finding, f"exploit sequence {lost}", sequence_samples("exploit-bytes", finding, whole)))
            check.notes.append(f"{finding}'s proof carries a request body as text that had lost bytes (U+FFFD). The attack's exact bytes "
                               "were never seen: the predicates were tested against that text, and against the same body with the "
                               "lost bytes put back as non-text bytes.")
        if (mp_bin := with_binary_multipart(proof.exploit_sequence)) is not None:
            sequences.append((finding, "exploit sequence with a binary multipart file part",
                              sequence_samples("exploit-multipart-bytes", finding, mp_bin)))
        for at, sequence in enumerate(bypasses.get(finding, []), 1):
            sequences.append((finding, f"bypass sequence {at}", sequence_samples(f"bypass{at}", finding, sequence)))
            if (whole := restored(sequence)) is not None:
                sequences.append((finding, f"bypass sequence {at} {lost}", sequence_samples(f"bypass{at}-bytes", finding, whole)))
            if (mp_bin := with_binary_multipart(sequence)) is not None:
                sequences.append((finding, f"bypass sequence {at} with a binary multipart file part",
                                  sequence_samples(f"bypass{at}-multipart-bytes", finding, mp_bin)))
    attack = [sample for _finding, _what, samples in sequences for sample in samples]

    async def put(which: str, predicate: dict[str, Any], samples: list[dict[str, Any]]) -> MatchReport | None:
        report = await matcher.evaluate(predicate, samples, target=bundle.target_id)
        if not report.valid:
            check.problems.append(f"{which} is refused by Sentry's compiler: {report.error}")
            return None
        if limits.max_predicate_conditions is not None and report.conditions > limits.max_predicate_conditions:
            check.problems.append(f"{which} has {report.conditions} clauses; the grant allows {limits.max_predicate_conditions}. "
                                  "Methods, the route, the source and a body pattern count one each; every header condition, "
                                  "query condition, body literal, body multipart condition and body json condition counts one.")
        body = predicate.get("body")
        if isinstance(body, dict) and limits.max_body_inspect_bytes is not None:
            wanted = body.get("max_inspect_bytes")
            if limits.max_body_inspect_bytes == 0:
                check.problems.append(f"{which} has a body clause, and the grant allows none (it sets no max_body_inspect_bytes)")
            elif isinstance(wanted, int) and wanted > limits.max_body_inspect_bytes:
                check.problems.append(f"{which} inspects {wanted} body bytes; the grant allows {limits.max_body_inspect_bytes}")
        return report

    def stopped(which: str, report: MatchReport, into: dict[str, list[int]]) -> None:
        """Whether the predicate matches at least one request of every sequence."""
        results = report.by_label()
        for finding, what, samples in sequences:
            judged = [results[sample["label"]] for sample in samples]
            hits = [at for at, result in enumerate(judged) if result.matched]
            if what == "exploit sequence":
                into[finding] = hits
            if not hits:
                check.problems.append(f"{which} matches no request of {finding}'s {what}: {said(judged)}")
            elif undecided := [result for result in judged if result.matched and result.outcome == "indeterminate"]:
                check.notes.append(f"{which} matches {finding}'s {what} only because a clause could not be decided and the "
                                   f"predicate fails closed: {said(undecided)}")

    detection = await put("detection_rule.predicate", spec.detection_rule.predicate, attack + benign)
    if detection is not None:
        stopped("detection_rule.predicate", detection, check.detected)
        results = detection.by_label()
        if noisy := [results[sample["label"]] for sample in benign if results[sample["label"]].matched]:
            check.notes.append(f"detection_rule.predicate also matches {len(noisy)} benign control(s), so it raises incidents on "
                               f"legitimate requests: {said(noisy[:4])}")

    matched_benign = 0
    if spec.virtual_patch is not None:
        if whole_site := unscoped(spec.virtual_patch.predicate, allow_site_wide=allow_site_wide):
            check.problems.append(whole_site)
        patch = await put("virtual_patch.predicate", spec.virtual_patch.predicate, attack + benign)
        if patch is not None:
            stopped("virtual_patch.predicate", patch, check.matched)
            results = patch.by_label()
            blocked = [results[sample["label"]] for sample in benign if results[sample["label"]].matched]
            matched_benign = len(blocked)
            if blocked:
                check.problems.append(f"virtual_patch.predicate would deny {len(blocked)} benign control(s), which are legitimate "
                                      f"requests: {said(blocked[:8])}")
    else:
        check.matched = dict(check.detected)

    for finding in spec.finding_ids:
        total = len(bundle.finding(finding).exploit_sequence)
        check.offline[finding] = OfflineCheck(
            exploit_exchanges=total, exploit_exchanges_matched=len(check.matched.get(finding, [])),
            benign_controls=len(benign) if spec.virtual_patch is not None else 0, benign_controls_matched=matched_benign)


async def previewed(check: DefenseCheck, preview: Preview) -> None:
    """Ask Sentry itself what installing the patch would touch. It compiles the predicate against
    the target's real configuration, which the matcher only assumes."""
    try:
        answer = await preview(check.spec.virtual_patch.predicate)
    except SentryError as err:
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
