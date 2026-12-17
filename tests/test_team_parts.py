"""The parts of the team that are code, not models: the staged project, the readers' rows and
board, the team board, and Loop's check of the output folder."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import os
from pathlib import Path

import pytest

from drost_loop.contracts import HTTPExchange
from drost_loop.matcher import SentryMatcher
from drost_loop.team import board as boards
from drost_loop.team.checks import check_output, unscoped
from drost_loop.team.project import Grounding, Limits, Places, Project
from drost_loop.team.whiteboard import Refused, Whiteboard
from drost_loop.workbench import Workbench

from .helpers import as_text, shop_bundle

FINDINGS = ["F-001", "F-002", "F-003", "F-004"]


def staged(tmp_path: Path, **limits) -> Project:
    project = Project(tmp_path / "cases", shop_bundle("http://127.0.0.1:1"), Grounding(limits=Limits(**limits)), readers=2)
    project.stage()
    return project


def defence_row(row_id: str, findings: list[str], **more) -> dict:
    name = findings[0]
    return {"id": row_id, "kind": "defence", "subject": f"injection through {name}", "findings": findings,
            "sources": [{"file": f"findings/{name}.json", "locator": "exploit_sequence[0]", "quote": '"method": "GET"'}],
            "carrier": {"route": "GET /api/items", "location": "query", "name": "sort"},
            "requires": "deny what is not a sort key", "legitimate": "a column name, from the benign controls",
            "patchability": "edge_patchable", "readings": [], "test": "the exploit is matched and the benign controls are not", **more}


def jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


# ---------------------------------------------------------------------------- the project folder


def test_the_project_folder_carries_exact_bytes_and_is_the_synthesizers_alone(tmp_path: Path) -> None:
    project = staged(tmp_path, max_predicate_conditions=8)
    folder = project.folder / "project"
    assert project.case_id.startswith("eng_shop_demo_0001-") and len(project.case_id) == len("eng_shop_demo_0001-") + 8
    body = (folder / "findings" / "F-003" / "exploit-0.body").read_bytes()
    assert b"\x89PNG" in body and b"pg_sleep" in body  # the bytes themselves, not a rendering of them
    samples = [json.loads(line) for line in (folder / "findings" / "F-003" / "requests.jsonl").read_text().splitlines()]
    # The proof's own requests, and the ones Loop makes from them: what its check tries a defence against.
    assert [sample["label"] for sample in samples] == ["exploit:F-003:0", "exploit-padded:F-003:0", "exploit-as-form:F-003:0",
                                                       "benign:F-003:0", "benign-large:F-003:0", *REAL_USE]
    assert "expect_match" not in samples[0] and samples[3]["expect_match"] is False and "body_base64" in samples[0]
    assert json.loads((folder / "grounding" / "limits.json").read_text())["max_predicate_conditions"] == 8
    brief = (folder / "task.md").read_text()
    assert "`F-003`" in brief and "four findings" not in brief and "4 findings" in brief
    # Loop keeps its own copy of everything it wrote, and that copy is what its checks read.
    assert project.text("findings/F-001.json") == (folder / "findings" / "F-001.json").read_text()
    assert project.text("project/task.md") == brief and project.text("findings/nope.json") is None
    # The project folder cannot be written by the group; the shared folders can.
    assert (folder.stat().st_mode & 0o777, (folder / "task.md").stat().st_mode & 0o777) == (0o755, 0o644)
    assert (project.folder.stat().st_mode & 0o777) == 0o755
    for shared in ("team", "team/rows", "team/scratch/reader-2", "work", "output", "output/defenses"):
        assert (project.folder / shared).stat().st_mode & 0o777 == 0o775
    with pytest.raises(FileExistsError):  # a case folder is made fresh, never taken over
        os.mkdir(project.folder)


# ---------------------------------------------------------------------------- the instructions


def test_every_name_in_the_instructions_is_filled_and_nothing_put_in_is_read_again() -> None:
    import re

    from drost_loop.team import pipeline

    places = Places()

    def system(template: str, **values) -> str:
        return pipeline.fill(pipeline.fill(template, SENTRY=pipeline.SENTRY), project=places.project, team=places.team, work=places.work,
                             output=places.output, **values)

    position = pipeline.fill(pipeline.POSITIONS["builder"], cap=6, first=1, before=2)
    rendered = [system(pipeline.READER, N=1, **pipeline.readers_in_words(2)), system(pipeline.READER_ROUND_2, N=2, **pipeline.readers_in_words(3)),
                system(pipeline.ENGINEER, K=3, POSITION=position, concurrent=3, readers="two readers", calls=48, warn=40)]
    rendered += [pipeline.fill(text, cap=6, first=1, before=2, done=4, follows=pipeline.FOLLOWS[True]) for text in pipeline.POSITIONS.values()]
    for text in rendered:
        assert re.findall(r"\{[A-Za-z_][A-Za-z0-9_]*\}", text) == [], text[:80]
    # The gateway's grammar is in both sets of instructions, with its braces as they are.
    assert '"max_inspect_bytes": 65536' in rendered[0] and "`{0,200}`" in rendered[2] and "project/grounding/limits.json" in rendered[2]
    # The instructions are about any application. They name no field or route of one that Loop was tried on.
    for text in rendered:
        assert not re.search(r"caption|studio|storage_key|photos/confirm", text, re.IGNORECASE)
    # What a patch costs legitimate use is the operator's to accept, and the engineers are told how to say it.
    assert "availability_costs" in rendered[2] and "installs it in simulate mode" in rendered[2] and "A flaw that several routes reach gets a defence for each" in rendered[2]
    assert "open_question" in rendered[0] and "the question you would put to the operator" in rendered[0]
    # What is put in is not read for names: text from a finding cannot pick up a value meant for the instructions.
    assert pipeline.fill("{a} {b}", a="{b}", b="x") == "{b} x"


# ---------------------------------------------------------------------------- the readers' rows


def test_a_readers_rows_are_checked_for_form_coverage_and_quotes(tmp_path: Path) -> None:
    project = staged(tmp_path)
    good = [defence_row("R1-001", ["F-001", "F-002"]),
            defence_row("R1-002", ["F-003"], sources=[{"file": "findings/F-003/exploit-0.body", "locator": "part description", "quote": 'name="description"'}]),
            defence_row("R1-003", ["F-004"], patchability="detect_only_logic"),
            {"id": "R1-004", "kind": "constraint", "subject": "what sort carries", "findings": [],
             "sources": [{"file": "grounding/limits.json", "locator": "matcher_max_inspect_bytes", "quote": "matcher_max_inspect_bytes"}],
             "requires": "sort is a column name", "readings": [], "test": "benign controls pass"}]
    passed, report = boards.check_rows(jsonl(good), 1, project.text, FINDINGS)
    assert passed, report

    # A quote that is not in the file it cites, a finding left out, and a defence with no carrier.
    bad = [dict(defence_row("R1-001", ["F-001"]), sources=[{"file": "findings/F-001.json", "locator": "x", "quote": "DROP TABLE users"}]),
           {key: value for key, value in defence_row("R1-002", ["F-003"]).items() if key != "carrier"},
           defence_row("R2-003", ["F-009"])]
    passed, report = boards.check_rows(jsonl(bad) + "not json\n", 1, project.text, FINDINGS)
    assert not passed
    for said in ("the quote is not in findings/F-001.json", "needs carrier", "id must look like R1-001", "not in the bundle: ['F-009']",
                 "line 4: not JSON", "these findings are in no defence row: F-002, F-004"):
        assert said in report, (said, report)
    assert boards.check_rows("", 1, project.text, FINDINGS)[0] is False

    # A quote may be the text of a JSON string as it reads once parsed, not only as the file escapes it.
    assert boards.quoted_in("name' UNION", '{"q": "name\\u0027 UNION SELECT"}')
    assert not boards.quoted_in("  ", "anything")


def test_the_board_groups_rows_only_on_a_mutual_link_and_keeps_every_version(tmp_path: Path) -> None:
    project = staged(tmp_path)
    # Reader 1 puts the two sort findings together. Reader 2 keeps them apart.
    one = [defence_row("R1-001", ["F-001", "F-002"]), defence_row("R1-002", ["F-003"]), defence_row("R1-003", ["F-004"], patchability="detect_only_logic")]
    two = [defence_row("R2-001", ["F-001"]), defence_row("R2-002", ["F-002"]), defence_row("R2-003", ["F-003"]),
           defence_row("R2-004", ["F-004"], patchability="detect_only_logic")]
    rows = boards.rows_of({1: jsonl(one), 2: jsonl(two)})
    given = {1: boards.for_reader(rows, 1), 2: boards.for_reader(rows, 2)}
    assert [row["id"] for row in given[1]] == ["R2-001", "R2-002", "R2-003", "R2-004"]

    def answer(row_id: str, same: list[str], verdict: str = "agree", **more) -> dict:
        return {"row_id": row_id, "verdict": verdict, "checked": "the proof and its bytes", "same_as": same, **more}

    answers_1 = [answer("R2-001", ["R1-001"]), answer("R2-002", ["R1-001"], "disagree", my_reading="F-002 shares sort with F-001"),
                 answer("R2-003", ["R1-002"]), answer("R2-004", ["R1-003"])]
    answers_2 = [answer("R1-001", ["R2-001", "R2-002"]), answer("R1-002", ["R2-003"]), answer("R1-003", ["R2-004"]),
                 {"row_id": "NEW-2-001", "verdict": "new", "row": {
                     "kind": "constraint", "subject": "uploads carry binary parts", "findings": ["F-003"],
                     "sources": [{"file": "findings/F-003.json", "locator": "exploit_sequence[0]", "quote": "multipart/form-data"}],
                     "requires": "a body pattern cannot decide an upload", "readings": [], "test": "the patch matches the upload's bytes"}}]
    passed, report = boards.check_responses(jsonl(answers_1), 1, given[1], rows[1], project.text, FINDINGS)
    assert passed, report
    passed, report = boards.check_responses(jsonl(answers_2), 2, given[2], rows[2], project.text, FINDINGS)
    assert passed, report
    # An answer left out, one to a row that was not given, and a disagreement without a reading.
    passed, report = boards.check_responses(jsonl([answer("R2-001", ["R1-009"]), answer("R1-001", []), answer("R2-003", [], "disagree")]),
                                            1, given[1], rows[1], project.text, FINDINGS)
    assert not passed
    for said in ("same_as must be a list of your own row ids", "not a row you were given", "my_reading must say", "not answered: R2-002, R2-004"):
        assert said in report, (said, report)

    board = boards.build(rows, {1: jsonl(answers_1), 2: jsonl(answers_2)}, FINDINGS)
    by_rows = {tuple(row["id"] for row in group["versions"]): group for group in board}
    # R1-001 and R2-001 named each other first: one group, naming both findings. R2-002 named
    # R1-001 too, but R1-001's writer named R2-001 first, so it stays a group of its own, related.
    together = by_rows[("R1-001", "R2-001")]
    apart = by_rows[("R2-002",)]
    assert together["findings"] == ["F-001", "F-002"] and together["defence"] and not together["contested"]
    assert apart["findings"] == ["F-002"] and apart["contested"] and apart["related_groups"] == [together["group"]]
    assert together["related_groups"] == [apart["group"]]
    assert ("R1-002", "R2-003") in by_rows and ("R1-003", "R2-004") in by_rows
    added = by_rows[("NEW-2-001",)]
    assert not added["defence"] and added["kinds"] == ["constraint"] and added["readers"] == {1: "no answer", 2: "wrote"}
    assert [group["group"] for group in board] == [f"G-{n:03d}" for n in range(1, len(board) + 1)]
    assert boards.uncovered(board, FINDINGS) == []
    index = boards.index(board, [1, 2], FINDINGS)
    assert f"{together['group']} | defence | F-001 F-002" in index and "CONTESTED" in index
    assert "## " + together["group"] in boards.document(board, [1, 2])
    assert boards.summary(board, [1, 2]).startswith("8 rows in 5 groups (4 defence)")
    # With one reader there is nothing to link: every row is its own group.
    alone = boards.build({1: rows[1]}, {}, FINDINGS)
    assert len(alone) == 3 and all(group["readers"] == {1: "wrote"} for group in alone)
    assert boards.with_unread(alone, FINDINGS, [1]) == alone  # nothing was left unread

    # A finding no reader recorded is still a unit of work: it gets a group that says so.
    partial = boards.with_unread(boards.build({1: rows[1][:1], 2: []}, {}, FINDINGS), FINDINGS, [1, 2])
    assert [(group["group"], group["findings"], group["defence"]) for group in partial] == [
        ("G-001", ["F-001", "F-002"], True), ("G-002", ["F-003"], True), ("G-003", ["F-004"], True)]
    assert partial[1]["unread"] and partial[1]["readers"] == {1: "no row", 2: "no row"} and "Work from its proof" in partial[1]["subject"]
    assert "No reader recorded the findings of G-002, G-003" in boards.index(partial, [1, 2], FINDINGS)
    assert "## G-002: F-003: no reader recorded it" in boards.document(partial, [1, 2])
    nothing = boards.with_unread(boards.build({1: [], 2: []}, {}, FINDINGS), FINDINGS, [1, 2])
    assert [group["findings"] for group in nothing] == [[finding] for finding in FINDINGS] and boards.uncovered(nothing, FINDINGS) == []


# ---------------------------------------------------------------------------- the team board


def test_the_team_board_gives_each_defence_group_to_one_engineer_in_a_pass(tmp_path: Path) -> None:
    groups = [{"group": "G-001", "defence": True, "findings": ["F-001", "F-002"], "subject": "sort"},
              {"group": "G-002", "defence": True, "findings": ["F-003"], "subject": "description"},
              {"group": "G-003", "defence": False, "findings": [], "subject": "what sort carries"}]
    board = Whiteboard(tmp_path / "boards" / "team.db", groups)
    assert board.unclaimed(1) == ["G-001", "G-002"]
    board.claim("E1", "the sort parameter", "one defence for both findings", ["G-001"])
    with pytest.raises(Refused, match=r"already claimed in this pass: G-001 \(claimed by E1\)"):
        board.claim("E2", "sort again", "another", ["G-001"])
    with pytest.raises(Refused, match="not a defence group"):
        board.claim("E2", "the constraint", "nothing", ["G-003"])
    with pytest.raises(Refused, match="no group G-009"):
        board.claim("E2", "x", "y", ["G-009"])
    board.claim("E2", "the upload", "its defence", ["G-002"])
    board.claim("E3", "the test of the whole set", "a checked output folder", [])
    board.post("E1", "decision", "sort is a column name: deny anything else")
    with pytest.raises(Refused, match="kind is one of"):
        board.post("E1", "rumour", "x")
    board.done("E1", "sqli_items_sort.json passes the check")
    assert board.unclaimed(1) == [] and board.has_claimed("E3", 1) and not board.has_claimed("E4", 1)
    shown = board.show()
    assert "G-001 [claimed by E1] F-001 F-002: sort" in shown and "E1 (finished): G-001 | the sort parameter" in shown
    assert "E3 (working): the test of the whole set" in shown and "E1 decision: sort is a column name" in shown
    assert "G-003" not in shown.split("CLAIMS")[0]  # a constraint is not a unit of work

    # A revision is a new pass: a group can be claimed again, and the earlier work stays on the board.
    board.round = 2
    assert board.unclaimed(2, among=["G-001"]) == ["G-001"] and board.unclaimed(2) == ["G-001", "G-002"]
    assert "G-001 [unclaimed in this pass; built by E1 in an earlier one]" in board.show()
    board.claim("E5", "the bypassed sort defence", "a revision", ["G-001"])
    assert board.unclaimed(2, among=["G-001"]) == [] and board.claimed() == {"G-001": "E5", "G-002": "E2"}
    assert [entry["who"] for entry in board.entries() if entry["kind"] == "claim"] == ["E1", "E2", "E3", "E5"]
    board.close()
    # It is a file on Loop's side: opened again, everything is still there.
    assert len(Whiteboard(tmp_path / "boards" / "team.db", groups).entries()) == 6


# ---------------------------------------------------------------------------- Loop's check of the output


def defence_file(name: str, findings: list[str], *, patch: dict | None, detection: dict, cls: str = "edge_patchable", **more) -> str:
    return json.dumps({
        "format": "drost.loop.defense-file.v1", "defense": name, "groups": ["G-001"], "findings": findings, "patchability_class": cls,
        "detection_rule": {"rule_name": f"loop.{name}", "severity": "high", "detection_class": "attempt", "predicate": detection,
                           "reason": "detects the attack"},
        "virtual_patch": {"predicate": patch, "reason": "denies the attack"} if patch is not None else None,
        "rationale": "why it holds", **more})


SORT_SHAPE = {"methods": ["GET"], "route": {"path": {"op": "exact", "value": "/api/items"}},
              "query": [{"name": "sort", "op": "regex", "value": "[^A-Za-z0-9_]"}]}
UPLOAD = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/upload"}}}
INVOICES = {"methods": ["GET"], "route": {"path": {"op": "prefix", "value": "/api/invoices/"}}}


def body(**clause) -> dict:
    return {**UPLOAD, "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, **clause}}


DESCRIPTION = {"name": "description", "op": "contains", "value": "pg_sleep"}
# The description as a field, in both encodings of a form: what cannot be decided is denied.
FIELD = body(multipart=[DESCRIPTION], form=[DESCRIPTION], on_indeterminate="deny")
WATCH = body(multipart=[DESCRIPTION], form=[DESCRIPTION], on_indeterminate="pass")
# The same text searched for in the body's bytes, which cannot be decided beyond the inspection limit.
LITERAL = body(literals=[{"text": "pg_sleep", "ascii_case_insensitive": True}], on_indeterminate="deny")
# What Loop makes of the upload's legitimate request beyond its size: its file called what people call files, and as other kinds of file.
REAL_USE = ["benign-name:F-003:0", "benign-type-video:F-003:0", "benign-type-audio:F-003:0", "benign-type-pdf:F-003:0", "benign-type-webp:F-003:0"]
LARGE = {"availability_costs": [{"denies": "uploads larger than 65536 bytes", "reason": "the gateway cannot decide them", "samples": ["benign-large:F-003:0"]}]}


def checked(project: Project, matcher: SentryMatcher, files: dict[str, str], *, preview=None, bypasses=None, taken=None):
    for path in (project.folder / "output" / "defenses").glob("*"):
        path.unlink()
    (project.folder / "output" / "unaddressed.json").unlink(missing_ok=True)
    for name, text in files.items():
        (project.folder / "output" / name).write_text(text)
    return asyncio.run(check_output(
        Workbench(project.folder.parent, project.case_id, local=True), project.bundle, matcher, project.grounding.limits,
        places=Places(), revision=1, desired_mode="enforce", duration_seconds=3600, synthesizer_mode="test", bypasses=bypasses, preview=preview,
        taken_rule_names=taken, operator_benign=project.operator_benign, route_content_types=project.route_content_types(),
        operations=project.operations(), route_traffic=project.route_traffic()))


def test_a_patch_fitted_to_the_file_the_red_team_happened_to_send_does_not_pass(tmp_path: Path, sentry_match_bin: str) -> None:
    """A bundle's legitimate upload is one small image with a tidy name. A rule that holds the file's
    name to names like it, or its type to the types that were seen, passes every request anybody
    sent and denies the first user whose file is called `holiday (1).jpg` or is a video. Two such
    patches went in so, and it was the red team that found out, after they were enforced. Loop
    makes those requests itself, and the patch must let them by or say that it does not."""
    project = staged(tmp_path, max_predicate_conditions=8, max_body_inspect_bytes=65536)
    matcher = SentryMatcher(sentry_match_bin)

    def alone(condition: dict, **more):
        return checked(project, matcher, {"defenses/upload_file.json": defence_file(
            "upload_file", ["F-003"], patch=body(multipart=[condition], on_indeterminate="pass"), detection=WATCH, **more)}).defenses[0]

    name_as_seen = {"name": "file", "field": "filename", "op": "not_regex", "value": "[a-z0-9_]{1,16}\\.(png|jpg)"}
    types_as_seen = {"name": "file", "field": "content_type", "op": "not_regex", "value": "image/(png|jpeg)"}
    fitted = alone(name_as_seen)
    assert not fitted.ok and "would deny 1 legitimate request(s): benign-name:F-003:0: match" in " | ".join(fitted.problems), fitted.problems
    fitted = alone(types_as_seen)
    said = " | ".join(fitted.problems)
    assert not fitted.ok and "would deny 4 legitimate request(s)" in said and all(f"benign-type-{kind}:F-003:0" in said for kind in ("video", "audio", "pdf", "webp"))
    # A rule on what is dangerous in a name or a type, and not on what was seen, lets them by.
    assert "would deny" not in " | ".join(alone({"name": "file", "field": "filename", "op": "regex", "value": "[<>\"\\\\/]|\\.svg$"}).problems)
    assert "would deny" not in " | ".join(alone({"name": "file", "field": "content_type", "op": "regex", "value": "(?i)svg|html|xml"}).problems)
    # Where the type has to be held to a list, that is a cost, and the operator is shown the requests that show it.
    declared = alone(types_as_seen, availability_costs=[{"denies": "an upload that is not a PNG or a JPEG: a video, a sound file, a PDF, a WebP image",
                                                         "reason": "the route stores what it is given under the type it is given",
                                                         "samples": [f"benign-type-{kind}:F-003:0" for kind in ("video", "audio", "pdf", "webp")]}])
    assert "would deny" not in " | ".join(declared.problems) and len(declared.costs_matched) == 4
    # A patch that denies a request is not asked again about the requests made from it: that denial is the cost, and
    # it is declared once, by the request that was sent.
    every_png = {"name": "file", "field": "filename", "op": "regex", "value": "\\.png$"}
    undeclared = " | ".join(alone(every_png).problems)
    assert "would deny 2 legitimate request(s): benign:F-003:0: match; benign-large:F-003:0: match." in undeclared, undeclared
    costly = alone(every_png, availability_costs=[{"denies": "every upload of a PNG", "reason": "for the test", "samples": ["benign:F-003:0", "benign-large:F-003:0"]}])
    assert "would deny" not in " | ".join(costly.problems), costly.problems


def test_the_check_passes_a_whole_set_and_says_what_each_defence_matches(tmp_path: Path, sentry_match_bin: str) -> None:
    project = staged(tmp_path, max_predicate_conditions=8, max_body_inspect_bytes=65536)
    matcher = SentryMatcher(sentry_match_bin)
    seen = []

    async def preview(predicate: dict) -> dict:
        seen.append(predicate)
        return {"preview_id": "ip_x", "state": "insufficient", "reasons": ["no baseline"], "protected_violations": [], "labeled": {"benign_matched": []}}

    check = checked(project, matcher, {
        "defenses/sqli_items_sort.json": defence_file("sqli_items_sort", ["F-001", "F-002"], patch=SORT_SHAPE, detection=SORT_SHAPE,
                                                      assumptions=["sort is a column name"], bypass_resistance_notes=["any quote or space"]),
        "defenses/sqli_upload_description.json": defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH),
        "defenses/idor_invoices.json": defence_file("idor_invoices", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic"),
    }, preview=preview)
    assert check.ok, check.report()
    by_name = {item.name: item for item in check.defenses}
    sort = by_name["sqli_items_sort"]
    assert sort.spec.finding_ids == ("F-001", "F-002") and sort.spec.assumptions == ("sort is a column name",)
    assert sort.matched == {"F-001": [0], "F-002": [0]} and sort.detected == sort.matched
    # Five legitimate requests stand against every patch: the four of the bundle, and the upload grown past the inspection limit.
    assert sort.offline["F-002"].exploit_exchanges_matched == 1 and sort.offline["F-002"].benign_controls == 10
    assert sort.offline["F-002"].benign_controls_matched == 0 and sort.spec.proof_digests["F-001"] == project.bundle.finding("F-001").digest()
    # A detection rule that watches a route also sees legitimate requests on it: said, not refused.
    idor = by_name["idor_invoices"]
    assert idor.spec.virtual_patch is None and idor.matched == {"F-004": [0]} and "raises incidents on legitimate use" in idor.notes[0]
    assert len(seen) == 2 and any("baseline is insufficient" in note for note in sort.notes)  # Sentry is asked only about patches
    report = check.report()
    assert "RESULT: the output passes. 3 of 3 defences pass; 4 of 4 findings are covered" in report
    # The upload patch names the field. It stops the attack as it was sent, in the other form encoding, and behind a
    # file larger than the inspection limit, where the gateway finds the field as the upload arrives. And it spares
    # the legitimate upload grown to twice that limit: it costs legitimate use nothing.
    upload = by_name["sqli_upload_description"]
    assert {"exploit:F-003:0", "exploit-padded:F-003:0", "exploit-as-form:F-003:0"} == set(upload.stops)
    assert upload.stops["exploit-padded:F-003:0"].outcome == "match" and upload.answers["patch"]["benign-large:F-003:0"].outcome == "no_match"
    assert upload.offline["F-003"].benign_controls_matched == 0 and upload.costs_matched == [] and "declared cost" not in report
    assert check.residuals == {} and check.cautions == {}
    # The same text as a literal is searched for in the inspected bytes only. Beyond them it decides nothing, so it
    # stops the padded attack only by denying every large upload: a cost, declared, and the operator's to accept.
    costly = checked(project, matcher, {"defenses/sqli_upload_description.json": defence_file(
        "sqli_upload_description", ["F-003"], patch=LITERAL, detection=WATCH, **LARGE)})
    literal = costly.defenses[0]
    assert literal.ok and {"exploit:F-003:0", "exploit-padded:F-003:0", "exploit-as-form:F-003:0", "benign-large:F-003:0"} == set(literal.stops)
    assert literal.stops["exploit-padded:F-003:0"].reasons == ("body:over_budget",) and literal.costs_matched == ["benign-large:F-003:0"]
    assert literal.offline["F-003"].benign_controls_matched == 1 and literal.spec.availability_costs[0].denies == "uploads larger than 65536 bytes"
    assert "declared cost: denies uploads larger than 65536 bytes (benign-large:F-003:0)" in costly.report()
    assert "is installed in simulate mode until the operator accepts the cost" in costly.report()
    # What the check tries a defence against is what the team was given to test with, under the same labels.
    given = [json.loads(line)["label"] for line in project.text("findings/F-003/requests.jsonl").splitlines()]
    assert given == ["exploit:F-003:0", "exploit-padded:F-003:0", "exploit-as-form:F-003:0", "benign:F-003:0", "benign-large:F-003:0", *REAL_USE]
    assert set(upload.answers["patch"]) >= set(given)


def test_the_check_refuses_what_must_not_be_installed(tmp_path: Path, sentry_match_bin: str) -> None:
    project = staged(tmp_path, max_predicate_conditions=8, max_body_inspect_bytes=65536)
    matcher = SentryMatcher(sentry_match_bin)
    signature = {**SORT_SHAPE, "query": [{"name": "sort", "op": "contains", "value": "UNION", "ascii_case_insensitive": True}]}
    too_wide = {"methods": ["GET"], "route": {"path": {"op": "exact", "value": "/api/items"}}, "query": [{"name": "sort", "op": "present"}]}
    check = checked(project, matcher, {
        # A pattern over a binary upload decides nothing, and `pass` lets every upload through.
        "defenses/upload_pattern.json": defence_file("upload_pattern", ["F-003"], patch=body(pattern="pg_sleep", on_indeterminate="pass"), detection=WATCH),
        # Stops the proof of one finding and not the other it claims to cover.
        "defenses/sort_signature.json": defence_file("sort_signature", ["F-001", "F-002"], patch=signature, detection=signature),
        # Denies legitimate requests.
        "defenses/sort_any.json": defence_file("sort_any", ["F-001"], patch=too_wide, detection=SORT_SHAPE),
        # Not what the file says it is, and not something the compiler takes.
        "defenses/misnamed.json": defence_file("something_else", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic"),
        "defenses/bad_predicate.json": defence_file("bad_predicate", ["F-004"], patch=None, detection={**INVOICES, "case_insensitive": True}, cls="detect_only_logic"),
        "defenses/unknown_field.json": json.dumps({**json.loads(defence_file("unknown_field", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic")), "priority": 1}),
        "defenses/notes.txt": "working notes do not belong here",
        "unaddressed.json": json.dumps([{"finding": "F-001", "reason": "left out by mistake"}]),
    })
    assert not check.ok
    problems = {item.name: " | ".join(item.problems) for item in check.defenses}
    assert "no virtual patch of the defences that list F-003 matches any request of its exploit sequence (POST /api/upload)" in problems["upload_pattern"]
    assert "body:invalid_utf8" in problems["upload_pattern"] and "on_indeterminate let the request pass" in problems["upload_pattern"]
    assert "matches no request of F-002's exploit sequence" in problems["sort_signature"] and "does nothing for F-002" in problems["sort_signature"]
    assert "F-001" not in problems["sort_signature"]
    assert "would deny 2 legitimate request(s)" in problems["sort_any"] and "benign:F-002:0" in problems["sort_any"]
    assert "`availability_costs`" in problems["sort_any"]  # the way to say that a denial is the price, for the operator to accept
    assert "it must be the file's name, 'misnamed'" in problems["misnamed"]
    assert "refused by Sentry's compiler" in problems["bad_predicate"] and "case_insensitive" in problems["bad_predicate"]
    assert "unknown fields ['priority']" in problems["unknown_field"]
    set_problems = " | ".join(check.problems)
    assert "notes.txt is not a defence file" in set_problems
    assert check.unaddressed == {"F-001": "left out by mistake"} and check.without_outcome() == ["F-002", "F-003", "F-004"]
    report = check.report()
    assert "RESULT: the output does not pass. 0 of 6 defences pass; 0 of 4 findings are covered" in report
    assert "these findings have no outcome" in report and "F-002, F-003, F-004" in report

    # The grant's limits. Methods, the route and two field conditions are four clauses where two are allowed. And a body
    # clause inspects all the grant allows, no less: the inspection limit is Loop's to set, because a smaller one is a
    # way to deny every longer legitimate body and call it a bound.
    tight = staged(tmp_path / "tight", max_predicate_conditions=2, max_body_inspect_bytes=8192)
    small = {**UPLOAD, "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 273, "multipart": [DESCRIPTION], "on_indeterminate": "deny"}}
    limits = " | ".join(checked(tight, matcher, {"defenses/upload_small.json": defence_file("upload_small", ["F-003"], patch=small, detection=WATCH)}).defenses[0].problems)
    assert "detection_rule.predicate has 4 clauses; the grant allows 2" in limits
    assert "detection_rule.predicate sets max_inspect_bytes to 65536. A body clause inspects all that is allowed here, 8192 bytes" in limits
    assert "virtual_patch.predicate sets max_inspect_bytes to 273. A body clause inspects all that is allowed here, 8192 bytes" in limits
    assert "`longer_than` bounds a field" in limits
    none = staged(tmp_path / "none", max_predicate_conditions=8, max_body_inspect_bytes=0)
    refused = checked(none, matcher, {"defenses/upload_field.json": defence_file("upload_field", ["F-003"], patch=FIELD, detection=WATCH)}).defenses[0]
    assert "has a body clause, and the grant allows none" in " | ".join(refused.problems)

    # A cost is declared by the label of a legitimate request of the check that the patch denies. One that names
    # anything else is refused, and so is a cost on a defence that denies nothing.
    wrong = checked(project, matcher, {"defenses/sqli_upload_description.json": defence_file(
        "sqli_upload_description", ["F-003"], patch=LITERAL, detection=WATCH,
        availability_costs=[{"denies": "large uploads", "reason": "cannot be decided", "samples": ["benign-large:F-003:0", "exploit:F-003:0", "no-such-sample"]}])}).defenses[0]
    assert "names samples that are not legitimate requests of this check: ['exploit:F-003:0', 'no-such-sample']" in " | ".join(wrong.problems)
    # And so is a cost the patch does not have: it would keep the patch waiting for the operator for nothing.
    idle = checked(project, matcher, {"defenses/sqli_upload_description.json": defence_file(
        "sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH, **LARGE)}).defenses[0]
    assert not idle.ok and "availability_costs names ['benign-large:F-003:0'], which the patch does not deny" in " | ".join(idle.problems)
    detecting = checked(project, matcher, {"defenses/idor_invoices.json": defence_file(
        "idor_invoices", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic", **LARGE)}).defenses[0]
    assert "a defence that only detects has none" in " | ".join(detecting.problems)

    # A deny for the whole site is never installed: a patch names the route its findings are on.
    everywhere = {"methods": ["GET"], "query": [{"name": "sort", "op": "regex", "value": "[^A-Za-z0-9_]"}]}
    under_root = {**everywhere, "route": {"path": {"op": "prefix", "value": "/"}}}
    wide = checked(project, SentryMatcher(sentry_match_bin), {
        "defenses/no_route.json": defence_file("no_route", ["F-001"], patch=everywhere, detection=everywhere),
        "defenses/whole_site.json": defence_file("whole_site", ["F-002"], patch=under_root, detection=under_root),
        # A detection rule blocks nothing, so it may watch every route.
        "defenses/watching.json": defence_file("watching", ["F-004"], patch=None, detection={"methods": ["GET"]}, cls="detect_only_logic"),
    })
    said = {item.name: " | ".join(item.problems) for item in wide.defenses}
    assert "names no route" in said["no_route"] and "never for the whole site" in said["no_route"]
    assert "has the prefix `/`, which is the whole site" in said["whole_site"] and said["watching"] == ""
    # Which header a predicate names does not make a patch for the whole site safe: only the operator allows one.
    for header in ("x-middleware-subrequest", "x-api-key", "x-csrf-token"):
        guard = {"headers": [{"name": header, "op": "present"}]}
        assert "never for the whole site" in unscoped(guard) and unscoped(guard, allow_site_wide=True) == ""

    # A finding is covered or left out, never both; and an empty folder leaves every finding without an outcome.
    both = checked(project, SentryMatcher(sentry_match_bin), {
        "defenses/idor_invoices.json": defence_file("idor_invoices", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic"),
        "unaddressed.json": json.dumps([{"finding": "F-004", "reason": "cannot be told apart"}, {"finding": "F-003", "reason": "free text"}]),
    })
    assert "F-004 is listed in unaddressed.json" in " | ".join(both.problems) and both.without_outcome() == ["F-001", "F-002"]
    empty = checked(project, matcher, {})
    assert not empty.ok and "There is no defence file in the output folder." in empty.report() and empty.without_outcome() == FINDINGS


def test_legitimate_use_and_routes_beyond_the_findings_own_reach_the_check(tmp_path: Path, sentry_match_bin: str) -> None:
    """What stands for legitimate use is not only each finding's own controls: the red team may
    send more of it with the bundle, and the operator may supply it. No patch may deny any of it."""
    from drost_loop.contracts import FindingsBundle, HTTPExchange

    bundle = shop_bundle("http://127.0.0.1:1")
    richer = FindingsBundle.from_dict({**bundle.to_dict(),
                                       "legitimate_use": [{"method": "GET", "path": "/api/items", "raw_query": "sort=price.desc"}],
                                       "attack_surface": [{"method": "POST", "path": "/api/upload", "content_types": ["application/x-www-form-urlencoded"],
                                                           "note": "the upload form also posts without a file"}]})
    assert richer.digest() != bundle.digest() and FindingsBundle.from_dict(bundle.to_dict()).digest() == bundle.digest()
    project = Project(tmp_path / "cases", richer, Grounding(limits=Limits(8, 65536, 3600)), readers=2,
                      operator_benign=(HTTPExchange(method="GET", path="/api/items", raw_query="sort=name,id"),))
    project.stage()
    assert [json.loads(line)["label"] for line in project.text("legitimate/requests.jsonl").splitlines()] == ["operator:0", "operator:1"]
    assert json.loads(project.text("grounding/attack_surface.json"))[0]["path"] == "/api/upload"
    matcher = SentryMatcher(sentry_match_bin)
    shaped = checked(project, matcher, {"defenses/sqli_items_sort.json": defence_file("sqli_items_sort", ["F-001", "F-002"], patch=SORT_SHAPE, detection=SORT_SHAPE)})
    said = " | ".join(shaped.defenses[0].problems)
    # The shape that spared the bundle's two controls denies both of these: a column with a direction, and two columns.
    assert "would deny 2 legitimate request(s)" in said and "operator:0: match" in said and "operator:1: match" in said
    # A patch that names the field only as a multipart part leaves a form-encoded body undecided, and denies it:
    # that stops the attack sent as a form, and it denies the application's own client when it sends a form. The
    # red team says this route takes one. So a legitimate form stands against the patch, and the patch is refused.
    only_multipart = body(multipart=[DESCRIPTION], on_indeterminate="deny")
    files = {"defenses/sqli_upload_description.json": defence_file("sqli_upload_description", ["F-003"], patch=only_multipart, detection=WATCH)}
    known = checked(project, matcher, files).defenses[0]
    said = " | ".join(known.problems)
    assert "would deny 1 legitimate request(s): benign-as-form:F-003:0: indeterminate (body:unexpected_content_type)" in said
    assert known.stops["exploit-as-form:F-003:0"].reasons == ("body:unexpected_content_type",)
    assert any("no group for application/x-www-form-urlencoded, which its route is known to take" in note for note in known.notes)
    # With a group for each encoding the route takes, the form is read and decided: the attack is matched, the legitimate one spared.
    named = checked(project, matcher, {"defenses/sqli_upload_description.json": defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH)}).defenses[0]
    assert named.ok and named.stops["exploit-as-form:F-003:0"].outcome == "match" and named.answers["patch"]["benign-as-form:F-003:0"].outcome == "no_match"
    # Where nothing says the route takes a form, there is no legitimate form to deny: the patch passes, and stops the attack sent as one.
    plain = staged(tmp_path / "plain", max_predicate_conditions=8, max_body_inspect_bytes=65536)
    unknown = checked(plain, matcher, files)
    assert unknown.defenses[0].ok and "exploit-as-form:F-003:0" in unknown.defenses[0].stops and unknown.cautions == {}
    assert "benign-as-form:F-003:0" not in unknown.defenses[0].answers["patch"]
    # A patch that passes what it cannot decide lets the attack through in the other encoding. Nothing shows the
    # route takes it, so that is said and not refused.
    lenient = {"defenses/sqli_upload_description.json": defence_file(
        "sqli_upload_description", ["F-003"], patch=body(multipart=[DESCRIPTION], on_indeterminate="pass"), detection=WATCH)}
    open_ = checked(plain, matcher, lenient)
    assert open_.defenses[0].ok and "its exploit sequence with its fields form-encoded is not stopped" in open_.cautions["F-003"][0]
    assert "NOT TESTED AGAINST A PATCH THAT STOPS IT" in open_.report()


# The shop's API as its operator describes it: an upload can be edited, and the edit takes the same field.
SHOP_API = {"openapi": "3.1.0", "paths": {
    "/api/upload": {"post": {"requestBody": {"content": {"multipart/form-data": {"schema": {"$ref": "#/components/schemas/Upload"}}}}}},
    "/api/upload/{upload_id}": {"patch": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/UploadEdit"}}}}}},
    "/api/items/{item_id}": {"patch": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"name": {"type": "string"}}}}}}}}},
    "components": {"schemas": {"Upload": {"properties": {"description": {"type": "string"}, "photo": {"type": "string", "format": "binary"}}},
                               "UploadEdit": {"allOf": [{"properties": {"description": {"type": "string"}}}, {"properties": {"hidden": {"type": "boolean"}}}]}}}}


def edit_patch(path: str = "/api/upload/", **condition) -> dict:
    """The upload's rule on the route that edits an upload, where the description travels as JSON."""
    return {"methods": ["PATCH"], "route": {"path": {"op": "prefix", "value": path}},
            "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, "on_indeterminate": "deny",
                     "json": [{"path": "description", **{key: value for key, value in DESCRIPTION.items() if key != "name"}, **condition}]}}


def test_a_patch_for_a_route_the_proof_does_not_touch_stands_only_as_the_same_rule_on_a_route_known_to_take_the_field(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """A flaw is often reached by more than one route: what one request writes, another edits. The
    proof shows one of them. A patch for the other cannot be shown to stop an attack nobody sent,
    so it is accepted on what can be shown, and on nothing less."""
    matcher = SentryMatcher(sentry_match_bin)
    limits = Limits(8, 65536, 3600)
    described = Project(tmp_path / "described", shop_bundle("http://127.0.0.1:1"), Grounding(limits=limits), readers=2, api_schema=SHOP_API)
    described.stage()
    known = described.operations()
    assert known[("PATCH", "/api/upload/{id}")].fields == {"description": {"json"}, "hidden": {"json"}} and known[("PATCH", "/api/upload/{id}")].bodies == {"json"}
    assert known[("POST", "/api/upload")].fields == {"description": {"multipart"}, "photo": {"multipart"}}
    upload = defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH)

    def both(project: Project, patch: dict, first: str = upload):
        return checked(project, matcher, {"defenses/sqli_upload_description.json": first,
                                          "defenses/sqli_upload_edit.json": defence_file("sqli_upload_edit", ["F-003"], patch=patch, detection=WATCH)})

    # The same condition on the same field, on a route the API description says takes it.
    accepted = both(described, edit_patch())
    edit = next(item for item in accepted.defenses if item.name == "sqli_upload_edit")
    assert edit.ok and edit.unproven == ["F-003"] and edit.matched == {"F-003": []}
    assert edit.admitted["F-003"] == ("it carries exactly the conditions of `sqli_upload_description`, which stops F-003's proof, on description, "
                                      "and PATCH /api/upload/ is known to take it")
    assert any("has not been tested against an attack on its own route" in note for note in edit.notes)
    assert "virtual_patch.predicate matches no request of F-003's proof. It is accepted for F-003 because" in accepted.report()

    def refused(check) -> str:
        edit = next(item for item in check.defenses if item.name == "sqli_upload_edit")
        assert not edit.ok and edit.admitted == {}
        return " | ".join(edit.problems)

    # Nothing says the route takes the field.
    plain = staged(tmp_path / "plain", max_predicate_conditions=8, max_body_inspect_bytes=65536)
    said = refused(both(plain, edit_patch()))
    assert "this defence does nothing for F-003" in said and "It carries the conditions of `sqli_upload_description`" in said
    assert "nothing known of the application's routes (`grounding/api_schema.json`, `attack_surface.json`) says that PATCH /api/upload/ takes description" in said
    # A route that is described, and takes no such field.
    assert "its route clause also covers PATCH /api/items/{id}, which is not known to take description" in refused(both(described, edit_patch("/api/items/")))
    # Not the same rule: another value, another field, or more than a rule on fields.
    assert "does nothing for F-003" in refused(both(described, edit_patch(value="sleep")))
    assert "does nothing for F-003" in refused(both(described, edit_patch(ascii_case_insensitive=not DESCRIPTION.get("ascii_case_insensitive", False))))
    other_field = edit_patch()
    other_field["body"]["json"][0]["path"] = "hidden"  # a field the route takes, and not the one the proven patch is on
    assert "does nothing for F-003" in refused(both(described, other_field))
    with_literal = edit_patch()
    with_literal["body"]["literals"] = [{"text": "pg_sleep"}]
    assert "does nothing for F-003" in refused(both(described, with_literal))
    # And only while the defence it is the rule of stands: one that is refused takes the other with it.
    fallen = both(described, edit_patch(), first=defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH, **LARGE))
    assert not next(item for item in fallen.defenses if item.name == "sqli_upload_description").ok
    assert "does nothing for F-003" in refused(fallen)
    # The red team's account of the routes serves as the operator's description does, however it writes the route.
    from drost_loop.contracts import FindingsBundle

    def surfaced(name: str, **route) -> Project:
        told = FindingsBundle.from_dict({**shop_bundle("http://127.0.0.1:1").to_dict(), "attack_surface": [{"method": "PATCH", **route}]})
        project = Project(tmp_path / name, told, Grounding(limits=limits), readers=2)
        project.stage()
        return project

    for at, route in enumerate(({"path": "/api/upload/:id", "fields": ["description"]},
                                {"path": "/api/upload/7f3a9c1e2b4d5a6f", "fields": [{"name": "description", "in": "json"}], "content_types": ["application/json"]})):
        assert next(item for item in both(surfaced(f"surfaced-{at}", **route), edit_patch()).defenses if item.name == "sqli_upload_edit").ok
    # Where it says the field travels another way, or that the route takes a body the patch has no group for, that counts.
    assert "PATCH /api/upload/{id} takes description in a form body, where the patch has no condition on it" in refused(both(
        surfaced("surfaced-form", path="/api/upload/{id}", fields=[{"name": "description", "in": "form"}]), edit_patch()))
    assert ("PATCH /api/upload/{id} also takes multipart bodies, which the patch's body clause has no group for: it would deny every one of them"
            in refused(both(surfaced("surfaced-both", path="/api/upload/{id}", fields=["description"],
                                     content_types=["application/json", "multipart/form-data"]), edit_patch())))


def test_an_untested_patch_on_a_second_route_fails_closed_and_touches_nothing_but_that_route(tmp_path: Path, sentry_match_bin: str) -> None:
    """Nothing was ever sent to the second route. So nothing the check does to a proven patch is
    done to this one: no exploit of it is padded past the inspection limit or sent in another
    encoding, and no legitimate request of its route may be known. What those trials would have
    forced is asked of it outright."""
    matcher = SentryMatcher(sentry_match_bin)
    described = Project(tmp_path / "described", shop_bundle("http://127.0.0.1:1"), Grounding(limits=Limits(8, 65536, 3600)), readers=2, api_schema=SHOP_API)
    described.stage()
    upload = defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH)

    def refused(patch: dict) -> str:
        check = checked(described, matcher, {"defenses/sqli_upload_description.json": upload,
                                             "defenses/sqli_upload_edit.json": defence_file("sqli_upload_edit", ["F-003"], patch=patch, detection=WATCH)})
        edit = next(item for item in check.defenses if item.name == "sqli_upload_edit")
        assert not edit.ok and edit.admitted == {}, patch
        assert next(item for item in check.defenses if item.name == "sqli_upload_description").ok
        (problem,) = edit.problems
        assert "this defence does nothing for F-003" in problem and "It carries the conditions of `sqli_upload_description`" in problem
        return problem

    # It lets what it cannot decide pass. A proven patch is forced to fail closed by its own exploit behind a large
    # file; this one has no exploit, and the matcher shows what `pass` lets through on its route.
    open_ = edit_patch()
    open_["body"]["on_indeterminate"] = "pass"
    assert "its body clause lets a request it cannot decide pass (`on_indeterminate`)" in refused(open_) and "it must be `deny`" in refused(open_)
    attack = '{"description": "x\' AND 1=(SELECT 1 FROM pg_sleep(5))--"}'
    evasions = [
        HTTPExchange(method="PATCH", path="/api/upload/7", content_type="application/json", body='{"pad": "' + "A" * 66000 + '", ' + attack[1:]),
        HTTPExchange(method="PATCH", path="/api/upload/7", content_type="application/json", body='{"description": "plain", ' + attack[1:]),
        HTTPExchange(method="PATCH", path="/api/upload/7", content_type="application/x-www-form-urlencoded", body="description=x%27+AND+pg_sleep(5)--"),
    ]

    def stopped(patch: dict) -> list[bool]:
        report = asyncio.run(matcher.evaluate(patch, [exchange.sample(f"evasion:{at}") for at, exchange in enumerate(evasions)], target="shop"))
        assert report.valid, report.error
        return [result.matched for result in report.results]

    assert stopped(open_) == [False, False, False] and stopped(edit_patch()) == [True, True, True]

    # It names more than the route. Failing closed, it would deny what it cannot decide on every route under its clause.
    wide = refused(edit_patch("/api/"))
    assert "its route clause also covers PATCH /api/items/{id}, which is not known to take description" in wide
    assert "An untested patch may touch only routes known to take the field" in wide
    # The same clause where nothing else under it is described: what is described is not all there is.
    alone = Project(tmp_path / "alone", shop_bundle("http://127.0.0.1:1"), Grounding(limits=Limits(8, 65536, 3600)), readers=2,
                    api_schema={"paths": {"/api/upload/{upload_id}": SHOP_API["paths"]["/api/upload/{upload_id}"]}, "components": SHOP_API["components"]})
    alone.stage()
    lone = checked(alone, matcher, {"defenses/sqli_upload_description.json": upload,
                                    "defenses/sqli_upload_edit.json": defence_file("sqli_upload_edit", ["F-003"], patch=edit_patch("/api/"), detection=WATCH)})
    assert "its route clause is wider than the route: name /api/upload/{id} by the prefix `/api/upload/`" in next(
        item for item in lone.defenses if item.name == "sqli_upload_edit").problems[0]
    every = edit_patch()
    del every["methods"]
    assert "it names no method. Name the methods that are known to take description on this route" in refused(every)
    two = edit_patch()
    two["methods"] = ["PATCH", "PUT"]
    assert "says that PUT /api/upload/ takes description" in refused(two)
    one_object = edit_patch()
    one_object["route"] = {"path": {"op": "exact", "value": "/api/upload/7f3a"}}
    assert "an exact path names one object of /api/upload/{id}, and leaves the others open: name the route by the prefix `/api/upload/`" in refused(one_object)
    # It looks for the field where the route does not take it.
    in_form = edit_patch()
    in_form["body"]["form"] = [{"name": "description", **{key: value for key, value in DESCRIPTION.items() if key != "name"}}]
    del in_form["body"]["json"]
    assert "PATCH /api/upload/{id} takes description in a JSON body, where the patch has no condition on it" in refused(in_form)
    # It asks one thing of the field in one encoding and another in another: that is not one rule.
    uneven = edit_patch()
    uneven["body"]["form"] = [{"name": "description", "op": "contains", "value": "sleep"}]
    check = checked(described, matcher, {"defenses/sqli_upload_description.json": upload,
                                         "defenses/sqli_upload_edit.json": defence_file("sqli_upload_edit", ["F-003"], patch=uneven, detection=WATCH)})
    (problem,) = next(item for item in check.defenses if item.name == "sqli_upload_edit").problems
    assert "does nothing for F-003" in problem and "A patch for another route that takes the same field is accepted where" in problem


STORED = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b"
# What Sentry saw answered: the media that every page of the shop loads, object by object, and the routes of the bundle.
SEEN = {"format": "drost.sentry.route-shapes.v1", "target": "shop-demo", "routes": [
    {"method": "GET", "canonical_path": "/media/users/7/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed_portrait.png", "total_seen": 31, "status_2xx": 30, "status_4xx": 1},
    {"method": "GET", "canonical_path": "/media/users/9/9c858901-8a57-4791-81fe-4c455b099bc9_portrait.jpg", "total_seen": 12, "status_2xx": 12},
    {"method": "GET", "canonical_path": "/media/users/9/0f8fad5b-d9cb-469f-a165-70867728950e_x.svg", "total_seen": 3, "status_2xx": 0, "status_4xx": 3},
    {"method": "GET", "canonical_path": "/api/items", "total_seen": 42, "status_2xx": 42, "query_keys": ["sort"]},
    {"method": "POST", "canonical_path": "/api/upload", "total_seen": 7, "status_2xx": 7, "content_types": ["multipart/form-data"]}]}
MEDIA = "traffic:GET /media/users/{id}/{id}"


def stored_and_read(tmp_path: Path, name: str = "stored") -> Project:
    """The upload finding with the read that shows its effect: what was stored is fetched back from where the shop keeps media."""
    whole = shop_bundle("http://127.0.0.1:1")
    upload = whole.finding("F-003")
    read_back = HTTPExchange(method="GET", path=f"/media/users/7/{STORED}_x.svg")
    bundle = dataclasses.replace(whole, findings=tuple(
        dataclasses.replace(proof, exploit_sequence=(*proof.exploit_sequence, read_back)) if proof is upload else proof for proof in whole.findings))
    project = Project(tmp_path / name, bundle, Grounding(limits=Limits(8, 65536, 3600), route_shapes=SEEN), readers=2)
    project.stage()
    return project


def test_a_patch_that_closes_a_route_is_held_to_what_sentry_saw_answered_there(tmp_path: Path, sentry_match_bin: str) -> None:
    """The team closed the route that serves stored media, to stop the read of what the attack
    stores. No legitimate request of the bundle was on that route, so the check saw nothing that
    the patch denies; the team said in words that it costs something, with no request to show,
    and once that was accepted every picture on the site was denied. Sentry had seen the route
    answer all along."""
    matcher = SentryMatcher(sentry_match_bin)
    project = stored_and_read(tmp_path)
    # One plain request for each route that Sentry saw answered and that no legitimate request of the bundle stands for.
    traffic = [json.loads(line) for line in project.text("legitimate/traffic.jsonl").splitlines()]
    assert [(item["label"], item["method"], item["path"], item["answered_2xx"]) for item in traffic] == [
        (MEDIA, "GET", "/media/users/7/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed_portrait.png", 42)]
    upload = defence_file("sqli_upload_description", ["F-003"], patch=FIELD, detection=WATCH)
    closed = {"methods": ["GET"], "route": {"path": {"op": "prefix", "value": "/media/users/"}}}

    def block(patch: dict = closed, on: Project = project, **more):
        check = checked(on, matcher, {"defenses/sqli_upload_description.json": upload,
                                      "defenses/media_read_block.json": defence_file("media_read_block", ["F-003"], patch=patch, detection=closed, **more)})
        return next(item for item in check.defenses if item.name == "media_read_block")

    # With nothing declared: it would deny what Sentry saw answered.
    (problem,) = block().problems
    assert f"virtual_patch.predicate would deny 1 legitimate request(s): {MEDIA}: match" in problem
    assert f"A `traffic:` request is a plain request to a route on which Sentry has seen requests answered 2xx: {MEDIA} (42 answered 2xx)" in problem
    assert "This patch denies every GET request under /media/users/, so it denies every one of them" in problem
    # A cost in words alone is no cost the operator can weigh.
    worded = block(availability_costs=[{"denies": "pictures stored for users", "reason": "the read is the sink", "samples": []}])
    assert any('availability_costs[0] ("pictures stored for users") names no sample' in problem for problem in worded.problems)
    assert any("would deny 1 legitimate request(s)" in problem for problem in worded.problems)
    # Nor is one that names a request the patch does not deny.
    idle = block(availability_costs=[{"denies": "pictures", "reason": "the read is the sink", "samples": [MEDIA, "benign:F-003:0"]}])
    assert idle.problems == ["availability_costs names ['benign:F-003:0'], which the patch does not deny. Take them out: a patch waits "
                             "for the operator only for what it does deny."]
    # Said with the request it denies, it passes, to wait for the operator: and the check says what such a patch is.
    declared = block(availability_costs=[{"denies": "every picture stored for a user", "reason": "the read is the sink", "samples": [MEDIA]}])
    assert declared.ok and declared.costs_matched == [MEDIA] and declared.blocks == "every GET request under /media/users/"
    assert "virtual_patch.predicate has no condition but the route: it denies every GET request under /media/users/, whatever the request carries." in declared.notes
    # A patch that asks something of the request is not held to what it cannot be shown to deny.
    asking = block({**closed, "query": [{"name": "download", "op": "present"}]})
    assert not any("traffic:" in problem for problem in asking.problems) and asking.blocks == ""
    # And where Sentry saw nothing answered, a route may be closed: that is what a patch for an exposed route is.
    unseen = Project(tmp_path / "unseen", project.bundle, Grounding(limits=Limits(8, 65536, 3600)), readers=2)
    unseen.stage()
    assert unseen.text("legitimate/traffic.jsonl") is None
    quiet = block(on=unseen)
    assert quiet.ok and quiet.blocks == "every GET request under /media/users/"


def test_a_text_only_multipart_proof_is_tried_with_a_file_beside_its_fields(tmp_path: Path, sentry_match_bin: str) -> None:
    """A proof whose multipart body is all text, as a red team may record an upload without its
    file. A body pattern matches that text, and would decide nothing on the real upload."""
    from drost_loop.contracts import ExploitProof, FindingsBundle, HTTPExchange, PayloadCarrier

    def form(note: str) -> HTTPExchange:
        return HTTPExchange(method="POST", path="/api/notes", content_type="multipart/form-data; boundary=XB",
                            body=f'--XB\r\nContent-Disposition: form-data; name="note"\r\n\r\n{note}\r\n--XB--\r\n')

    proof = ExploitProof(finding_id="F-N", target_id="shop-demo", base_url="http://127.0.0.1:1", title="note injection", vuln_class="sqli", cwe="",
                         severity="high", payload_carriers=(PayloadCarrier("body", "note"),), impact_summary="read rows",
                         exploit_sequence=(form("x'); INSERT INTO sessions VALUES ('t')--"),), benign_controls=(form("Thanks, O'Neil"),))
    bundle = FindingsBundle(engagement_id="eng_notes", attempt_id="a", target_id="shop-demo", base_url="http://127.0.0.1:1",
                            extracted_at="2026-12-10T00:00:00Z", summary="one", findings=(proof,))
    project = Project(tmp_path / "cases", bundle, Grounding(limits=Limits(8, 65536, 3600)), readers=1)
    project.stage()
    matcher = SentryMatcher(sentry_match_bin)
    route = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/notes"}}}

    def one(clause: dict):
        predicate = {**route, "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, **clause}}
        return checked(project, matcher, {"defenses/note_sqli.json": defence_file("note_sqli", ["F-N"], patch=predicate, detection=predicate)}).defenses[0]

    blind = one({"pattern": "insert\\s+into", "pattern_case_insensitive": True, "on_indeterminate": "pass"})
    assert not blind.ok and "its exploit sequence with a binary file part beside its fields" in " | ".join(blind.problems)
    assert "exploit-multipart-bytes:F-N:0: no_match (body:invalid_utf8)" in " | ".join(blind.problems)
    field = {"name": "note", "op": "regex", "value": "\\b(insert\\s+into|union\\s+select)\\b", "ascii_case_insensitive": True}
    seeing = one({"multipart": [field], "form": [field], "on_indeterminate": "deny"})
    # No legitimate request of this bundle is an upload with a file, so there is no large upload to deny.
    assert seeing.ok and not seeing.costs_matched and {"exploit:F-N:0", "exploit-multipart-bytes:F-N:0", "exploit-padded:F-N:0", "exploit-as-form:F-N:0"} == set(seeing.stops)


def test_a_json_field_is_held_to_a_shape_and_a_key_given_twice_is_not_decided(sentry_match_bin: str) -> None:
    from drost_loop.contracts import HTTPExchange

    predicate = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/documents/confirm"}},
                 "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, "on_indeterminate": "deny",
                          "json": [{"path": "document_key", "op": "not_regex", "value": "docs/[A-Za-z0-9._-]{1,64}"},
                                   {"path": "document_key", "op": "longer_than", "value": "0"}]}}

    def sent(label: str, text: str) -> dict:
        return HTTPExchange(method="POST", path="/api/documents/confirm", content_type="application/json", body=text).sample(label)

    report = asyncio.run(SentryMatcher(sentry_match_bin).evaluate(predicate, [
        sent("benign", '{"document_key":"docs/invoice_1.pdf"}'), sent("traversal", '{"document_key":"docs/../../etc/passwd"}'),
        sent("twice", '{"document_key":"docs/invoice_1.pdf","document_key":"../x"}')], target="shop-demo"))
    assert report.valid and report.conditions == 4
    by = report.by_label()
    assert not by["benign"].matched and by["traversal"].outcome == "match"
    assert by["twice"].matched and by["twice"].reasons == ("body:duplicate_json_key",)


def test_a_body_whose_bytes_were_lost_is_tested_as_it_was_on_the_wire(tmp_path: Path, sentry_match_bin: str) -> None:
    """The upload's proof arrives as text, its binary part already replaced by U+FFFD. That text is
    valid UTF-8, so a body pattern matches it; the real upload was not, and the pattern is blind to it."""
    project = Project(tmp_path / "cases", as_text(shop_bundle("http://127.0.0.1:1"), "F-003"), Grounding(limits=Limits()), readers=2)
    project.stage()
    matcher = SentryMatcher(sentry_match_bin)
    brief = project.text("task.md")
    assert "## Request bodies that lost their bytes" in brief and "`F-003` exploit_sequence[0]; `F-003` benign_controls[0]" in brief
    samples = [json.loads(line) for line in project.text("findings/F-003/requests.jsonl").splitlines()]
    # As it arrived, as it was on the wire, and the forms Loop makes of that.
    assert [sample["label"] for sample in samples] == [
        "exploit:F-003:0", "exploit-bytes:F-003:0", "exploit-padded:F-003:0", "exploit-as-form:F-003:0",
        "benign:F-003:0", "benign-bytes:F-003:0", "benign-large:F-003:0"]
    assert "Request bodies that lost their bytes" not in staged(tmp_path / "whole").text("task.md")  # said only where it is so

    def one(patch: dict, **more):
        return checked(project, matcher, {"defenses/sqli_upload_description.json": defence_file(
            "sqli_upload_description", ["F-003"], patch=patch, detection=WATCH, **more)}).defenses[0]

    # A pattern matches the text that arrived, and would have passed. Against the body as it was on the wire it decides nothing.
    blind = one(body(pattern="pg_sleep", on_indeterminate="pass"))
    said = " | ".join(blind.problems)
    assert not blind.ok and "matches any request of its exploit sequence with the bytes its text body had lost put back" in said
    assert "exploit-bytes:F-003:0: no_match (body:invalid_utf8)" in said and "of its exploit sequence (POST" not in said
    # Denying whatever a pattern cannot decide stops the attack, and every legitimate upload with it.
    closed = one(body(pattern="pg_sleep", on_indeterminate="deny"))
    assert not closed.ok and "would deny 2 legitimate request(s)" in closed.problems[0]
    assert "benign-bytes:F-003:0: indeterminate (body:invalid_utf8)" in closed.problems[0] and "benign-large:F-003:0" in closed.problems[0]
    # The description as a field is decided whatever the file beside it holds, and whatever its size: the attack is
    # stopped in every form, and the legitimate upload is spared as it arrived, as it was on the wire, and grown large.
    seeing = one(FIELD)
    # Six legitimate requests: the bundle's four, the upload as it was on the wire, and the upload grown large.
    assert seeing.ok and seeing.matched == {"F-003": [0]} and seeing.offline["F-003"].benign_controls == 6
    assert {label for label in seeing.stops if label.startswith("benign")} == set()
    assert any("had lost bytes (U+FFFD)" in note and "never seen" in note for note in seeing.notes)


def test_the_check_holds_a_revised_defence_to_what_got_past_it_and_to_sentrys_preview(tmp_path: Path, sentry_match_bin: str) -> None:
    project = staged(tmp_path)
    matcher = SentryMatcher(sentry_match_bin)
    from drost_loop.contracts import HTTPExchange
    from drost_loop.sentry_client import SentryError

    signature = {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "(union\\s+select|'\\s*or\\s*')", "ascii_case_insensitive": True}]}
    comment_split = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27/**/UNION/**/SELECT/**/sqlite_version()--"),)
    files = {"defenses/sqli_items_sort.json": defence_file("sqli_items_sort", ["F-001", "F-002"], patch=signature, detection=signature)}
    assert checked(project, matcher, files).defenses[0].ok  # it stops both proofs
    again = checked(project, matcher, files, bypasses={"F-001": [comment_split]}).defenses[0]
    assert not again.ok and "no virtual patch of the defences that list F-001 matches any request of its bypass sequence 1" in " | ".join(again.problems)
    assert "bypass1:F-001:0: no_match" in " | ".join(again.problems)
    assert "F-002" not in " | ".join(again.problems)  # what got past F-001's defence is asked of F-001 only
    shaped = {"defenses/sqli_items_sort.json": defence_file("sqli_items_sort", ["F-001", "F-002"], patch=SORT_SHAPE, detection=SORT_SHAPE)}
    assert checked(project, matcher, shaped, bypasses={"F-001": [comment_split]}).defenses[0].ok

    async def protected(_predicate: dict) -> dict:
        return {"state": "sufficient", "protected_violations": [{"kind": "route", "id": "/api/items"}], "labeled": {"benign_matched": ["s1"]}}

    refused = checked(project, matcher, shaped, preview=protected)
    said = " | ".join(refused.defenses[0].problems)
    assert "targets protected scope" in said and "the target's operator labelled benign" in said

    async def rejects(_predicate: dict) -> dict:
        raise SentryError(422, "policy_invalid", "body clauses are not enabled for this target")

    refused = checked(project, matcher, shaped, preview=rejects)
    assert "Sentry refuses virtual_patch.predicate (policy_invalid)" in refused.defenses[0].problems[0]

    async def unreachable(_predicate: dict) -> dict:
        raise ConnectionError("sentry is away")

    away = checked(project, matcher, shaped, preview=unreachable).defenses[0]
    assert away.ok and "could not be asked for a preview now" in away.notes[-1]

    # A rule does not take the name of one that was on the target before the engagement, nor of another defence's.
    named = checked(project, matcher, shaped, taken={"loop.sqli_items_sort"}).defenses[0]
    assert "already active on this target before this engagement" in named.problems[0]
    twins = checked(project, matcher, {**shaped, "defenses/sort_again.json": defence_file("sort_again", ["F-001"], patch=SORT_SHAPE, detection=SORT_SHAPE)
                                       .replace("loop.sort_again", "loop.sqli_items_sort")})
    assert "is also used by defence `sort_again`" in " | ".join(problem for item in twins.defenses for problem in item.problems)
