"""The parts of the team that are code, not models: the staged project, the readers' rows and
board, the team board, and Loop's check of the output folder."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from drost_loop.matcher import SentryMatcher
from drost_loop.team import board as boards
from drost_loop.team.checks import check_output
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
    assert [sample["label"] for sample in samples] == ["exploit:F-003:0", "benign:F-003:0"]
    assert "expect_match" not in samples[0] and samples[1]["expect_match"] is False and "body_base64" in samples[0]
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
    assert '"max_inspect_bytes": 16384' in rendered[0] and "`{0,200}`" in rendered[2] and "project/grounding/limits.json" in rendered[2]
    # What is put in is not read for names: text from a finding cannot pick up a value meant for the instructions.
    assert pipeline.fill("{a} {b}", a="{b}", b="x") == "{b} x"


# ---------------------------------------------------------------------------- the readers' rows


def test_a_readers_rows_are_checked_for_form_coverage_and_quotes(tmp_path: Path) -> None:
    project = staged(tmp_path)
    good = [defence_row("R1-001", ["F-001", "F-002"]),
            defence_row("R1-002", ["F-003"], sources=[{"file": "findings/F-003/exploit-0.body", "locator": "part caption", "quote": 'name="caption"'}]),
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
              {"group": "G-002", "defence": True, "findings": ["F-003"], "subject": "caption"},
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
    return {**UPLOAD, "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 16384, **clause}}


def checked(project: Project, matcher: SentryMatcher, files: dict[str, str], *, preview=None, bypasses=None, taken=None):
    for path in (project.folder / "output" / "defenses").glob("*"):
        path.unlink()
    (project.folder / "output" / "unaddressed.json").unlink(missing_ok=True)
    for name, text in files.items():
        (project.folder / "output" / name).write_text(text)
    return asyncio.run(check_output(
        Workbench(project.folder.parent, project.case_id, local=True), project.bundle, matcher, project.grounding.limits,
        places=Places(), revision=1, desired_mode="enforce", duration_seconds=3600, synthesizer_mode="test", bypasses=bypasses, preview=preview,
        taken_rule_names=taken))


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
        "defenses/sqli_upload_caption.json": defence_file("sqli_upload_caption", ["F-003"], patch=body(literals=[{"text": "pg_sleep"}], on_indeterminate="pass"),
                                                          detection=body(literals=[{"text": "pg_sleep"}], on_indeterminate="pass")),
        "defenses/idor_invoices.json": defence_file("idor_invoices", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic"),
    }, preview=preview)
    assert check.ok, check.report()
    by_name = {item.name: item for item in check.defenses}
    sort = by_name["sqli_items_sort"]
    assert sort.spec.finding_ids == ("F-001", "F-002") and sort.spec.assumptions == ("sort is a column name",)
    assert sort.matched == {"F-001": [0], "F-002": [0]} and sort.detected == sort.matched
    assert sort.offline["F-002"].exploit_exchanges_matched == 1 and sort.offline["F-002"].benign_controls == 4
    assert sort.offline["F-002"].benign_controls_matched == 0 and sort.spec.proof_digests["F-001"] == project.bundle.finding("F-001").digest()
    # A detection rule that watches a route also sees legitimate requests on it: said, not refused.
    idor = by_name["idor_invoices"]
    assert idor.spec.virtual_patch is None and idor.matched == {"F-004": [0]} and "raises incidents on legitimate requests" in idor.notes[0]
    assert len(seen) == 2 and any("baseline is insufficient" in note for note in sort.notes)  # Sentry is asked only about patches
    assert "RESULT: the output passes. 3 of 3 defences pass; 4 of 4 findings are covered" in check.report()


def test_the_check_refuses_what_must_not_be_installed(tmp_path: Path, sentry_match_bin: str) -> None:
    project = staged(tmp_path, max_predicate_conditions=2, max_body_inspect_bytes=8192)
    matcher = SentryMatcher(sentry_match_bin)
    signature = {**SORT_SHAPE, "query": [{"name": "sort", "op": "contains", "value": "UNION", "ascii_case_insensitive": True}]}
    too_wide = {"methods": ["GET"], "route": {"path": {"op": "exact", "value": "/api/items"}}, "query": [{"name": "sort", "op": "present"}]}
    check = checked(project, matcher, {
        # A pattern over a binary upload decides nothing, and `pass` lets every upload through.
        "defenses/upload_pattern.json": defence_file("upload_pattern", ["F-003"], patch=body(pattern="pg_sleep", on_indeterminate="pass"),
                                                     detection=body(literals=[{"text": "pg_sleep"}], max_inspect_bytes=4096)),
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
    assert "virtual_patch.predicate matches no request of F-003's exploit sequence" in problems["upload_pattern"]
    assert "body:invalid_utf8" in problems["upload_pattern"] and "on_indeterminate let the request pass" in problems["upload_pattern"]
    assert "matches no request of F-002's exploit sequence" in problems["sort_signature"] and "F-001" not in problems["sort_signature"]
    assert "would deny 2 benign control(s)" in problems["sort_any"] and "benign:F-002:0" in problems["sort_any"]
    assert "it must be the file's name, 'misnamed'" in problems["misnamed"]
    assert "refused by Sentry's compiler" in problems["bad_predicate"] and "case_insensitive" in problems["bad_predicate"]
    assert "unknown fields ['priority']" in problems["unknown_field"]
    # The grant's limits: methods, the route and the pattern are three clauses where two are allowed,
    # and a body clause may inspect no more than 8192 bytes.
    assert "virtual_patch.predicate has 3 clauses; the grant allows 2" in problems["upload_pattern"]
    assert "inspects 16384 body bytes; the grant allows 8192" in problems["upload_pattern"]
    set_problems = " | ".join(check.problems)
    assert "notes.txt is not a defence file" in set_problems
    assert check.unaddressed == {"F-001": "left out by mistake"} and check.without_outcome() == ["F-002", "F-003", "F-004"]
    report = check.report()
    assert "RESULT: the output does not pass. 0 of 6 defences pass; 0 of 4 findings are covered" in report
    assert "these findings have no outcome" in report and "F-002, F-003, F-004" in report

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

    # A finding is covered or left out, never both; and an empty folder leaves every finding without an outcome.
    both = checked(project, SentryMatcher(sentry_match_bin), {
        "defenses/idor_invoices.json": defence_file("idor_invoices", ["F-004"], patch=None, detection=INVOICES, cls="detect_only_logic"),
        "unaddressed.json": json.dumps([{"finding": "F-004", "reason": "cannot be told apart"}, {"finding": "F-003", "reason": "free text"}]),
    })
    assert "F-004 is listed in unaddressed.json" in " | ".join(both.problems) and both.without_outcome() == ["F-001", "F-002"]
    empty = checked(project, matcher, {})
    assert not empty.ok and "There is no defence file in the output folder." in empty.report() and empty.without_outcome() == FINDINGS


def test_a_body_whose_bytes_were_lost_is_tested_as_it_was_on_the_wire(tmp_path: Path, sentry_match_bin: str) -> None:
    """The upload's proof arrives as text, its binary part already replaced by U+FFFD. That text is
    valid UTF-8, so a body pattern matches it; the real upload was not, and the pattern is blind to it."""
    project = Project(tmp_path / "cases", as_text(shop_bundle("http://127.0.0.1:1"), "F-003"), Grounding(limits=Limits()), readers=2)
    project.stage()
    matcher = SentryMatcher(sentry_match_bin)
    brief = project.text("task.md")
    assert "## Request bodies that lost their bytes" in brief and "`F-003` exploit_sequence[0]; `F-003` benign_controls[0]" in brief
    samples = [json.loads(line) for line in project.text("findings/F-003/requests.jsonl").splitlines()]
    assert [sample["label"] for sample in samples] == ["exploit:F-003:0", "exploit-bytes:F-003:0", "benign:F-003:0", "benign-bytes:F-003:0"]
    assert "Request bodies that lost their bytes" not in staged(tmp_path / "whole").text("task.md")  # said only where it is so

    def one(patch: dict):
        return checked(project, matcher, {"defenses/sqli_upload_caption.json": defence_file(
            "sqli_upload_caption", ["F-003"], patch=patch, detection=body(literals=[{"text": "pg_sleep"}], on_indeterminate="pass"))}).defenses[0]

    # A pattern matches the text that arrived, and would have passed. Against the body as it was on the wire it decides nothing.
    blind = one(body(pattern="pg_sleep", on_indeterminate="pass"))
    said = " | ".join(blind.problems)
    assert not blind.ok and "matches no request of F-003's exploit sequence with the bytes its text body had lost put back" in said
    assert "exploit-bytes:F-003:0: no_match (body:invalid_utf8)" in said and "F-003's exploit sequence:" not in said
    # Denying whatever cannot be decided stops the attack, and every legitimate upload with it.
    closed = one(body(pattern="pg_sleep", on_indeterminate="deny"))
    assert not closed.ok and "would deny 1 benign control(s)" in closed.problems[0] and "benign-bytes:F-003:0" in closed.problems[0]
    # A literal is compared with bytes: it stops the attack in both forms and spares the legitimate upload in both.
    seeing = one(body(literals=[{"text": "pg_sleep"}], on_indeterminate="pass"))
    assert seeing.ok and seeing.matched == {"F-003": [0]} and seeing.offline["F-003"].benign_controls == 5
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
    assert not again.ok and "matches no request of F-001's bypass sequence 1" in " | ".join(again.problems)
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
