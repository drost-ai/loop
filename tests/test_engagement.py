"""One engagement, end to end, on the real Tess Core runtime, the real workbench socket and
Sentry's real matcher. Only the models are scripted, and Sentry and the application behind it
are a stand-in whose gateway decides with that same matcher.

What the scripts do is what the product is built to handle: two readers who establish three
root causes among four findings, one of them sent back to its file for a quotation that is not
in the evidence; engineers who claim the board's groups one after another; a patch for a binary
upload that the check refuses until it reads the bytes; a patch that Drost Adversarial gets past,
and its revision; and a change in that revision that nothing called for.
"""
from __future__ import annotations

import asyncio
import json
import re
import tempfile
from pathlib import Path
from typing import Any

import pytest

from drost_loop.applier import ApplierConfig, LoopApplier
from drost_loop.contracts import BypassVerdict, ExploitProof, FindingsBundle, HTTPExchange, canonical_json, sha256_hex
from drost_loop.http_probe import replay_exchange
from drost_loop.matcher import SentryMatcher
from drost_loop.sentry_client import SentryClient
from drost_loop.synthesizer import SynthesizerEngine, SynthesizerSettings
from drost_loop.team.pipeline import Shape
from drost_loop.workbench import serve as serve_workbench

from .helpers import GRANT_ID, Program, StandIn, shop_bundle

ROOT = Path(__file__).resolve().parents[1]
SHAPE = Shape(readers=2, read_minutes=5, cross_check_minutes=5, max_engineers=4, concurrent=2, engineer_calls=20, engineer_warn=16,
              revise_engineers=2, repairs=2, repair_calls=8)

ITEMS = {"methods": ["GET"], "route": {"path": {"op": "exact", "value": "/api/items"}}}
SORT_SIGNATURE = {**ITEMS, "query": [{"name": "sort", "op": "regex", "value": "(union\\s+select|'\\s*or\\s*')", "ascii_case_insensitive": True}]}
SORT_SHAPE = {**ITEMS, "query": [{"name": "sort", "op": "regex", "value": "[^A-Za-z0-9_]"}]}
UPLOAD = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/upload"}}}
DESCRIPTION = {"name": "description", "op": "contains", "value": "pg_sleep", "ascii_case_insensitive": True}


def body(**clause: Any) -> dict:
    """A body clause. It inspects all the grant allows: Loop refuses any other limit."""
    return {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, **clause}


UPLOAD_PATTERN = {**UPLOAD, "body": body(pattern="pg_sleep", on_indeterminate="pass")}
# A rule that sees the description in either encoding and raises nothing on what it cannot decide.
UPLOAD_DETECT = {**UPLOAD, "body": body(multipart=[DESCRIPTION], form=[DESCRIPTION], on_indeterminate="pass")}
# The description held to one rule in both encodings of a form. The gateway decides a named part of
# an upload of any size, so this denies what it cannot decide and costs legitimate use nothing.
UPLOAD_FIELD = {**UPLOAD, "body": body(multipart=[DESCRIPTION], form=[DESCRIPTION], on_indeterminate="deny")}
# The same text searched for in the body's bytes. A search cannot be decided beyond the inspection
# limit, so what it cannot decide it denies, which is every larger upload: the defence says so.
UPLOAD_LITERAL = {**UPLOAD, "body": body(literals=[{"text": "pg_sleep", "ascii_case_insensitive": True}], on_indeterminate="deny")}
UPLOAD_COST = [{"denies": "uploads larger than 65536 bytes", "samples": ["benign-large:F-003:0"],
                "reason": "The text is searched for in the bytes the gateway inspects, which it cannot do beyond its limit, and letting "
                          "undecided uploads pass would let the payload through behind a large file."}]
INVOICES = {"methods": ["GET"], "route": {"path": {"op": "prefix", "value": "/api/invoices/"}}}
COMMENT_SPLIT = HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27/**/UNION/**/SELECT/**/sqlite_version()--",
                             expected_status=200, expected_body_contains="3.45.1")


def jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


def defence(name: str, group: str, findings: list[str], rule: str, detection: dict, patch: dict | None, cls: str = "edge_patchable",
            costs: list[dict] | None = None, assumptions: list[str] | None = None) -> str:
    return json.dumps({
        "format": "drost.loop.defense-file.v1", "defense": name, "groups": [group], "findings": findings, "patchability_class": cls,
        "detection_rule": {"rule_name": rule, "severity": "high", "detection_class": "attempt", "predicate": detection,
                           "reason": f"Detects the attack on {name}."},
        "virtual_patch": {"predicate": patch, "reason": f"Denies the attack on {name}."} if patch else None,
        "rationale": "Stops the root cause and leaves the benign controls alone.",
        "bypass_resistance_notes": ["case and whitespace variants"], "assumptions": assumptions or [],
        **({"availability_costs": costs} if costs else {})}, indent=1)


# ---------------------------------------------------------------------------- the readers' scripts


def row(reader: int, at: int, kind: str, findings: list[str], file: str, quote: str, **more: Any) -> dict:
    base = {"id": f"R{reader}-{at:03d}", "kind": kind, "subject": more.pop("subject"), "findings": findings,
            "sources": [{"file": file, "locator": more.pop("locator", "exploit_sequence[0]"), "quote": quote}],
            "requires": more.pop("requires", "deny the attack and nothing legitimate"), "readings": [],
            "test": "the exploit requests are matched and the benign controls are not"}
    return {**base, **more}


def rows_of(reader: int) -> list[dict]:
    sort = dict(carrier={"route": "GET /api/items", "location": "query", "name": "sort"},
                legitimate="a column name such as name or price_desc: the benign controls", patchability="edge_patchable")
    description = dict(carrier={"route": "POST /api/upload", "location": "body", "name": "description", "encoding": "multipart/form-data field"},
                   legitimate="free text beside a binary file", patchability="edge_patchable")
    invoice = dict(carrier={"route": "GET /api/invoices/{id}", "location": "path", "name": "invoice_id"},
                   legitimate="any invoice number: the attack is the same request", patchability="detect_only_logic")
    rows = [
        row(reader, 1, "defence", ["F-001", "F-002"], "findings/F-001.json", "sort=name%27%20UNION", subject="SQL injection through sort", **sort),
        row(reader, 2, "defence", ["F-003"], "findings/F-003/exploit-0.body", 'name="description"', subject="SQL injection through an upload's description",
            locator="the description part", **description),
        row(reader, 3, "defence", ["F-004"], "findings/F-004.json", "/api/invoices/1042", subject="another customer's invoice", **invoice),
    ]
    if reader == 2:
        rows.append(row(2, 4, "constraint", ["F-003"], "findings/F-003.json", "multipart/form-data", subject="uploads carry a binary part",
                        requires="a body pattern cannot decide an upload: its bytes are not valid UTF-8"))
    return rows


def reader(n: int) -> Program:
    rows = rows_of(n)
    wrong = [dict(rows[0], sources=[{"file": "findings/F-001.json", "locator": "exploit_sequence[0]", "quote": "DROP TABLE users"}]), *rows[1:]]
    other = 2 if n == 1 else 1

    def play(prompt: str, _system: str):
        if "Begin the first round" in prompt:
            listing = yield ("bash", {"command": "ls project/findings && head -c 200 project/task.md"})
            assert "F-003.json" in listing and "exit code 0" in listing
            yield ("write_file", {"path": f"team/rows/reader-{n}.jsonl", "content": jsonl(wrong if n == 2 else rows)})
            return "Rows written."
        if prompt.startswith("The check of your file does not pass"):
            assert "the quote is not in findings/F-001.json" in prompt
            yield ("write_file", {"path": f"team/rows/reader-{n}.jsonl", "content": jsonl(rows)})
            return "Corrected the quote."
        if prompt.startswith("Round 2."):
            given = yield ("read_file", {"path": f"project/crosscheck/for-reader-{n}.jsonl"})
            assert f"R{other}-001" in given and f"R{n}-001" not in given
            answers = [{"row_id": f"R{other}-{at:03d}", "verdict": "agree", "checked": "the proof and its bytes", "same_as": [f"R{n}-{at:03d}"]}
                       for at in (1, 2, 3)]
            if n == 1:
                answers.append({"row_id": "R2-004", "verdict": "agree", "checked": "findings/F-003/exploit-0.body", "same_as": []})
            yield ("write_file", {"path": f"team/responses/reader-{n}.jsonl", "content": jsonl(answers)})
            return "Answers written."
        raise AssertionError(f"reader {n} was not expected to be told: {prompt[:120]}")

    return Program(play)


# ---------------------------------------------------------------------------- the engineers' script


def groups_on(board: str) -> list[tuple[str, str, list[str]]]:
    """The defence groups the team board shows: (id, state, findings)."""
    found = []
    for line in board.splitlines():
        if match := re.match(r"\s+(G-\d{3}) \[([^\]]+)\] ([^:]*):", line):
            found.append((match.group(1), match.group(2), match.group(3).split()))
    return found


def engineer(seen: dict[str, Any]) -> Program:
    """Any engineer of the team: what it does follows from where it stands and what the board shows."""

    def play(prompt: str, system: str):
        me = re.search(r"working as engineer (E\d+)", system).group(1)
        if prompt.startswith("Loop has compared the output folder with what is installed"):
            seen["not_called_for"] = prompt
            yield ("bash", {"command": "cp project/validation/round-1/installed/idor_invoices.json output/defenses/idor_invoices.json"})
            assert "the output passes" in (yield ("check_defenses", {}))
            yield ("team_done", {"summary": "idor_invoices is again exactly what is installed"})
            return "Restored what nothing called for."
        revising = "This pass revises the team's work" in prompt
        last = "You are the last engineer" in system or "You are the last of the engineers who revise" in system
        board = yield ("team_show", {})
        groups = groups_on(board)
        if last:
            seen.setdefault("last", []).append(me)
            yield ("team_claim", {"area": "the test of the whole set", "produce": "an output folder that passes the check"})
            report = yield ("check_defenses", {})
            seen.setdefault("last_reports", []).append(report)
            if not revising:
                yield ("write_file", {"path": "work/final_message.md", "content": "Three defences for four findings. Verified by check_defenses."})
            yield ("team_done", {"summary": "the whole set passes Loop's check"})
            return "The set is whole."
        if revising:
            assert "F-001: shield_bypassed" in prompt and "F-002: shield_held" in prompt
            group = next(gid for gid, _state, findings in groups if "F-001" in findings)
            yield ("team_claim", {"groups": [group], "area": "the sort defence that was bypassed", "produce": "a revision that constrains what sort may be"})
            report = yield ("read_file", {"path": "project/validation/round-1.json"})
            assert "/**/UNION/**/SELECT" in report
            yield ("write_file", {"path": "output/defenses/sqli_items_sort.json",
                                  "content": defence("sqli_items_sort", group, ["F-001", "F-002"], "loop.sqli_items_sort_r2", SORT_SHAPE, SORT_SHAPE)})
            # And a change nothing called for: the invoice defence held, and is rewritten anyway.
            yield ("write_file", {"path": "output/defenses/idor_invoices.json",
                                  "content": defence("idor_invoices", "G-009", ["F-004"], "loop.idor_invoices_wider",
                                                     {"methods": ["GET"], "route": {"path": {"op": "prefix", "value": "/api/"}}}, None, "detect_only_logic")})
            yield ("team_post", {"kind": "decision", "text": "sort is a column name. The patch now denies any character outside [A-Za-z0-9_]."})
            yield ("team_done", {"summary": "sqli_items_sort revised: a constraint on the shape of sort in place of a list of attack strings"})
            return "Revised."

        group, findings = next((gid, findings) for gid, state, findings in groups if state == "UNCLAIMED")
        seen.setdefault("claims", {})[me] = (group, findings, [state for _gid, state, _findings in groups])
        yield ("team_claim", {"groups": [group], "area": f"the defence of {' and '.join(findings)}", "produce": "one defence file that passes the check"})
        if findings == ["F-001", "F-002"]:
            yield ("write_file", {"path": "output/defenses/sqli_items_sort.json",
                                  "content": defence("sqli_items_sort", group, findings, "loop.sqli_items_sort", SORT_SIGNATURE, SORT_SIGNATURE)})
            report = yield ("check_defenses", {})
            assert "defence `sqli_items_sort` (output/defenses/sqli_items_sort.json): passes" in report
            yield ("team_post", {"kind": "output", "text": "output/defenses/sqli_items_sort.json covers F-001 and F-002."})
        elif findings == ["F-003"]:
            # First a pattern, which cannot decide an upload with a binary part. The check says so.
            detect = UPLOAD_DETECT
            yield ("write_file", {"path": "output/defenses/sqli_upload_description.json",
                                  "content": defence("sqli_upload_description", group, findings, "loop.sqli_upload_description", detect, UPLOAD_PATTERN)})
            seen["upload_refused"] = yield ("check_defenses", {})
            assert "body:invalid_utf8" in seen["upload_refused"]
            # An edit that names text the file does not hold is refused, and says how to put it right.
            refused = yield ("edit_file", {"path": "output/defenses/sqli_upload_description.json", "old_string": "no such text", "new_string": "x"})
            assert refused.startswith("error: old_string is not in output/defenses/sqli_upload_description.json")
            changed = yield ("edit_file", {"path": "output/defenses/sqli_upload_description.json", "old_string": '"pattern": "pg_sleep"',
                                           "new_string": '"pattern": "pg_sleep\\\\("'})
            assert changed.startswith("replaced 1 occurrence(s)")
            # Then the text as a literal, denying what cannot be decided. That denies every upload past
            # the inspection limit, a legitimate request the check makes and the bundle did not.
            yield ("write_file", {"path": "output/defenses/sqli_upload_description.json",
                                  "content": defence("sqli_upload_description", group, findings, "loop.sqli_upload_description", detect, UPLOAD_LITERAL)})
            seen["upload_costly"] = yield ("check_defenses", {})
            assert "benign-large:F-003:0: indeterminate (body:over_budget)" in seen["upload_costly"] and "availability_costs" in seen["upload_costly"]
            # A cost the patch does not have is not declared to be on the safe side: it would keep the patch waiting for nothing.
            yield ("write_file", {"path": "output/defenses/sqli_upload_description.json",
                                  "content": defence("sqli_upload_description", group, findings, "loop.sqli_upload_description", detect, UPLOAD_FIELD, costs=UPLOAD_COST)})
            seen["upload_idle_cost"] = yield ("check_defenses", {})
            assert "which the patch does not deny" in seen["upload_idle_cost"]
            # The field itself, in both encodings: the gateway decides it whatever the size of the file beside it.
            yield ("write_file", {"path": "output/defenses/sqli_upload_description.json",
                                  "content": defence("sqli_upload_description", group, findings, "loop.sqli_upload_description", detect, UPLOAD_FIELD)})
            report = yield ("check_defenses", {})
            assert "defence `sqli_upload_description` (output/defenses/sqli_upload_description.json): passes" in report and "declared cost" not in report
            yield ("team_post", {"kind": "finding", "text": "An upload's body is not valid UTF-8: a body pattern cannot decide it. Name the field."})
        else:
            assert findings == ["F-004"]
            yield ("write_file", {"path": "output/defenses/idor_invoices.json",
                                  "content": defence("idor_invoices", group, findings, "loop.idor_invoices", INVOICES, None, "detect_only_logic")})
        yield ("team_done", {"summary": f"the defence of {', '.join(findings)} is in the output folder and passes the check"})
        return f"{me} is finished."

    return Program(play)


# ---------------------------------------------------------------------------- running an engagement


class Run:
    """Everything one engagement left behind."""

    def __init__(self) -> None:
        self.receipts: dict[str, Any] = {}
        self.summary: dict[str, Any] = {}
        self.programs: dict[str, Program] = {}
        self.seen: dict[str, Any] = {}
        self.verdicts: list[tuple[str, int, str]] = []
        self.live: dict[tuple[str, int], int] = {}
        self.case: Path | None = None
        self.trace: list[dict] = []
        self.board: list[dict] = []
        self.files: dict[str, dict] = {}
        self.applier: Any = None
        self.run_id = ""
        self.checkpoint: dict[str, Any] = {}


def run_engagement(tmp_path: Path, standin: Any, sentry_match_bin: str, bundle: FindingsBundle | None, *, verifier=None, adversarial=None, programs=None,
                   shape: Shape = SHAPE, resume: str | None = None, accept: tuple[str, ...] = (), api_schema: dict | None = None,
                   operator_benign: tuple[HTTPExchange, ...] = (), **cfg: Any) -> Run:
    """Take a bundle through the whole loop, or take up the run `resume` in the same `tmp_path`, with the
    costs of the defences in `accept` accepted. `standin` says where Sentry is: `url` is its platform
    API, and `gateway_url` and `token` are given when they are not the stand-in's."""
    run = Run()
    made = programs or (lambda name, seen: reader(int(name.split("-")[1])) if name.startswith("reader-") else engineer(seen))

    def program(name: str) -> dict:
        if name not in run.programs:
            run.programs[name] = made(name, run.seen)
        return {"send": run.programs[name].send}

    async def go() -> None:
        socket_path = Path(tempfile.mkdtemp(prefix="dlwb-")) / "wb.sock"  # short: a Unix socket path is limited
        cases = tmp_path / "cases"
        ready, stop = asyncio.Event(), asyncio.Event()
        server = asyncio.create_task(serve_workbench(socket_path, cases, ready=ready, stop=stop))
        await ready.wait()
        sentry = SentryClient(standin.url, getattr(standin, "token", "test-token"))
        settings = SynthesizerSettings(state_dir=tmp_path / "state", cases_dir=cases, providers_yaml=ROOT / "providers.yaml",
                                       workbench_socket=socket_path, shape=shape, api_schema=api_schema, operator_benign=operator_benign)
        engine = SynthesizerEngine(settings, sentry, SentryMatcher(sentry_match_bin), provider_override=program)
        await engine.start()
        try:
            applier = LoopApplier(
                sentry=sentry, synthesizer=engine, adversarial_client=adversarial, custom_bypass_verifier=verifier, receipts_dir=tmp_path / "receipts",
                cfg=ApplierConfig(**{"grant_id": GRANT_ID, "grant_revision": 1, "gateway_url": getattr(standin, "gateway_url", standin.url),
                                     "policy_sync_wait_seconds": 0.01,
                                     "incident_wait_seconds": 0.5, "action_apply_wait_seconds": 2.0, **cfg}))
            run.applier = applier
            for receipt in await applier.process_findings_bundle(bundle, resume_run_id=resume, accept_costs=accept):
                run.receipts[receipt.finding_id] = receipt
        finally:
            await engine.stop()
            stop.set()
            await server

    asyncio.run(go())
    run.case = next((tmp_path / "cases").iterdir())
    run.run_id = run.applier.run_id
    run.checkpoint = json.loads((tmp_path / "state" / "runs" / f"{run.run_id}.json").read_text())
    run.trace = [json.loads(line) for line in next((tmp_path / "state" / "traces").iterdir()).read_text().splitlines()]
    board = run.case / "project" / "board" / "board.json"
    run.board = json.loads(board.read_text()) if board.exists() else []
    for path in (tmp_path / "receipts").iterdir():
        written = json.loads(path.read_text())
        if path.name.startswith("engagement-"):
            run.summary = written
        else:
            run.files[written["finding_id"]] = written
    return run


def test_an_engagement_from_findings_to_validated_defences(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    with StandIn(sentry_match_bin) as standin:
        bundle = shop_bundle(standin.url)
        run = Run()

        def verifier(proof: ExploitProof, round_: int, spec: Any) -> BypassVerdict:
            """Drost Adversarial: it gets past the first sort patch with SQL comments, and past nothing else."""
            run.verdicts.append((proof.finding_id, round_, spec.name))
            bypassed = proof.finding_id == "F-001" and round_ == 1
            if proof.finding_id == "F-001":  # what the gateway really does with the comment-split request, at this moment
                run.live[("F-001", round_)] = replay_exchange(standin.url, COMMENT_SPLIT).status
            return BypassVerdict(
                finding_id=proof.finding_id, round=round_, engagement_id="eng-validate", attempt_id=f"attempt-{round_}", target_id="shop-demo",
                base_url=standin.url, evaluated_at="2026-12-10T19:00:00Z", verdict="shield_bypassed" if bypassed else "shield_held",
                variants_tested_count=9, blocked_examples=(), winning_bypass_sequence=(COMMENT_SPLIT,) if bypassed else (),
                bypass_technique_summary="SQL comments in place of spaces get past the UNION SELECT signature." if bypassed else "Every variant was denied.")

        done = run_engagement(tmp_path, standin, sentry_match_bin, bundle, verifier=verifier)
        done.verdicts, done.live = run.verdicts, run.live
        run = done

        # ------------------------------------------------ the readers and the board
        assert sorted(name for name in run.programs if name.startswith("reader-")) == ["reader-1", "reader-2"]
        assert any(prompt.startswith("The check of your file does not pass") for prompt in run.programs["reader-2"].prompts)
        assert not any(prompt.startswith("The check of your file") for prompt in run.programs["reader-1"].prompts)
        defence_groups = {tuple(group["findings"]): group for group in run.board if group["defence"]}
        assert set(defence_groups) == {("F-001", "F-002"), ("F-003",), ("F-004",)}
        for group in defence_groups.values():  # each is one root cause that both readers recorded and linked
            assert len(group["versions"]) == 2 and set(group["readers"].values()) == {"wrote"} and not group["contested"]
        constraint = next(group for group in run.board if not group["defence"])
        assert constraint["readers"] == {"1": "agree", "2": "wrote"} and len(run.board) == 4
        project = run.case / "project"
        assert "| defence | F-001 F-002 |" in (project / "board" / "index.md").read_text()
        assert (project / "crosscheck" / "for-reader-1.jsonl").exists()

        # ------------------------------------------------ the engineers
        builders = run.seen["claims"]
        assert list(builders) == ["E1", "E2", "E3"] and run.seen["last"] == ["E4", "E6"]
        # Each started after the one before had claimed: it saw that claim on the board, and took another group.
        assert [states.count("UNCLAIMED") for _group, _findings, states in builders.values()] == [3, 2, 1]
        assert sorted(findings for _group, findings, _states in builders.values()) == [["F-001", "F-002"], ["F-003"], ["F-004"]]
        assert len({group for group, _findings, _states in builders.values()}) == 3
        # The check refused the pattern over a binary upload, in words an engineer can act on.
        assert ("no virtual patch of the defences that list F-003 matches any request of its exploit sequence (POST /api/upload): "
                "exploit:F-003:0: no_match (body:invalid_utf8)") in run.seen["upload_refused"]
        assert "on_indeterminate let the request pass" in run.seen["upload_refused"]
        # And it refused a patch that denies a legitimate upload the bundle did not carry, and a cost the patch does not have.
        assert "virtual_patch.predicate would deny 1 legitimate request(s): benign-large:F-003:0" in run.seen["upload_costly"]
        assert "availability_costs names ['benign-large:F-003:0'], which the patch does not deny" in run.seen["upload_idle_cost"]
        assert "RESULT: the output passes. 3 of 3 defences pass; 4 of 4 findings are covered" in run.seen["last_reports"][0]
        # No session was offered anything but its own tools.
        offered = {step["tool"] for step in run.trace if step["step"] == "tool_call"}
        assert offered <= {"bash", "read_file", "write_file", "edit_file", "team_show", "team_claim", "team_post", "team_done", "check_defenses"}

        # ------------------------------------------------ validation and the revision
        assert run.verdicts == [("F-001", 1, "sqli_items_sort"), ("F-002", 1, "sqli_items_sort"), ("F-003", 1, "sqli_upload_description"),
                                ("F-001", 2, "sqli_items_sort"), ("F-002", 2, "sqli_items_sort")]
        # The comment-split request went through the first patch and is denied by its revision.
        assert run.live == {("F-001", 1): 200, ("F-001", 2): 403}
        assert "`idor_invoices` no longer is what is installed" in run.seen["not_called_for"]
        installed = json.loads((project / "validation" / "round-1" / "installed" / "idor_invoices.json").read_text())
        assert installed == json.loads((run.case / "output" / "defenses" / "idor_invoices.json").read_text())
        assert "/**/UNION/**/SELECT" in (project / "validation" / "round-1" / "requests.jsonl").read_text()

        # ------------------------------------------------ what stands on Sentry
        rules = standin.active_rules()
        assert set(rules) == {"loop.sqli_items_sort_r2", "loop.sqli_upload_description", "loop.idor_invoices"}
        assert rules["loop.sqli_items_sort_r2"]["external_finding_id"] == "F-001"
        assert "[defence sqli_items_sort covers: F-001, F-002]" in rules["loop.sqli_items_sort_r2"]["reason"]
        # The invoice defence held: it was installed once, and nothing about it was touched again.
        assert [rule["rule_name"] for rule in standin.rules].count("loop.idor_invoices") == 1
        assert not any(rule["rule_name"] == "loop.idor_invoices_wider" for rule in standin.rules)
        assert len(standin.enforced()) == 2  # the revised sort patch and the upload patch; nothing blocks for the invoice finding
        sort_actions = [action for action in standin.actions if action["request"]["deny"].get("query")]
        first_sim, first_enf, second_sim, second_enf = sort_actions
        assert [action["mode"] for action in sort_actions] == ["simulate", "enforce", "simulate", "enforce"]
        # Promotion and replacement are renewals: the old action is superseded as the new one goes in.
        assert first_enf["renews"] == first_sim["action_id"] and first_sim["state"] == "superseded"
        assert second_enf["renews"] == first_enf["action_id"] and first_enf["state"] == "superseded" and second_enf["state"] == "applied"
        assert second_sim["state"] == "revoked" and second_enf["request"]["deny"] == SORT_SHAPE
        assert ("action.revoked", first_enf["action_id"]) not in standin.events  # never a moment with the patch taken off
        at = standin.events.index
        assert at(("action.superseded", first_enf["action_id"])) + 1 == at(("action.enforce", second_enf["action_id"]))
        old_rule = next(rule for rule in standin.rules if rule["rule_name"] == "loop.sqli_items_sort")
        new_rule = rules["loop.sqli_items_sort_r2"]
        assert at(("rule.created", new_rule["rule_id"])) < at(("rule.revoked", old_rule["rule_id"]))

        # ------------------------------------------------ the receipts
        states = {finding: receipt.final_state for finding, receipt in run.receipts.items()}
        assert states == {"F-001": "enforced_verified", "F-002": "enforced_verified", "F-003": "enforced_verified", "F-004": "detect_only"}
        one, two, three, four = (run.receipts[finding] for finding in ("F-001", "F-002", "F-003", "F-004"))
        assert one.defense_name == two.defense_name == "sqli_items_sort" and one.defense_id == two.defense_id
        assert one.defense_revision == 2 and one.defense_finding_ids == ("F-001", "F-002") and one.action_id == second_enf["action_id"]
        assert [item.verdict for item in one.validations] == ["shield_bypassed", "shield_held"]
        assert [item.verdict for item in two.validations] == ["shield_held", "shield_held"]  # its defence changed, so it was attacked again
        assert one.validations[0].winning_bypass_sequence == (COMMENT_SPLIT,)
        assert one.live_check.exploit_replays == one.live_check.exploit_replays_blocked == 1 and one.live_check.exploit_replay_errors == 0
        assert one.live_check.benign_controls == 4 and one.live_check.benign_controls_passed == 4
        assert one.offline_check.exploit_exchanges_matched == 1 and one.offline_check.benign_controls_matched == 0
        assert one.impact_preview_state == "insufficient" and one.proof_digest == bundle.finding("F-001").digest()
        assert three.defense_revision == 1 and [item.verdict for item in three.validations] == ["shield_held"] and three.action_mode == "enforce"
        # The upload patch names the field, so it costs legitimate use nothing: the upload grown to twice the
        # inspection limit is among what it was tested against, and it denies none of it.
        assert three.availability_costs == () and three.costs_accepted is False
        # Four controls, and what Loop makes of the upload: grown past the limit, its file called what people call
        # files, and as four other kinds of file.
        assert three.offline_check.benign_controls == 10 and three.offline_check.benign_controls_matched == 0
        assert three.legitimate_requests_tested == 10 and three.largest_legitimate_body_bytes == 2 * 65536 + 1
        assert three.live_check.benign_controls == three.live_check.benign_controls_passed == 4  # the bundle's own controls, on the wire
        assert one.availability_costs == () and one.costs_accepted is False and one.residuals == () and one.cautions == ()
        assert [(item["name"], item["state"], item["action_mode"]) for item in three.defenses] == [("sqli_upload_description", "enforced", "enforce")]
        # Each verdict names the action it was reached against: the one in force now.
        assert one.validations[-1].action_ids == (one.action_id,) and three.validations[-1].action_ids == (three.action_id,)
        # The request that got past the first sort patch was replayed against the revision, and denied.
        assert (one.live_check.earlier_bypasses_replayed, one.live_check.earlier_bypasses_still_open) == (1, 0)
        assert run.summary["awaiting_operator"] == [] and run.summary["left_open"] == {"residuals": {}, "cautions": {}}
        assert four.patchability_class == "detect_only_logic" and four.action_id == "" and four.validations == ()
        assert four.detection_rule_id == rules["loop.idor_invoices"]["rule_id"] and four.incident_id.startswith("in_")
        assert four.live_check.exploit_replays == 1  # replayed once, so that the rule's incident can be seen
        # Each receipt is written with the digest of its own content.
        for finding, written in run.files.items():
            digest = written.pop("receipt_digest")
            assert digest == sha256_hex(canonical_json(written)) == run.receipts[finding].digest()
        assert run.summary["findings"]["F-001"] == {"final_state": "enforced_verified", "receipt_digest": one.digest()}
        assert run.summary["synthesis"]["rounds"] == 2 and "Verified by check_defenses" in run.summary["synthesis"]["final_message"]
        assert any("`idor_invoices`" in note for note in run.summary["notes"]) is False  # it was restored, so nothing had to be kept back
        assert run.summary["bundle_digest"] == bundle.digest() and run.summary["stopped_early"] == ""
        assert one.synthesizer_model_calls == sum(program.calls for program in run.programs.values())
