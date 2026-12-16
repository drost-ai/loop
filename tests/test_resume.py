"""A run that is interrupted and taken up again, a patch that runs out of time, and a cost the
operator accepts afterwards: what a checkpoint is trusted for, and what Sentry is asked instead."""
from __future__ import annotations

import asyncio
import dataclasses
import datetime
import json
import re
from pathlib import Path

import pytest

from drost_loop.applier import LoopApplier
from drost_loop.contracts import HTTPExchange
from drost_loop.team.project import Grounding, Limits

from .helpers import Program, StandIn, shop_bundle
from .test_engagement import SORT_SHAPE, SORT_SIGNATURE, UPLOAD_COST, UPLOAD_DETECT, UPLOAD_FIELD, UPLOAD_LITERAL, defence, run_engagement
from .test_engagement_outcomes import ONE_READER, only, small_team, verdict

BOTH = ["F-001", "F-002"]
SIGNATURE = defence("sqli_items_sort", "G-001", BOTH, "loop.sqli_items_sort", SORT_SIGNATURE, SORT_SIGNATURE)
SHAPED = defence("sqli_items_sort", "G-001", BOTH, "loop.sqli_items_sort_r2", SORT_SHAPE, SORT_SHAPE)
COSTLY = defence("sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description", UPLOAD_DETECT, UPLOAD_LITERAL, costs=UPLOAD_COST)


class Killed(BaseException):
    """The process is stopped. It is not an error the run can handle: nothing after it runs."""


@pytest.fixture(autouse=True)
def provider_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")


def checkpoint(tmp_path: Path) -> dict:
    return json.loads(next((tmp_path / "state" / "runs").glob("lr_*.json")).read_text())


def nobody(name: str, _seen: dict) -> Program:
    def play(prompt: str, _system: str):
        raise AssertionError(f"{name} was not expected to be asked anything on this resume: {prompt[:80]}")
        yield

    return Program(play)


def held(standin: StandIn, calls: list | None = None):
    def verifier(proof, round_, _spec):
        if calls is not None:
            calls.append((proof.finding_id, round_))
        return verdict(proof, round_, "shield_held", standin.url)

    return verifier


def test_a_run_interrupted_in_a_validation_is_taken_up_where_it_was(tmp_path: Path, sentry_match_bin: str) -> None:
    calls: list[tuple[str, int]] = []
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": SHAPED})
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")

        def first(proof, round_, _spec):
            calls.append((proof.finding_id, round_))
            if proof.finding_id == "F-001":
                return verdict(proof, round_, "shield_bypassed", standin.url)
            raise Killed

        with pytest.raises(Killed):
            run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=first)
        was = checkpoint(tmp_path)
        # Interrupted is not completed, and not failed: the checkpoint says where the run was.
        assert (was["status"], was["phase"], was["round"], was["synthesis_round"]) == ("interrupted", "validate", 1, 1)
        assert was["pending"] == BOTH and [item["verdict"] for item in was["validations"]["F-001"]] == ["shield_bypassed"]
        assert "F-002" not in was["validations"] and list(was["installed"]) == ["sqli_items_sort"]
        # One defence for two findings, and Sentry was told of both.
        assert [item["external_finding_id"] for item in standin.rules[0]["external_findings"]] == BOTH
        assert standin.enforced()[0]["external_finding_ids"] == BOTH

        def revising(name: str, seen: dict) -> Program:
            return nobody(name, seen) if name.startswith("reader-") else team(name, seen)  # the board is not read again

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=was["run_id"], programs=revising, shape=ONE_READER,
                             verifier=held(standin, calls))
        assert run.run_id == was["run_id"] and not any(name.startswith("reader-") for name in run.programs)
        # The verdict the run already had is not asked for again; the one it was waiting for is; then the revision is attacked.
        assert calls == [("F-001", 1), ("F-002", 1), ("F-002", 1), ("F-001", 2), ("F-002", 2)]
        assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
        assert run.receipts["F-001"].defense_revision == 2 and [item.verdict for item in run.receipts["F-001"].validations] == ["shield_bypassed", "shield_held"]
        assert (run.checkpoint["status"], run.checkpoint["phase"], run.checkpoint["pending"]) == ("completed", "done", [])
        assert len(standin.enforced()) == 1 and standin.enforced()[0]["request"]["deny"] == SORT_SHAPE


def test_an_installation_that_was_killed_leaves_nothing_behind(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Killed after the patch was enforced and before the run recorded it: the checkpoint has never
    heard of the action. Sentry has, and says whose it is."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE})
    real = LoopApplier._check_on_the_wire

    async def die(self, inst) -> None:
        raise Killed

    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        monkeypatch.setattr(LoopApplier, "_check_on_the_wire", die)
        with pytest.raises(Killed):
            run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=held(standin))
        monkeypatch.setattr(LoopApplier, "_check_on_the_wire", real)
        was = checkpoint(tmp_path)
        assert (was["status"], was["phase"], was["installed"]) == ("interrupted", "install", {})
        left = standin.enforced()
        assert len(left) == 1 and left[0]["loop_run_id"] == was["run_id"]  # in force, and in no checkpoint

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=was["run_id"], programs=nobody, shape=ONE_READER, verifier=held(standin))
        # The action the interrupted installation left is taken off, and the defence is installed once.
        assert left[0]["state"] == "revoked" and len(standin.enforced()) == 1 and standin.enforced()[0]["action_id"] != left[0]["action_id"]
        assert [rule["rule_name"] for rule in standin.rules] == ["loop.sqli_items_sort"]  # asked for again, the same rule was given again
        assert any(f"Action {left[0]['action_id']} (enforce) was left on Sentry by an installation of this run" in note for note in run.summary["notes"])
        # Nothing else denies the exploit first, so the patch that is installed is the one that is seen to deny it.
        for finding in BOTH:
            receipt = run.receipts[finding]
            assert receipt.final_state == "enforced_verified" and receipt.action_id == standin.enforced()[0]["action_id"]
            assert receipt.live_check.exploit_replays_blocked == 1 and receipt.live_check.exploit_replays_blocked_elsewhere == 0


def test_a_patch_that_expired_before_the_run_was_resumed_is_installed_again(tmp_path: Path, sentry_match_bin: str) -> None:
    """Interrupted in the second round, and resumed after the patch's time ran out. What the
    checkpoint says is installed is not: Sentry is asked, and the defence goes in again."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": SHAPED})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")

        def first(proof, round_, _spec):
            if round_ == 2:
                raise Killed
            return verdict(proof, round_, "shield_bypassed" if proof.finding_id == "F-001" else "shield_held", standin.url)

        with pytest.raises(Killed):
            run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=first)
        was = checkpoint(tmp_path)
        assert (was["status"], was["round"], was["synthesis_round"]) == ("interrupted", 2, 2)
        old = standin.enforced()[0]
        assert was["installed"]["sqli_items_sort"]["action_id"] == old["action_id"]
        old["state"] = "expired"  # the hour passes before anyone resumes

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=was["run_id"], programs=nobody, shape=ONE_READER,
                             verifier=held(standin, calls))
        now = standin.enforced()
        assert len(now) == 1 and now[0]["action_id"] != old["action_id"] and now[0]["request"]["deny"] == SORT_SHAPE
        assert any(f"The patch of `sqli_items_sort` (action {old['action_id']}) was expired when the run was resumed" in note for note in run.summary["notes"])
        # The verdicts are on the action that is in force now: the new one was attacked.
        assert calls == [("F-001", 2), ("F-002", 2)]
        for finding in BOTH:
            receipt = run.receipts[finding]
            assert receipt.final_state == "enforced_verified" and receipt.action_id == now[0]["action_id"]
            assert receipt.validations[-1].action_ids == (now[0]["action_id"],) and receipt.defense_revision == 2
        assert set(standin.active_rules()) == {"loop.sqli_items_sort_r2"}  # no rule was left without its defence


def test_a_verdict_reached_while_the_patch_expired_is_no_verdict(tmp_path: Path, sentry_match_bin: str) -> None:
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE})
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")

        def slow(proof, round_, _spec):
            if proof.finding_id == "F-002":  # the patch runs out while this finding is being attacked
                standin.enforced()[0]["state"] = "expired"
            return verdict(proof, round_, "shield_bypassed" if proof.finding_id == "F-002" else "shield_held", standin.url)

        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=slow)
    one, two = run.receipts["F-001"], run.receipts["F-002"]
    # A bypass found when there was no patch is not a bypass of the patch: nothing is revised on it.
    assert [item.verdict for item in two.validations] == ["not_validated"] and "it is not counted" in two.validations[0].note
    assert "is expired" in two.validations[0].note and run.summary["synthesis"]["rounds"] == 1
    # And what is enforced no longer is: the receipts say what protects the findings now.
    for receipt in (one, two):
        assert receipt.final_state == "detect_only" and receipt.action_state == "expired"
        assert "No patch is in force for this finding now" in receipt.notes and "Resume the run to install the patch again" in receipt.notes


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Loop's clock, which a test can set ahead: time passes while a red team attacks and a team revises."""
    ahead = {"seconds": 0}
    monkeypatch.setattr(LoopApplier, "_now", lambda self: datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=ahead["seconds"]))
    return ahead


def test_a_patch_is_renewed_before_an_attack_it_would_not_outlast(tmp_path: Path, sentry_match_bin: str, clock: dict) -> None:
    """One patch for two findings, attacked one after the other. The first attack uses up most of
    the patch's time, so the patch is renewed before the second: never during an attack, whose
    verdict is on the action it began with."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE})
    attacked: list[tuple[str, str]] = []
    with StandIn(sentry_match_bin) as standin:
        standin.lifetime, standin.ahead = 300, clock  # the target lets a patch live five minutes, by the same clock

        def verifier(proof, round_, _spec):
            attacked.append((proof.finding_id, standin.enforced()[0]["action_id"]))
            if proof.finding_id == "F-001":
                clock["seconds"] = 280  # the attack on the first finding took most of them
            return verdict(proof, round_, "shield_held", standin.url)

        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=verifier)
        simulated, enforced, renewed = standin.actions
    assert (simulated["mode"], enforced["mode"], renewed["mode"]) == ("simulate", "enforce", "enforce")
    # A fresh patch was not renewed before the first attack: it had all the time a patch is given here.
    assert attacked == [("F-001", enforced["action_id"]), ("F-002", renewed["action_id"])]
    # The renewal is the next revision of the same policy, in one step: the patch was never off.
    assert renewed["renews"] == enforced["action_id"] and enforced["state"] == "superseded" and renewed["state"] == "applied"
    assert renewed["policy_id"] == enforced["policy_id"] and renewed["policy_revision"] == enforced["policy_revision"] + 1
    assert ("action.revoked", enforced["action_id"]) not in standin.events
    one, two = run.receipts["F-001"], run.receipts["F-002"]
    assert two.final_state == "enforced_verified" and two.action_id == renewed["action_id"] and two.expires_at == renewed["expires_at"]
    assert two.validations[-1].action_ids == (renewed["action_id"],)  # the verdict is on the action that was attacked
    assert re.search(r"The patch was renewed \(it would expire in 1\d s, before a validation can end\)", two.notes) and f"action {enforced['action_id']} was replaced by {renewed['action_id']}" in two.notes
    # The first finding's verdict was reached against the action the renewal replaced. It is the same patch,
    # with no moment between the two: the verdict stands.
    assert one.validations[-1].action_ids == (enforced["action_id"],) and one.final_state == "enforced_verified"
    assert run.checkpoint["installed"]["sqli_items_sort"]["same_patch"] == [enforced["action_id"]]


def test_a_patch_renewed_while_it_is_attacked_is_the_same_patch(tmp_path: Path, sentry_match_bin: str, clock: dict) -> None:
    """An attack can take longer than a patch has left. The patch is renewed under it, the next
    revision of the same policy with no moment between, and the verdict is a verdict on it."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE})
    attacked: list[tuple[str, str, str]] = []
    with StandIn(sentry_match_bin) as standin:
        standin.lifetime, standin.ahead = 300, clock

        async def verifier(proof, round_, _spec):
            began = standin.enforced()[0]["action_id"]
            if proof.finding_id == "F-001":
                clock["seconds"] = 280  # most of the patch's time goes by while this attack runs
                for _ in range(200):
                    await asyncio.sleep(0.01)
                    if standin.enforced()[0]["action_id"] != began:
                        break
            attacked.append((proof.finding_id, began, standin.enforced()[0]["action_id"]))
            return verdict(proof, round_, "shield_held", standin.url)

        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=verifier, keep_alive_seconds=0.02)
        simulated, enforced, renewed = standin.actions
    # The first attack began on one action and ended on its renewal; the second ran on the renewal.
    assert attacked == [("F-001", enforced["action_id"], renewed["action_id"]), ("F-002", renewed["action_id"], renewed["action_id"])]
    assert renewed["renews"] == enforced["action_id"] and renewed["policy_id"] == enforced["policy_id"] and enforced["state"] == "superseded"
    one, two = run.receipts["F-001"], run.receipts["F-002"]
    assert (one.final_state, two.final_state) == ("enforced_verified", "enforced_verified")
    assert one.validations[-1].action_ids == (enforced["action_id"],) and one.action_id == renewed["action_id"]
    assert "while the run was still at work" in one.notes


def test_a_patch_is_kept_in_force_while_its_revision_waits_to_be_installed(tmp_path: Path, sentry_match_bin: str, clock: dict) -> None:
    """Sentry gives a target a limited number of previews an hour, and a revision that gets none
    waits for the hour to move on: longer than the patch it is to replace may have left. That
    patch is kept in force like any other until the moment the revision takes its place, and the
    revision then takes the place of the action that is in force, not of the one that was when
    its installation began."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": SHAPED})
    with StandIn(sentry_match_bin) as standin:
        standin.lifetime, standin.ahead = 300, clock
        standin.refuse_previews_of = SORT_SHAPE  # no preview of the revision for a while: of nothing else

        def passing(left: int) -> None:
            if left == 20:  # well into the installation's wait: most of the installed patch's time goes by
                clock["seconds"] = 280

        def verifier(proof, round_, _spec):
            if (proof.finding_id, round_) == ("F-002", 1):
                standin.refuse_previews, standin.on_refused = 40, passing
            return verdict(proof, round_, "shield_bypassed" if (proof.finding_id, round_) == ("F-001", 1) else "shield_held", standin.url)

        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=verifier,
                             keep_alive_seconds=0.02, preview_retry_seconds=0.02)
        simulated, first, kept, trial, revised = standin.actions
        assert standin.refuse_previews == 0 and len(standin.enforced()) == 1
    # While the revision waited for its preview, the patch in force was renewed. Then the revision took the place of
    # the renewal: one policy, each action the next revision of it, and no action left in force that nothing answers for.
    assert kept["renews"] == first["action_id"] and kept["request"]["deny"] == SORT_SIGNATURE and kept["mode"] == "enforce"
    assert trial["mode"] == "simulate" and revised["renews"] == kept["action_id"] and revised["request"]["deny"] == SORT_SHAPE
    assert [action["state"] for action in (simulated, first, kept, revised)] == ["superseded", "superseded", "superseded", "applied"]
    assert [event for event in standin.events if event[0] == "action.revoked"] == [("action.revoked", trial["action_id"])]
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
    assert run.receipts["F-001"].action_id == revised["action_id"] and "could not be renewed" not in run.receipts["F-001"].notes


def test_what_is_in_force_is_kept_so_while_an_accepted_patch_waits_to_be_installed(tmp_path: Path, sentry_match_bin: str, clock: dict) -> None:
    """The operator accepts a patch, and its installation waits for a preview. The run's other
    patches are in force meanwhile, with what time they had left when the run that installed
    them ended: they are renewed while this one waits."""
    sort = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort", SORT_SHAPE, SORT_SHAPE)
    team = small_team(("F-001", "F-003"), {"defenses/sqli_items_sort.json": sort, "defenses/sqli_upload_description.json": COSTLY})
    with StandIn(sentry_match_bin) as standin:
        standin.lifetime, standin.ahead = 300, clock
        bundle = only(shop_bundle(standin.url), "F-001", "F-003")
        waiting = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=held(standin))
        (in_force,) = standin.enforced()
        assert in_force["request"]["deny"] == SORT_SHAPE and waiting.receipts["F-003"].final_state == "awaiting_operator"

        def passing(left: int) -> None:
            if left == 20:
                clock["seconds"] = 280

        standin.refuse_previews, standin.on_refused = 40, passing  # of a body clause: the upload's
        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_upload_description",), programs=nobody,
                             shape=ONE_READER, verifier=held(standin), keep_alive_seconds=0.02, preview_retry_seconds=0.02)
        renewal = next(action for action in standin.actions if action["renews"] == in_force["action_id"])
        upload = next(action for action in standin.enforced() if action["request"]["deny"] != SORT_SHAPE)
        # The sort patch was renewed before the upload's patch went in: that is, while it waited.
        assert standin.actions.index(renewal) < standin.actions.index(upload) and len(standin.enforced()) == 2
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-003": "enforced_verified"}
    assert "No patch is in force" not in run.receipts["F-001"].notes


def test_a_patch_is_kept_in_force_while_the_team_revises(tmp_path: Path, sentry_match_bin: str, clock: dict) -> None:
    """A revision takes the team longer than a patch lasts. The patch that is in force, bypassed
    as it is, still stops what it stops: it is renewed while they work, and the revision then
    takes its place in one step."""
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": SHAPED})
    with StandIn(sentry_match_bin) as standin:
        standin.lifetime, standin.ahead = 300, clock

        def verifier(proof, round_, _spec):
            if (proof.finding_id, round_) == ("F-002", 1):
                clock["seconds"] = 280  # the round's attacks are over, and so is most of the patch's time
            return verdict(proof, round_, "shield_bypassed" if (proof.finding_id, round_) == ("F-001", 1) else "shield_held", standin.url)

        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=verifier, keep_alive_seconds=0.02)
        simulated, first, kept, trial, revised = standin.actions
    # Renewed while the team revised, with the patch it had; then replaced by the revision. Each enforced action
    # is the next revision of one policy and none was ever revoked: there was no moment without a patch.
    assert kept["renews"] == first["action_id"] and kept["request"]["deny"] == first["request"]["deny"] == SORT_SIGNATURE
    assert revised["renews"] == kept["action_id"] and revised["request"]["deny"] == SORT_SHAPE
    assert [action["policy_revision"] for action in (simulated, first, kept, revised)] == [1, 2, 3, 4]
    assert len({action["policy_id"] for action in (simulated, first, kept, revised)}) == 1
    assert [action["state"] for action in (simulated, first, kept, revised)] == ["superseded", "superseded", "superseded", "applied"]
    # The revision was simulated beside the patch in force before it took its place, and only that trial was taken off.
    assert trial["mode"] == "simulate" and [event for event in standin.events if event[0] == "action.revoked"] == [("action.revoked", trial["action_id"])]
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
    assert run.receipts["F-001"].defense_revision == 2 and run.receipts["F-001"].action_id == revised["action_id"]


def test_the_operator_accepts_a_cost_and_the_patch_is_enforced(tmp_path: Path, sentry_match_bin: str) -> None:
    team = small_team(("F-003",), {"defenses/sqli_upload_description.json": COSTLY})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-003")
        waiting = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=held(standin, calls))
        assert waiting.receipts["F-003"].final_state == "awaiting_operator" and calls == [] and not standin.enforced()
        assert waiting.checkpoint["installed"]["sqli_upload_description"]["awaiting_operator"] is True

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_upload_description",),
                             programs=nobody, shape=ONE_READER, verifier=held(standin, calls))
        receipt = run.receipts["F-003"]
        assert receipt.final_state == "enforced_verified" and receipt.costs_accepted is True and calls == [("F-003", 1)]
        assert receipt.availability_costs[0]["denies"] == "uploads larger than 65536 bytes" and receipt.action_mode == "enforce"
        assert len(standin.enforced()) == 1 and run.checkpoint["accepted_costs"] == ["sqli_upload_description"] and run.summary["awaiting_operator"] == []
        # The simulated patch gave way to the enforced one, and the attack is denied on the wire.
        assert standin.action(waiting.receipts["F-003"].action_id)["state"] == "revoked" and ("POST", "/api/upload", 403) in standin.requests
        assert [rule["rule_name"] for rule in standin.rules] == ["loop.sqli_upload_description"]


def test_a_second_route_patch_that_waited_for_the_operator_is_still_said_to_be_untested_once_it_is_enforced(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """A patch that stands as another's rule on a second route denies a request the operator
    gave as legitimate, and says so: it waits. When the operator accepts, the defences are read
    back from the checkpoint and the patch is installed anew. What made it acceptable was decided
    with the set, and is decided again: its receipt still says it was never tested where it stands."""
    api = {"openapi": "3.1.0", "paths": {"/api/upload/{upload_id}": {"patch": {"requestBody": {"content": {"application/json": {"schema": {
        "properties": {"description": {"type": "string"}}}}}}}}}}
    rule = UPLOAD_FIELD["body"]["form"][0]
    on_edit = {"methods": ["PATCH"], "route": {"path": {"op": "prefix", "value": "/api/upload/"}},
               "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, "on_indeterminate": "deny",
                        "json": [{"path": rule["name"], **{key: value for key, value in rule.items() if key != "name"}}]}}
    files = {"defenses/sqli_upload_description.json": defence("sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description",
                                                              UPLOAD_DETECT, UPLOAD_FIELD),
             "defenses/sqli_upload_edit.json": defence("sqli_upload_edit", "G-001", ["F-003"], "loop.sqli_upload_edit", UPLOAD_DETECT, on_edit, costs=[
                 {"denies": "an edit whose description names pg_sleep", "reason": "the text is what the attack is told by", "samples": ["operator:0"]}])}
    theirs = (HTTPExchange(method="PATCH", path="/api/upload/7", content_type="application/json",
                           body='{"description": "How we tuned pg_sleep in the test rig."}'),)
    untested = ("`sqli_upload_edit` matches no request of F-003's proof. It is installed for F-003 because it carries exactly the conditions of "
                "`sqli_upload_description`, which stops F-003's proof, on description, and PATCH /api/upload/ is known to take it. It has not "
                "been tested against an attack on its own route.")
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-003")
        waiting = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=small_team(("F-003",), files), shape=ONE_READER,
                                 verifier=held(standin), api_schema=api, operator_benign=theirs)
        assert waiting.checkpoint["installed"]["sqli_upload_edit"]["awaiting_operator"] is True and len(standin.enforced()) == 1
        assert untested in waiting.receipts["F-003"].notes

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_upload_edit",), programs=nobody,
                             shape=ONE_READER, verifier=held(standin), api_schema=api, operator_benign=theirs)
        receipt = run.receipts["F-003"]
        assert sorted(action["request"]["deny"]["methods"][0] for action in standin.enforced()) == ["PATCH", "POST"]
    assert receipt.final_state == "enforced_verified" and receipt.costs_accepted is True, receipt.notes
    assert [(item["name"], item["state"]) for item in receipt.defenses] == [("sqli_upload_description", "enforced"), ("sqli_upload_edit", "enforced")]
    assert untested in receipt.notes


def test_a_resumed_run_still_holds_what_was_reported_as_legitimate_use(tmp_path: Path, sentry_match_bin: str) -> None:
    """The red team reports a request of legitimate use that the shield denied. From then on it
    stands against every revision. The run is stopped before it revises: taken up again, it holds
    the request as it did, from what the verdict recorded."""
    reported = HTTPExchange(method="GET", path="/api/items", raw_query="sort=created_at")
    typed = HTTPExchange(method="POST", path="/api/upload", content_type="application/json", body="a JSON object with a long bio field")
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": SHAPED})
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")

        def first(proof, round_, _spec):
            if proof.finding_id == "F-001":
                return dataclasses.replace(verdict(proof, round_, "shield_bypassed", standin.url), legitimate_requests_denied=(reported, typed))
            raise Killed

        with pytest.raises(Killed):
            run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=first)
        was = checkpoint(tmp_path)
        denials = was["validations"]["F-001"][0]["legitimate_denials"]
        # The request that was on the wire is kept whole. The one somebody typed out is kept as what it was called.
        assert [(item["request"], item["unusable"], "exchange" in item) for item in denials] == [
            ("GET /api/items", "", True), ("POST /api/upload", "a JSON body that does not parse", False)]
        assert HTTPExchange.from_dict(denials[0]["exchange"]) == reported

        def revising(name: str, seen: dict) -> Program:
            return nobody(name, seen) if name.startswith("reader-") else team(name, seen)

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=was["run_id"], programs=revising, shape=ONE_READER, verifier=held(standin))
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
    # Each finding's own control, and the request the red team reported: the revision was held to all three.
    assert run.summary["legitimate_use_tested"]["requests"] == 3


def test_a_finished_runs_patches_can_be_renewed(tmp_path: Path, sentry_match_bin: str) -> None:
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE})
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=held(standin))
        before = run.receipts["F-001"].action_id
        done = asyncio.run(run.applier.renew_run(run.run_id))
        assert [(item["defense"], item["renewed"]) for item in done] == [("sqli_items_sort", True)]
        now = standin.enforced()
        assert len(now) == 1 and now[0]["renews"] == before and standin.action(before)["state"] == "superseded"
        assert done[0]["action_id"] == now[0]["action_id"] and done[0]["expires_at"] == now[0]["expires_at"]
        # The checkpoint follows the action, so a later renewal or resume finds the one in force.
        assert checkpoint(tmp_path)["installed"]["sqli_items_sort"]["action_id"] == now[0]["action_id"]
        # A patch that is gone is not renewed: it is installed again by resuming the run.
        now[0]["state"] = "expired"
        again = asyncio.run(run.applier.renew_run(run.run_id))
        assert again[0]["renewed"] is False and "resume the run to install it again" in again[0]["why"]


def test_what_a_resumed_run_installed_itself_is_not_part_of_what_the_target_had() -> None:
    grounding = Grounding(
        grant={"grant_id": "gr_1"}, route_shapes={},
        active_controls={"target": "shop-demo",
                         "active_detection_rules": [{"rule_id": "dr_pre", "rule_name": "shop.before"}, {"rule_id": "dr_own1", "rule_name": "shop.own_held"},
                                                    {"rule_id": "dr_own2", "rule_name": "shop.own_bypassed"}],
                         "active_actions": [{"action_id": "ac_pre", "mode": "enforce", "state": "verified"},
                                            {"action_id": "ac_own1", "mode": "enforce", "state": "verified"}]},
        limits=Limits(8, 65536, 3600))
    mine = grounding.excluding_installed(rule_ids={"dr_own1"}, rule_names={"shop.own_bypassed"}, action_ids={"ac_own1"})
    assert [rule["rule_id"] for rule in mine.active_controls["active_detection_rules"]] == ["dr_pre"]
    assert [action["action_id"] for action in mine.active_controls["active_actions"]] == ["ac_pre"]
    assert dataclasses.replace(grounding, active_controls={"unavailable": "x"}).excluding_installed(rule_ids={"dr_pre"}).active_controls == {"unavailable": "x"}


def test_a_revision_that_costs_legitimate_use_does_not_replace_the_patch_until_it_is_accepted(tmp_path: Path, sentry_match_bin: str) -> None:
    """The first patch is bypassed. The revision closes the hole by denying every value of `sort`
    but one, the bundle's own legitimate request among those denied, and says so. The patch
    that is in force stays: a partial patch is not traded for one that denies nothing."""
    exact = {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]}
    closing = defence("sqli_items_sort", "G-001", BOTH, "loop.sqli_items_sort_r2", SORT_SHAPE, exact,
                      costs=[{"denies": "every sort order but `name`", "reason": "the column list is not known", "samples": ["benign:F-002:0"]}])
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": SIGNATURE}, revised={"defenses/sqli_items_sort.json": closing})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")

        def verifier(proof, round_, _spec):
            calls.append((proof.finding_id, round_))
            return verdict(proof, round_, "shield_bypassed" if (proof.finding_id, round_) == ("F-001", 1) else "shield_held", standin.url)

        first = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER, verifier=verifier)
        receipt = first.receipts["F-001"]
        assert receipt.final_state == "enforced_bypassed" and receipt.defense_revision == 1 and len(standin.enforced()) == 1
        assert "Revision 2 was not installed, and the defence stands as it was" in receipt.notes and "every sort order but `name`" in receipt.notes
        assert first.summary["awaiting_operator"] == [{
            "defense": "sqli_items_sort", "findings": BOTH, "accept": f"drost-loop accept --run {first.run_id} --defense sqli_items_sort",
            "costs": [{"denies": "every sort order but `name`", "reason": "the column list is not known", "samples": ["benign:F-002:0"], "revision": 2}]}]

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=first.run_id, accept=("sqli_items_sort",), programs=nobody,
                             shape=ONE_READER, verifier=verifier)
        receipt = run.receipts["F-001"]
        # Accepted, the revision replaced the patch in one step, was attacked, and held. The legitimate request it
        # denies is denied, as was accepted: that does not take it off.
        assert receipt.final_state == "enforced_verified" and receipt.defense_revision == 2 and receipt.costs_accepted is True
        assert standin.enforced()[0]["request"]["deny"] == exact and standin.enforced()[0]["renews"] == first.receipts["F-001"].action_id
        assert calls[-2:] == [("F-001", 2), ("F-002", 2)] and run.summary["awaiting_operator"] == []
        assert ("GET", "/api/items?sort=price_desc", 403) in standin.requests
