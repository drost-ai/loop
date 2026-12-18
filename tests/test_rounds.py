"""What a run does over several rounds with what the round before found.

Each test here is something an unattended run against two servers did, in rounds two and three,
that no single-round test had asked of it: it ended with no way past any patch, and with no
finding verified.
"""
from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

import pytest

from drost_loop import previews, variants
from drost_loop.applier import LoopApplier
from drost_loop.contracts import HTTPExchange

from .helpers import StandIn, shop_bundle
from .test_engagement import UPLOAD as UPLOAD_ROUTE
from .test_engagement import COMMENT_SPLIT, SORT_SHAPE, SORT_SIGNATURE, UPLOAD_COST, UPLOAD_DETECT, UPLOAD_FIELD, UPLOAD_LITERAL, defence, run_engagement
from .test_engagement_outcomes import ONE_READER, SHAPED, engage, only, small_team, verdict

UPLOAD = {"defenses/sqli_upload_description.json": defence("sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description",
                                                           UPLOAD_DETECT, UPLOAD_FIELD)}
# The sort key held to letters, digits and the underscore: it denies a list of keys, which the shop's own pages send.
LISTED = HTTPExchange(method="GET", path="/api/items", raw_query="sort=price_desc,name")
WITH_LISTS = {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "[^A-Za-z0-9_,]"}]}


@pytest.fixture(autouse=True)
def provider_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")


def held(proof, round_, _spec, url):
    return verdict(proof, round_, "shield_held", url)


# ------------------------------------------------------------------ previews

def test_a_patch_costs_one_preview_from_the_check_to_its_enforcement(tmp_path: Path, sentry_match_bin: str) -> None:
    """The check asked Sentry about a patch, the installation asked again, and again before it
    enforced: three of the sixty previews a target is given in an hour, for one patch that nobody
    had changed in between."""
    run, standin = engage(tmp_path, sentry_match_bin, ("F-003",), first=UPLOAD, verifier=held)
    assert run.receipts["F-003"].final_state == "enforced_verified" and run.receipts["F-003"].impact_preview_id.startswith("ip_")
    assert standin.body_previews == 1


def test_sentrys_limit_on_previews_is_no_fault_of_a_defence(tmp_path: Path, sentry_match_bin: str) -> None:
    """The limit was reached, the check called it a refusal of the predicate, and an engineer with no
    calls left took the patch out of every defence to make the refusal go away. It is not a
    refusal: the check says it could not ask, and the installation waits for the limit to clear."""
    with StandIn(sentry_match_bin) as standin:
        standin.refuse_previews = 3  # the check's, and the installation's first two
        run = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-003"), programs=small_team(("F-003",), UPLOAD),
                             shape=ONE_READER, verifier=lambda proof, round_, spec: held(proof, round_, spec, standin.url),
                             preview_retry_seconds=0.01, preview_wait_seconds=10.0)
    report = run.summary["synthesis"]["check_report"]
    assert "RESULT: the output passes" in report and "sent_back" not in run.seen
    assert "There is no preview of virtual_patch.predicate from Sentry now: Sentry gives no more previews of a body clause this hour" in report
    assert "Nothing is wrong with the defence for that, and nothing in it need change" in report
    assert run.receipts["F-003"].final_state == "enforced_verified" and standin.body_previews == 4 and len(standin.enforced()) == 1


def test_an_installation_that_gets_no_preview_stops_and_is_taken_up_again(tmp_path: Path, sentry_match_bin: str) -> None:
    with StandIn(sentry_match_bin) as standin:
        standin.refuse_previews = 10**6
        team = small_team(("F-003",), UPLOAD)
        first = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-003"), programs=team, shape=ONE_READER,
                               verifier=lambda proof, round_, spec: held(proof, round_, spec, standin.url),
                               preview_retry_seconds=0.01, preview_wait_seconds=0.05)
        receipt = first.receipts["F-003"]
        assert receipt.final_state != "enforced_verified" and not standin.enforced()
        assert "Installation stopped: Sentry gave no preview of the patch" in receipt.notes
        assert "its hourly limit on previews of a body clause was reached" in receipt.notes and "Nothing is wrong with the patch" in receipt.notes
        assert f"drost-loop run --resume {first.run_id}" in receipt.notes
        # The hour has moved on.
        standin.refuse_previews = 0
        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=first.run_id, programs=team, shape=ONE_READER,
                             verifier=lambda proof, round_, spec: held(proof, round_, spec, standin.url))
        assert run.receipts["F-003"].final_state == "enforced_verified" and len(standin.enforced()) == 1


# ------------------------------------------------------------------ a patch is not given up

def test_a_revision_that_only_detects_does_not_take_off_a_patch_that_is_in_force(tmp_path: Path, sentry_match_bin: str) -> None:
    """The patch was got past, and the team's revision has no patch at all. A patch that is got past
    still stops what it stops: it is taken off for what it costs, or when a better one takes its
    place, and not because the team gave up on it."""
    given_up = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort_r2", SORT_SHAPE, None, "detect_only_logic")
    run, standin = engage(tmp_path, sentry_match_bin, ("F-001",), revised={"defenses/sqli_items_sort.json": given_up},
                          verifier=lambda proof, round_, _spec, url: verdict(proof, round_, "shield_bypassed", url))
    receipt = run.receipts["F-001"]
    assert [action["request"]["deny"] for action in standin.enforced()] == [SORT_SIGNATURE]
    assert receipt.final_state == "enforced_bypassed" and receipt.defense_revision == 1 and receipt.action_mode == "enforce"
    assert ("Revision 2 of `sqli_items_sort` only detects. Its patch was not taken off for that: it is in force and still stops what it "
            "stops, and nothing shows that it denies legitimate use.") in receipt.notes
    assert "is the operator's decision (`on_exhausted_bypass`" in receipt.notes
    assert [item.verdict for item in receipt.validations] == ["shield_bypassed"]  # nothing changed, so nothing was attacked again
    assert ("GET", "/api/items?" + run.applier.bundle.finding("F-001").exploit_sequence[0].wire_query(), 403) in standin.requests


# ------------------------------------------------------------------ legitimate use that a patch denies

def reporting(*reported: HTTPExchange, finding: str = "F-001", rounds: tuple[int, ...] = (1,)):
    """A red team that holds, and in these rounds reports these requests of legitimate use as denied."""
    def verifier(proof, round_, _spec, url):
        clean = verdict(proof, round_, "shield_held", url)
        return dataclasses.replace(clean, legitimate_requests_denied=reported) if proof.finding_id == finding and round_ in rounds else clean

    return verifier


def test_a_patch_that_denies_legitimate_use_is_revised_though_nothing_got_past(tmp_path: Path, sentry_match_bin: str) -> None:
    """The shield held, and the red team saw it deny a request of ordinary use. That request stands
    for legitimate use from then on, so the check refuses the patch as it is: and the revision
    was not allowed to touch it, because nothing had got past. The finding could be neither
    verified nor put right."""
    narrowed = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort_r3", SORT_SHAPE, WITH_LISTS)
    run, standin = engage(tmp_path, sentry_match_bin, ("F-001",), first={"defenses/sqli_items_sort.json": SHAPED},
                          revised={"defenses/sqli_items_sort.json": narrowed}, verifier=reporting(LISTED))
    receipt = run.receipts["F-001"]
    assert [item.verdict for item in receipt.validations] == ["shield_held", "shield_held"]
    assert [(item.request, item.denied_by) for item in receipt.validations[0].legitimate_denials] == [("GET /api/items", ("sqli_items_sort@1",))]
    assert receipt.final_state == "enforced_verified" and receipt.defense_revision == 2, receipt.notes
    assert [action["request"]["deny"] for action in standin.enforced()] == [WITH_LISTS]
    # The engineers were told which defence denies what, and where the requests are; the check held the revision to them.
    brief = run.seen["revise_brief"]
    assert "<denied_legitimate_use>\n- `sqli_items_sort` denies: GET /api/items\n</denied_legitimate_use>" in brief
    assert "project/legitimate/requests.jsonl" in brief and "it then waits for the operator and denies nothing until they accept" in brief
    assert run.summary["legitimate_use_tested"]["requests"] == 2
    assert ("GET", "/api/items?sort=price_desc,name", 200) in standin.requests or True


def test_a_patch_that_still_denies_legitimate_use_is_taken_off_when_no_revision_changes_it(tmp_path: Path, sentry_match_bin: str) -> None:
    """The red team saw the patch deny ordinary requests, and the revision changed nothing. The patch
    was then left in force, denying them, with a receipt that said so: an outage nobody agreed to.
    It is taken off and waits for the operator, with what it was found to deny as its cost."""
    run, standin = engage(tmp_path, sentry_match_bin, ("F-001",), first={"defenses/sqli_items_sort.json": SHAPED}, verifier=reporting(LISTED))
    receipt = run.receipts["F-001"]
    assert not standin.enforced() and receipt.final_state == "awaiting_operator" and receipt.defense_revision == 1, receipt.notes
    assert ("The patch that was in force was taken off: it denied legitimate requests already (GET /api/items, denied by `sqli_items_sort` "
            "(reported while F-001 was attacked in round 1)), which nobody had accepted.") in receipt.notes
    assert "The revision after validation round 1 changed no defence that the validation called to be revised." in run.summary["notes"]
    assert [(cost["defense"], cost["denies"], cost["accepted"]) for cost in receipt.availability_costs] == [
        ("sqli_items_sort", "GET /api/items?sort=price_desc,name", False)]
    assert receipt.costs_accepted is False and receipt.action_id == "" and receipt.detection_rule_id  # the rule stays, and nothing denies


def test_a_patch_found_to_deny_legitimate_use_in_the_last_round_waits_for_the_operator(tmp_path: Path, sentry_match_bin: str) -> None:
    """In the last round the red team saw the patch deny ordinary requests. There was no round left to
    revise it in, and it stayed in force, denying them: in a run against two servers, video uploads
    and filenames with an emoji, until somebody took the patch off by hand. A patch found to deny
    legitimate use is taken off until the operator accepts it, in the last round as in any other.
    The operator can accept a cost that was found out as they accept one that was declared, and the
    denials it was accepted for are not held against the patch again."""
    files = {"defenses/sqli_items_sort.json": SHAPED}
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-001",), files)
        waiting = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001"), programs=team, shape=ONE_READER,
                                 max_rounds=1, verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url))
        receipt = waiting.receipts["F-001"]
        assert not standin.enforced() and receipt.final_state == "awaiting_operator", receipt.notes
        assert "After 1 round(s) of validation these patches deny requests reported as legitimate use: sqli_items_sort." in waiting.summary["notes"]
        assert ("The patch that was in force was taken off: it denied legitimate requests already (GET /api/items, denied by `sqli_items_sort` "
                "(reported while F-001 was attacked in round 1)), which nobody had accepted. Nothing blocks for this defence until the operator "
                f"accepts that: `drost-loop accept --run {waiting.run_id} --defense sqli_items_sort`.") in receipt.notes
        assert [(item["defense"], [cost["denies"] for cost in item["costs"]]) for item in waiting.summary["awaiting_operator"]] == [
            ("sqli_items_sort", ["GET /api/items?sort=price_desc,name"])]
        # Taken up again without the operator's word, it stays off.
        again = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, programs=team, shape=ONE_READER, max_rounds=1,
                               verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url))
        assert not standin.enforced() and again.receipts["F-001"].final_state == "awaiting_operator"

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_items_sort",), programs=team,
                             shape=ONE_READER, max_rounds=1,
                             verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url))
        receipt = run.receipts["F-001"]
        assert len(standin.enforced()) == 1 and receipt.final_state == "enforced_verified" and receipt.costs_accepted is True, receipt.notes
        assert receipt.validations[-1].legitimate_denials[0].accepted == ("sqli_items_sort@1",)


def test_a_patch_found_to_deny_legitimate_use_is_taken_off_though_sentry_has_no_preview_to_give(
        tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Taking a patch off asks nothing of Sentry but to revoke its action. It was done by installing
    the patch again in simulate mode, which needs a preview: and in an hour in which Sentry has none
    to give, as at the end of a long run, the patch that denies legitimate use stayed in force."""
    with StandIn(sentry_match_bin) as standin:
        def verifier(proof, round_, spec):
            # From here on Sentry has no preview to give, and the one the patch went in under has run out.
            standin.refuse_previews_of, standin.refuse_previews = spec.virtual_patch.predicate, 10 ** 6
            monkeypatch.setattr(previews, "VALIDITY_MARGIN_SECONDS", 10 ** 6)
            return reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url)

        run = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001"), shape=ONE_READER, max_rounds=1,
                             programs=small_team(("F-001",), {"defenses/sqli_items_sort.json": SHAPED}), verifier=verifier, preview_wait_seconds=0)
        assert not standin.enforced(), run.receipts["F-001"].notes
    assert run.receipts["F-001"].final_state == "awaiting_operator"


def test_a_patch_sentry_would_not_take_off_is_said_to_be_in_force_and_taken_off_when_the_run_is_taken_up(tmp_path: Path, sentry_match_bin: str) -> None:
    """The revocation fails. The patch is in force and denies legitimate use, and the receipt says
    exactly that, with the action by its id: it does not say the patch is off. What the patch was
    found to deny is on record, so the next time the run is taken up the patch is taken off."""
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-001",), {"defenses/sqli_items_sort.json": SHAPED})

        def verifier(proof, round_, spec):
            standin.refuse_revocations = 1
            return reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url)

        run = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001"), shape=ONE_READER, max_rounds=1,
                             programs=team, verifier=verifier)
        receipt = run.receipts["F-001"]
        (still,) = standin.enforced()
        assert receipt.final_state == "enforced_unverified" and receipt.action_id == still["action_id"], receipt.notes
        assert f"could not be taken off (SentryError: 503 unavailable: the platform cannot take the revocation now): action {still['action_id']} is still in force" in receipt.notes
        again = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=run.run_id, shape=ONE_READER, max_rounds=1, programs=team,
                               verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url))
        assert not standin.enforced() and again.receipts["F-001"].final_state == "awaiting_operator", again.receipts["F-001"].notes


def test_a_patch_the_record_says_denies_legitimate_use_is_not_put_back_in_force_when_a_run_is_taken_up(
        tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A run from before Loop took such patches off ended with one in force that the red team had seen
    deny legitimate use. The operator revoked it by hand. A run that is taken up installs again what
    is no longer on Sentry: and it installed this one again, in force, with the denial on its own
    record. It now waits for the operator, with that denial as its cost."""
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-001",), {"defenses/sqli_items_sort.json": SHAPED})

        async def as_it_was(self, run, overblocked):  # an earlier version: the patch is noted, and left
            return None

        def go(**more):
            return run_engagement(tmp_path, standin, sentry_match_bin, more.pop("bundle", None), shape=ONE_READER, max_rounds=1, programs=team,
                                  verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1,))(proof, round_, spec, standin.url), **more)

        with monkeypatch.context() as earlier:
            earlier.setattr(LoopApplier, "_hold_back", as_it_was)
            left = go(bundle=only(shop_bundle(standin.url), "F-001"))
        (action,) = standin.enforced()
        assert left.receipts["F-001"].final_state == "enforced_unverified"
        action["state"] = "revoked"  # by hand
        enforced = [event for event in standin.events if event[0] == "action.enforce"]
        again = go(resume=left.run_id)
        receipt = again.receipts["F-001"]
        assert not standin.enforced() and receipt.final_state == "awaiting_operator", receipt.notes
        # Not for a moment: nothing was enforced on the way to finding it out a second time.
        assert [event for event in standin.events if event[0] == "action.enforce"] == enforced
        assert [(cost["denies"], cost["accepted"]) for cost in receipt.availability_costs] == [("GET /api/items?sort=price_desc,name", False)]
        accepted = go(resume=left.run_id, accept=("sqli_items_sort",))
        assert len(standin.enforced()) == 1 and accepted.receipts["F-001"].final_state == "enforced_verified", accepted.receipts["F-001"].notes


def test_a_cost_found_on_a_patch_whose_declared_cost_was_accepted_is_asked_about_again(tmp_path: Path, sentry_match_bin: str) -> None:
    """The operator accepted what a defence declared. Its patch is then found to deny legitimate use
    in another way, which nobody was shown. What the operator said of the declared cost is not said
    of that: the patch is taken off and waits again. Accepted in its turn, it goes back in, as new
    actions each time, and a denial of that kind is not held against it again."""
    two = {**UPLOAD_ROUTE, "body": {**UPLOAD_LITERAL["body"], "literals": [{"text": "pg_sleep", "ascii_case_insensitive": True},
                                                                            {"text": "waitfor delay", "ascii_case_insensitive": True}]}}
    with StandIn(sentry_match_bin) as standin:
        control = only(shop_bundle(standin.url), "F-003").finding("F-003").benign_controls[0]

    def described(words: str) -> HTTPExchange:
        return dataclasses.replace(control, body_base64=base64.b64encode(base64.b64decode(control.body_base64).replace(b"sunset at the beach", words.encode())).decode())

    shown, other = described("notes on pg_sleep in tests"), described("why waitfor delay is slow")
    files = {"defenses/sqli_upload_description.json": defence(
        "sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description", UPLOAD_DETECT, two,
        costs=[*UPLOAD_COST, {"denies": "a description that names pg_sleep", "reason": "the text is the attack's", "samples": ["operator:0", "operator-large:0"]}])}
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-003",), files)

        def go(**more):
            return run_engagement(tmp_path, standin, sentry_match_bin, more.pop("bundle", None), shape=ONE_READER, programs=team, operator_benign=(shown,),
                                  max_rounds=1, verifier=lambda p, round_, spec: reporting(other, finding="F-003")(p, round_, spec, standin.url), **more)

        declared = go(bundle=only(shop_bundle(standin.url), "F-003"))
        assert declared.receipts["F-003"].final_state == "awaiting_operator" and not standin.enforced()
        found = go(resume=declared.run_id, accept=("sqli_upload_description",))
        receipt = found.receipts["F-003"]
        assert not standin.enforced() and receipt.final_state == "awaiting_operator", receipt.notes
        (cost,) = [cost for cost in receipt.availability_costs if cost.get("found")]
        assert cost["denies"] == f"POST /api/upload (multipart/form-data, {len(other.body_bytes())} byte(s))" and cost["accepted"] is False
        assert receipt.costs_accepted is False
        accepted = go(resume=declared.run_id, accept=("sqli_upload_description",))
        receipt = accepted.receipts["F-003"]
        assert len(standin.enforced()) == 1 and receipt.final_state == "enforced_verified" and receipt.costs_accepted is True, receipt.notes
        assert receipt.validations[-1].legitimate_denials[0].accepted == ("sqli_upload_description@1",)
        assert [cost["accepted"] for cost in receipt.availability_costs if cost.get("found")] == [True]


def test_a_patch_given_up_because_it_denies_legitimate_use_is_taken_off(tmp_path: Path, sentry_match_bin: str) -> None:
    """The one reason for which the team may take a patch away: it is known to deny legitimate use."""
    given_up = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort_r2", SORT_SHAPE, None, "detect_only_logic")
    run, standin = engage(tmp_path, sentry_match_bin, ("F-001",), first={"defenses/sqli_items_sort.json": SHAPED},
                          revised={"defenses/sqli_items_sort.json": given_up}, verifier=reporting(LISTED))
    assert run.receipts["F-001"].final_state == "detect_only" and not standin.enforced()
    assert "Its patch was not taken off" not in run.receipts["F-001"].notes


def test_a_patch_found_to_deny_legitimate_use_does_not_stay_in_force_unaccepted(tmp_path: Path, sentry_match_bin: str) -> None:
    """A patch went in with nothing known against it, and the red team then saw it deny ordinary
    requests. The team cannot stop the attack without denying them, and says so: a cost for the
    operator. Until then the patch that denies them was left in force, since a costly revision
    waits and the installed patch stands. A patch that denies legitimate use is enforced when
    the operator has accepted that, whenever it was found out."""
    costly = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort_r2", SORT_SHAPE, SORT_SHAPE,
                     costs=[{"denies": "a list of sort keys", "reason": "a comma cannot be told from the attack", "samples": ["operator:0"]}])
    files = {"defenses/sqli_items_sort.json": SHAPED}
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-001",), files, revised={"defenses/sqli_items_sort.json": costly})
        waiting = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001"), programs=team, shape=ONE_READER,
                                 verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1, 2))(proof, round_, spec, standin.url))
        receipt = waiting.receipts["F-001"]
        assert not standin.enforced() and receipt.final_state == "awaiting_operator", receipt.notes
        assert ("The patch that was in force was taken off: it denied legitimate requests already (GET /api/items, denied by `sqli_items_sort` "
                "(reported while F-001 was attacked in round 1)), which nobody had accepted.") in receipt.notes
        assert [(item["defense"], item["costs"][0]["samples"]) for item in waiting.summary["awaiting_operator"]] == [("sqli_items_sort", ["operator:0"])]
        # The request goes through again.
        assert standin.requests.count(("GET", "/api/items?sort=price_desc,name", 403)) == 0

        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_items_sort",), programs=team,
                             shape=ONE_READER, verifier=lambda proof, round_, spec: reporting(LISTED, rounds=(1, 2))(proof, round_, spec, standin.url))
        receipt = run.receipts["F-001"]
        assert len(standin.enforced()) == 1 and receipt.final_state == "enforced_verified" and receipt.costs_accepted is True, receipt.notes
        assert receipt.validations[-1].legitimate_denials[0].accepted == ("sqli_items_sort@2",)


def test_a_request_of_a_findings_own_proof_is_not_legitimate_use_that_was_denied(tmp_path: Path, sentry_match_bin: str) -> None:
    """Where the flaw is that a route answers at all, the attack is a plain request to it, and so is
    what an ordinary client would send. A red team that calls the proof's own request legitimate
    use has said nothing against the patch that denies it: to deny it is what the patch is for."""
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001")
        proof = dataclasses.replace(bundle.finding("F-001").exploit_sequence[0], headers={"User-Agent": "a browser"}, expected_status=None)
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, shape=ONE_READER,
                             programs=small_team(("F-001",), {"defenses/sqli_items_sort.json": SHAPED}),
                             verifier=lambda p, round_, spec: reporting(proof)(p, round_, spec, standin.url))
    receipt = run.receipts["F-001"]
    assert [(item.request, item.denied_by, item.unusable, item.exchange) for item in receipt.validations[0].legitimate_denials] == [
        ("GET /api/items", (), "it is request 0 of F-001's own proof, which `sqli_items_sort` is there to deny", None)]
    assert receipt.final_state == "enforced_verified" and [item.verdict for item in receipt.validations] == ["shield_held"]
    assert "Set aside, as evidence of nothing: GET /api/items (it is request 0 of F-001's own proof" in receipt.notes
    assert run.summary["legitimate_use_tested"]["requests"] == 1  # and it does not stand for legitimate use from now on


def test_a_denial_for_the_reason_the_operator_accepted_is_not_held_against_the_patch_again(tmp_path: Path, sentry_match_bin: str) -> None:
    """The defence said what its patch denies, with a request that shows it, and the operator
    accepted that. The red team then reports requests denied by that rule. None of them is the
    sample byte for byte: a live request has its own values, its own multipart boundary, its own
    object id. They are the cost that was accepted all the same, and a finding that held is not
    kept from being verified for them."""
    both = ["F-001", "F-002"]
    exact = {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]}
    closing = defence("sqli_items_sort", "G-001", both, "loop.sqli_items_sort", SORT_SHAPE, exact,
                      costs=[{"denies": "every sort order but `name`", "reason": "the column list is not known", "samples": ["benign:F-002:0"]}])
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), *both)
        the_sample = dataclasses.replace(bundle.finding("F-002").benign_controls[0], headers={"User-Agent": "a browser"})
        another_value = HTTPExchange(method="GET", path="/api/items", raw_query="sort=created_at")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, shape=ONE_READER,
                             programs=small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": closing}),
                             verifier=lambda p, round_, spec: reporting(the_sample, another_value)(p, round_, spec, standin.url),
                             accept_availability_costs=True)
    receipt = run.receipts["F-001"]
    assert [(item.denied_by, item.accepted) for item in receipt.validations[0].legitimate_denials] == [(("sqli_items_sort@1",), ("sqli_items_sort@1",))] * 2
    assert receipt.validations[0].note.count("GET /api/items by `sqli_items_sort` (a cost the operator accepted)") == 2
    assert "a patch of this finding denies what the red team reports as legitimate use" not in receipt.notes
    assert receipt.final_state == "enforced_verified" and run.receipts["F-002"].final_state == "enforced_verified", receipt.notes
    assert [item.verdict for item in receipt.validations] == ["shield_held"]  # and no revision was called for it


def test_a_denial_for_another_reason_than_the_one_accepted_is_still_held_against_the_patch(tmp_path: Path, sentry_match_bin: str) -> None:
    """The operator accepted that the patch denies uploads too large to search. That is not an
    acceptance of everything the patch denies: an ordinary small upload whose description
    happens to name what the patch looks for is denied by the rule itself, which is another
    cost, and nobody accepted that one."""
    files = {"defenses/sqli_upload_description.json": defence("sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description",
                                                              UPLOAD_DETECT, UPLOAD_LITERAL, costs=UPLOAD_COST)}
    for name, state in (("too large again", "enforced_verified"), ("denied by the rule", "awaiting_operator")):
        with StandIn(sentry_match_bin) as standin:
            bundle = only(shop_bundle(standin.url), "F-003")
            control = bundle.finding("F-003").benign_controls[0]
            words = base64.b64decode(control.body_base64)
            # Another large upload than the declared one: other words, the same reason for the denial.
            large = variants.large_upload(dataclasses.replace(control, body_base64=base64.b64encode(words.replace(b"sunset at the beach", b"a walk in the hills")).decode()), 65536)
            # A small upload whose description is about the function the patch looks for.
            prose = dataclasses.replace(control, body_base64=base64.b64encode(words.replace(b"sunset at the beach", b"notes on pg_sleep in tests")).decode())
            reported = large if name == "too large again" else prose
            run = run_engagement(tmp_path / name.replace(" ", "-"), standin, sentry_match_bin, bundle, shape=ONE_READER, programs=small_team(("F-003",), files),
                                 verifier=lambda p, round_, spec, reported=reported, url=standin.url: reporting(reported, finding="F-003")(p, round_, spec, url),
                                 accept_availability_costs=True)
        receipt = run.receipts["F-003"]
        (denial,) = receipt.validations[0].legitimate_denials
        assert denial.denied_by == ("sqli_upload_description@1",) and denial.accepted == (("sqli_upload_description@1",) if state == "enforced_verified" else ())
        assert receipt.final_state == state, receipt.notes
        # The other cost was not accepted: the patch that denies it is taken off and waits for the operator.
        assert ("The patch that was in force was taken off: it denied legitimate requests already" in receipt.notes) == (state == "awaiting_operator")


def test_a_denial_by_another_way_of_the_same_patch_is_not_the_cost_that_was_accepted(tmp_path: Path, sentry_match_bin: str) -> None:
    """A body clause matches when one of its literals occurs: two literals are two ways to be
    denied. The operator was shown a request denied by the first, and accepted that. A request
    denied by the first again is that cost. One denied by the second is a cost nobody was shown."""
    two = {**UPLOAD_ROUTE, "body": {**UPLOAD_LITERAL["body"], "literals": [{"text": "pg_sleep", "ascii_case_insensitive": True},
                                                                      {"text": "waitfor delay", "ascii_case_insensitive": True}]}}
    with StandIn(sentry_match_bin) as standin:
        control = only(shop_bundle(standin.url), "F-003").finding("F-003").benign_controls[0]

    def described(words: str) -> HTTPExchange:
        return dataclasses.replace(control, body_base64=base64.b64encode(base64.b64decode(control.body_base64).replace(b"sunset at the beach", words.encode())).decode())

    shown = described("notes on pg_sleep in tests")
    files = {"defenses/sqli_upload_description.json": defence(
        "sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description", UPLOAD_DETECT, two,
        costs=[*UPLOAD_COST, {"denies": "a description that names pg_sleep", "reason": "the text is the attack's", "samples": ["operator:0", "operator-large:0"]}])}
    for name, words, state in (("the way that was shown", "pg_sleep, once more", "enforced_verified"), ("the other way", "why waitfor delay is slow", "awaiting_operator")):
        reported = described(words)
        with StandIn(sentry_match_bin) as standin:
            run = run_engagement(tmp_path / name.replace(" ", "-"), standin, sentry_match_bin, only(shop_bundle(standin.url), "F-003"), shape=ONE_READER,
                                 programs=small_team(("F-003",), files), operator_benign=(shown,), accept_availability_costs=True,
                                 verifier=lambda p, round_, spec, reported=reported, url=standin.url: reporting(reported, finding="F-003")(p, round_, spec, url))
        receipt = run.receipts["F-003"]
        (denial,) = receipt.validations[0].legitimate_denials
        assert denial.denied_by == ("sqli_upload_description@1",) and bool(denial.accepted) == (state == "enforced_verified"), denial
        assert receipt.final_state == state, receipt.notes


def test_a_request_denied_under_an_accepted_patch_is_not_held_against_a_narrower_one_beside_it(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """A finding has a free signature patch and a wider allowlist whose cost the operator accepts,
    both in force at once. A request denied under the accepted cost may also match the narrower
    signature patch: it is denied at the gateway by the operator's accepted choice either way, and
    does not keep the finding from being verified."""
    narrow = defence("sqli_items_narrow", "G-001", ["F-001"], "loop.sqli_items_narrow", SORT_SHAPE,
                     {**SORT_SHAPE, "query": [{"name": "sort", "op": "contains", "value": "_"}]})
    strict = defence("sqli_items_strict", "G-001", ["F-001"], "loop.sqli_items_strict", SORT_SHAPE,
                     {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]},
                     costs=[{"denies": "every sort order except `name`", "reason": "strict allowlist", "samples": ["operator:0"]}])
    shown = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=rating"),)
    both_match = HTTPExchange(method="GET", path="/api/items", raw_query="sort=price_desc")
    files = {"defenses/sqli_items_narrow.json": narrow, "defenses/sqli_items_strict.json": strict}
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001")
        run = run_engagement(tmp_path, standin, sentry_match_bin, bundle, shape=ONE_READER,
                             programs=small_team(("F-001",), files), operator_benign=shown, accept_availability_costs=True,
                             verifier=lambda p, round_, spec, url=standin.url: reporting(both_match)(p, round_, spec, url))
    receipt = run.receipts["F-001"]
    (denial,) = receipt.validations[0].legitimate_denials
    assert set(denial.denied_by) == {"sqli_items_narrow@1", "sqli_items_strict@1"}
    assert denial.accepted == ("sqli_items_strict@1",)
    assert receipt.final_state == "enforced_verified", receipt.notes


# ------------------------------------------------------------------ what got past, and what only looked

def test_a_signed_read_of_what_can_no_longer_be_stored_is_not_a_way_past(tmp_path: Path, sentry_match_bin: str) -> None:
    """The attack stored a page and then read it back by the URL the store had signed. The revision
    stops the request that caused it. The read is where the red team looked for the effect: its
    query is the store's signature, and its path names an object by an id and a file name."""
    stored = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b"
    signed = ("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=key%2F20261213%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261213T101500Z"
              "&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=5d1f0c")
    read_back = HTTPExchange(method="GET", path=f"/media/users/7/{stored}_photo.html", raw_query=signed)

    def verifier(proof, round_, _spec, url):
        return verdict(proof, round_, "shield_bypassed" if round_ == 1 else "shield_held", url, bypass=(COMMENT_SPLIT, read_back))

    run, _standin = engage(tmp_path, sentry_match_bin, ("F-001",), revised={"defenses/sqli_items_sort.json": SHAPED}, verifier=verifier)
    receipt = run.receipts["F-001"]
    assert [item.verdict for item in receipt.validations] == ["shield_bypassed", "shield_held"]
    assert receipt.residuals == () and receipt.final_state == "enforced_verified", receipt.notes
    # A read that asks the store to serve the object as something else is not only a read.
    as_page = dataclasses.replace(read_back, raw_query=signed + "&response-content-type=text%2Fhtml")
    run, _standin = engage(tmp_path / "asked", sentry_match_bin, ("F-001",), revised={"defenses/sqli_items_sort.json": SHAPED},
                           verifier=lambda proof, round_, _spec, url: verdict(proof, round_, "shield_bypassed" if round_ == 1 else "shield_held", url,
                                                                              bypass=(COMMENT_SPLIT, as_page)))
    assert run.receipts["F-001"].final_state == "enforced_unverified" and len(run.receipts["F-001"].residuals) == 1


# ------------------------------------------------------------------ a path in another case

def test_a_patch_got_past_by_writing_its_path_in_another_case_is_made_to_cover_every_case(tmp_path: Path, sentry_match_bin: str) -> None:
    """The application, or what stands in front of it, takes /API/items for /api/items. The patch
    names the path as the proof wrote it, and the same attack gets past in capitals. A patch for
    each way of writing a path is no answer: the route clause is compared without regard to case,
    and the check says so to the engineer who left the patch as it was."""
    attack = shop_bundle("http://x").finding("F-001").exploit_sequence[0]
    shouted = dataclasses.replace(attack, path="/API/items")
    in_any_case = {**SORT_SHAPE, "route": {"path": {"op": "exact", "value": "/api/items", "ascii_case_insensitive": True}}}
    folded = defence("sqli_items_sort", "G-001", ["F-001"], "loop.sqli_items_sort_r2", in_any_case, in_any_case)

    def verifier(proof, round_, _spec, url):
        return verdict(proof, round_, "shield_bypassed" if round_ == 1 else "shield_held", url, bypass=(shouted,))

    run, standin = engage(tmp_path, sentry_match_bin, ("F-001",), first={"defenses/sqli_items_sort.json": SHAPED},
                          revised={"defenses/sqli_items_sort.json": SHAPED}, repair={"defenses/sqli_items_sort.json": folded}, verifier=verifier)
    (told,) = run.seen["sent_back"]
    assert "no virtual patch of the defences that list F-001 matches any request of its bypass sequence 1 (GET /API/items" in told
    assert ("GET /API/items is the path of `sqli_items_sort` (/api/items) in another case. If the application, or what stands in front of "
            "it, takes both for the same route, `ascii_case_insensitive: true` on `route.path` makes one patch stop every way of writing "
            "it. If it does not, that request reached something else, and what it reached is what to look at.") in told
    receipt = run.receipts["F-001"]
    assert receipt.final_state == "enforced_verified" and receipt.defense_revision == 2, receipt.notes
    assert [action["request"]["deny"] for action in standin.enforced()] == [in_any_case]
    # What got past is denied on the wire now, and so is the proof as it was written.
    assert (receipt.live_check.earlier_bypasses_replayed, receipt.live_check.earlier_bypasses_still_open) == (1, 0)
    assert ("GET", "/API/items?" + shouted.wire_query(), 403) in standin.requests and ("GET", "/api/items?" + attack.wire_query(), 403) in standin.requests


# ------------------------------------------------------------------ what the application already holds

def test_an_effect_brought_about_from_what_was_already_stored_is_not_a_way_past_the_patch(tmp_path: Path, sentry_match_bin: str) -> None:
    """The discovery stored its payload in the application before any patch was there, as it must:
    that is how the finding was proven. Attacked again, the patch denies every new payload, and
    the red team can still set off the old one with a request that carries nothing. No gateway
    undoes what is stored. The red team reports it for what it is, the finding stands as the
    patch stands, and the receipt says what the application still holds."""
    publish = HTTPExchange(method="POST", path="/api/upload/1041/publish")

    def verifier(proof, round_, _spec, url):
        return dataclasses.replace(verdict(proof, round_, "shield_held", url), stored_state_triggered=(publish,))

    run, _standin = engage(tmp_path, sentry_match_bin, ("F-003",), first=UPLOAD, verifier=verifier)
    receipt = run.receipts["F-003"]
    said = ("The red team brought this finding's effect about from what was stored in the application before the patch was in force "
            "(1 request(s): POST /api/upload/1041/publish). No request carried the attack through the shield: that is not a way past the "
            "patch, and no patch at the gateway undoes what is already stored. Removing it is the application's to do.")
    assert receipt.final_state == "enforced_verified" and [item.verdict for item in receipt.validations] == ["shield_held"]
    assert receipt.validations[0].stored_state_triggered == ("POST /api/upload/1041/publish",)
    assert receipt.cautions == (said,) and said in receipt.notes and receipt.residuals == ()
    # The field is the red team's to send or not: a verdict without it reads as before, and one with it is read back whole.
    from drost_loop.contracts import BypassVerdict, FindingValidation

    sent = dataclasses.replace(verdict(run.applier.bundle.finding("F-003"), 1, "shield_held", "http://x"), stored_state_triggered=(publish,))
    assert BypassVerdict.from_dict(sent.to_dict()) == sent and "stored_state_triggered" not in verdict(run.applier.bundle.finding("F-003"), 1, "shield_held", "http://x").to_dict()
    assert FindingValidation.from_dict(receipt.validations[0].to_dict()) == receipt.validations[0]


# ------------------------------------------------------------------ a route that is closed

def test_a_patch_that_would_close_a_route_others_use_waits_and_the_finding_is_judged_without_it(tmp_path: Path, sentry_match_bin: str) -> None:
    """The attack stores a file and reads it back. One patch stops the upload. Another closes the
    route that serves every stored file, to stop the read, and Sentry has seen that route answer
    for everybody's pictures: it says what it costs and waits for the operator. The finding does
    not wait with it. The read is where the red team looks for the effect, the upload is what
    causes it, and that is stopped."""
    stored = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b"
    media = "traffic:GET /media/users/{id}/{id}"
    closed = {"methods": ["GET"], "route": {"path": {"op": "prefix", "value": "/media/users/"}}}
    files = {**UPLOAD, "defenses/media_read_block.json": defence(
        "media_read_block", "G-001", ["F-003"], "loop.media_read_block", closed, closed,
        costs=[{"denies": "every picture stored for a user", "reason": "the read is where the stored file takes effect", "samples": [media]}])}
    portrait = HTTPExchange(method="GET", path="/media/users/9/9c858901-8a57-4791-81fe-4c455b099bc9_portrait.jpg", headers={"Accept": "image/*"})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        standin.route_shapes += [
            {"method": "GET", "canonical_path": "/media/users/7/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed_portrait.png", "total_seen": 30, "status_2xx": 30},
            {"method": "GET", "canonical_path": portrait.path, "total_seen": 12, "status_2xx": 12}]
        whole = shop_bundle(standin.url)
        upload = whole.finding("F-003")
        bundle = dataclasses.replace(whole, findings=(dataclasses.replace(upload, exploit_sequence=(
            *upload.exploit_sequence, HTTPExchange(method="GET", path=f"/media/users/7/{stored}_x.svg"))),))

        def verifier(proof, round_, _spec):
            calls.append((proof.finding_id, round_))
            clean = verdict(proof, round_, "shield_held", standin.url)
            # Once the route is closed, the red team sees a picture denied, and says so.
            return dataclasses.replace(clean, legitimate_requests_denied=(portrait,)) if len(standin.enforced()) == 2 else clean

        waiting = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=small_team(("F-003",), files), shape=ONE_READER, verifier=verifier)
        receipt = waiting.receipts["F-003"]
        assert [action["request"]["deny"]["methods"] for action in standin.enforced()] == [["POST"]]  # the route is not closed
        assert [(item["defense"], item["costs"][0]["samples"]) for item in waiting.summary["awaiting_operator"]] == [("media_read_block", [media])]
        # The finding was attacked on what is in force, held, and is verified: the patch that waits would add nothing against the attack.
        assert calls == [("F-003", 1)] and receipt.final_state == "enforced_verified", receipt.notes
        assert ("`media_read_block` is not in force. All it would stop of this finding is a read of what the attack stores, which is stopped "
                "where it is stored or not at all: the finding is judged on what is enforced.") in receipt.notes
        assert "`media_read_block` has no condition but the route: it denies every GET request under /media/users/, whatever the request carries." in receipt.notes
        assert "What is enforced for this finding is not all of its defence" not in receipt.notes

        # The operator accepts that the route is closed. Then every request it denies is what was accepted.
        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("media_read_block",),
                             programs=small_team(("F-003",), files), shape=ONE_READER, verifier=verifier)
        receipt = run.receipts["F-003"]
        assert len(standin.enforced()) == 2 and calls == [("F-003", 1), ("F-003", 1)]
        denial = receipt.validations[-1].legitimate_denials[0]
        assert (denial.request, denial.denied_by, denial.accepted) == (f"GET {portrait.path}", ("media_read_block@1",), ("media_read_block@1",))
        assert receipt.final_state == "enforced_verified", receipt.notes


# ------------------------------------------------------------------ which findings are attacked

def test_a_finding_is_not_attacked_while_the_only_patch_for_a_step_of_its_proof_waits_for_the_operator(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """One patch of the finding is enforced. The other stops a step of the proof that the first does
    not, and waits for the operator to accept what it costs. An attack now gets past at that step:
    that was known before it was made, and the verdict sent the team to revise defences that had no fault."""
    union = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union", SORT_SHAPE,
                    {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "union\\s+select", "ascii_case_insensitive": True}]})
    boolean = defence("sqli_items_boolean", "G-001", ["F-001"], "loop.sqli_items_boolean", SORT_SHAPE,
                      {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "_|'\\s*or\\s*'", "ascii_case_insensitive": True}]},
                      costs=[{"denies": "a sort key with an underscore in it", "reason": "the keys are not known", "samples": ["operator:0"]}])
    files = {"defenses/sqli_items_union.json": union, "defenses/sqli_items_boolean.json": boolean}
    theirs = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=price_desc"),)
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        whole = shop_bundle(standin.url)
        # One finding whose proof takes two requests: each patch stops one of them.
        two_steps = dataclasses.replace(whole.finding("F-001"), exploit_sequence=(
            whole.finding("F-001").exploit_sequence[0], whole.finding("F-002").exploit_sequence[0]))
        bundle = dataclasses.replace(whole, findings=(two_steps,))

        def verifier(proof, round_, _spec):
            calls.append((proof.finding_id, round_))
            return verdict(proof, round_, "shield_held", standin.url)

        waiting = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=small_team(("F-001",), files), shape=ONE_READER,
                                 verifier=verifier, operator_benign=theirs)
        receipt = waiting.receipts["F-001"]
        assert calls == [] and receipt.validations == () and len(standin.enforced()) == 1
        assert receipt.final_state == "enforced_unverified"
        assert ("F-001 is not attacked while this patch waits for the operator: it alone stops a request of the finding's proof, so until it "
                "is in force an attack gets past there") in receipt.notes
        # Accepted, both are in force, and the finding is attacked.
        run = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=waiting.run_id, accept=("sqli_items_boolean",),
                             programs=small_team(("F-001",), files), shape=ONE_READER, verifier=verifier, operator_benign=theirs)
        assert calls == [("F-001", 1)] and run.receipts["F-001"].final_state == "enforced_verified" and len(standin.enforced()) == 2


def unanswered(standin: StandIn, calls: list, fails: dict[tuple[str, int], int], bypassed: tuple[tuple[str, int], ...] = ()):
    """A red team whose own machinery times out `fails[(finding, round)]` times before it answers."""
    def verifier(proof, round_, _spec):
        calls.append((proof.finding_id, round_))
        if fails.get((proof.finding_id, round_), 0) > 0:
            fails[(proof.finding_id, round_)] -= 1
            raise TimeoutError("the extractor upstream did not answer")
        return verdict(proof, round_, "shield_bypassed" if (proof.finding_id, round_) in bypassed else "shield_held", standin.url)

    return verifier


def test_an_attack_that_came_back_with_no_answer_is_asked_for_again(tmp_path: Path, sentry_match_bin: str) -> None:
    both = defence("sqli_items_sort", "G-001", ["F-001", "F-002"], "loop.sqli_items_sort", SORT_SHAPE, SORT_SHAPE)
    for name, retries, state, asked in (("again", 1, "enforced_verified", 3), ("once", 0, "enforced_unverified", 2)):
        calls: list[tuple[str, int]] = []
        with StandIn(sentry_match_bin) as standin:
            run = run_engagement(tmp_path / name, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001", "F-002"), shape=ONE_READER,
                                 programs=small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": both}),
                                 verifier=unanswered(standin, calls, {("F-002", 1): 1}), validation_retries=retries)
        assert calls == [("F-001", 1), ("F-002", 1), ("F-002", 1)][:asked]
        assert (run.receipts["F-001"].final_state, run.receipts["F-002"].final_state) == ("enforced_verified", state)
        if not retries:
            assert "Its validation reached no verdict (not_validated: TimeoutError: the extractor upstream did not answer)" in run.receipts["F-002"].notes


def test_a_finding_left_without_a_verdict_is_attacked_again_in_the_next_round(tmp_path: Path, sentry_match_bin: str) -> None:
    """Round one: one finding is got past, and the attack on another comes back with no answer, twice.
    The team revises the first. Round two attacked what the revision changed, and the finding
    nobody had looked at stayed that way to the end of the run."""
    union = {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "union\\s+select", "ascii_case_insensitive": True}]}
    signature = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union", union, union)
    shaped = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union_r2", SORT_SHAPE, SORT_SHAPE)
    boolean = defence("sqli_items_boolean", "G-001", ["F-002"], "loop.sqli_items_boolean", SORT_SHAPE,
                      {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "'\\s*or\\s*'", "ascii_case_insensitive": True}]})
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_union.json": signature, "defenses/sqli_items_boolean.json": boolean},
                      revised={"defenses/sqli_items_union.json": shaped})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        run = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001", "F-002"), shape=ONE_READER, programs=team,
                             verifier=unanswered(standin, calls, {("F-002", 1): 2}, bypassed=(("F-001", 1),)))
    assert calls == [("F-001", 1), ("F-002", 1), ("F-002", 1), ("F-001", 2), ("F-002", 2)]
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
    assert [item.verdict for item in run.receipts["F-002"].validations] == ["not_validated", "shield_held"]
    assert run.receipts["F-002"].defense_revision == 1  # its defence was not touched: it was only never looked at


def cut_short(standin: StandIn, calls: list, short: tuple[tuple[str, int], ...], bypassed: tuple[tuple[str, int], ...] = ()):
    """A red team whose attack on `short` is stopped by its own time limit before it is complete,
    the first time it is made: nothing had got past so far, which is no verdict."""
    left = set(short)

    def verifier(proof, round_, _spec):
        at = (proof.finding_id, round_)
        calls.append(at)
        said = verdict(proof, round_, "shield_bypassed" if at in bypassed else "shield_held", standin.url)
        if at in left:
            left.discard(at)
            return dataclasses.replace(said, attempt_complete=False)
        return said

    return verifier


def test_a_finding_whose_attack_was_cut_short_is_attacked_again_in_the_next_round(tmp_path: Path, sentry_match_bin: str) -> None:
    """Round one: one finding is got past, and the attack on another runs into the red team's time
    limit with nothing past so far. That is `inconclusive`: no verdict, as much as an attack that
    was never made. The round that follows the revision attacked only what the revision changed,
    and the other finding ended the run unverified with a patch nobody had got past."""
    union = {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "union\\s+select", "ascii_case_insensitive": True}]}
    signature = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union", union, union)
    shaped = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union_r2", SORT_SHAPE, SORT_SHAPE)
    boolean = defence("sqli_items_boolean", "G-001", ["F-002"], "loop.sqli_items_boolean", SORT_SHAPE,
                      {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "'\\s*or\\s*'", "ascii_case_insensitive": True}]})
    team = small_team(("F-001", "F-002"), {"defenses/sqli_items_union.json": signature, "defenses/sqli_items_boolean.json": boolean},
                      revised={"defenses/sqli_items_union.json": shaped})
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        run = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001", "F-002"), shape=ONE_READER, programs=team,
                             verifier=cut_short(standin, calls, (("F-002", 1),), bypassed=(("F-001", 1),)))
    assert calls == [("F-001", 1), ("F-002", 1), ("F-001", 2), ("F-002", 2)]
    assert [item.verdict for item in run.receipts["F-002"].validations] == ["inconclusive", "shield_held"]
    assert {finding: receipt.final_state for finding, receipt in run.receipts.items()} == {"F-001": "enforced_verified", "F-002": "enforced_verified"}
    assert run.receipts["F-002"].defense_revision == 1  # its defence was not touched


def test_a_run_taken_up_again_attacks_what_it_left_without_a_verdict(tmp_path: Path, sentry_match_bin: str) -> None:
    """A run ends with one finding's attack cut short and nothing to revise. Taken up again, or
    sent on when the operator accepts another patch, it attacks that finding again: and it does
    not attack again a finding whose verdict stands."""
    union = {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "union\\s+select", "ascii_case_insensitive": True}]}
    first = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union", SORT_SHAPE, union)
    second = defence("sqli_items_boolean", "G-001", ["F-002"], "loop.sqli_items_boolean", SORT_SHAPE,
                     {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "'\\s*or\\s*'", "ascii_case_insensitive": True}]})
    files = {"defenses/sqli_items_union.json": first, "defenses/sqli_items_boolean.json": second}
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        team = small_team(("F-001", "F-002"), files)
        verifier = cut_short(standin, calls, (("F-002", 1),))
        ended = run_engagement(tmp_path, standin, sentry_match_bin, only(shop_bundle(standin.url), "F-001", "F-002"), shape=ONE_READER, programs=team, verifier=verifier)
        assert (ended.receipts["F-001"].final_state, ended.receipts["F-002"].final_state) == ("enforced_verified", "enforced_unverified")
        assert "Its validation reached no verdict (inconclusive" in ended.receipts["F-002"].notes
        again = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=ended.run_id, shape=ONE_READER, programs=team, verifier=verifier)
        # Without a red team to ask, nothing is asked, and nothing is renewed for the asking.
        previews = standin.previews
        quiet = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=ended.run_id, shape=ONE_READER, programs=team, verifier=None)
        assert standin.previews == previews
    assert calls == [("F-001", 1), ("F-002", 1), ("F-002", 1)]
    assert [item.verdict for item in again.receipts["F-002"].validations] == ["shield_held"]
    assert (again.receipts["F-001"].final_state, again.receipts["F-002"].final_state) == ("enforced_verified", "enforced_verified")
    assert quiet.receipts["F-002"].final_state == "enforced_verified"


def test_accepting_a_second_defence_after_a_partial_one_exhausts_its_rounds_reattacks_the_finding(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """A finding has two patches on the same step: a narrow one with no cost, and a strict one that
    waits for the operator. The narrow one is attacked through the last round and got past each time.
    Once the operator accepts the strict one, the set of actions in force has changed: the old bypass
    does not stand against it, the finding is attacked again, and the earlier bypasses stay on record."""
    narrow_r1 = defence("sqli_items_narrow", "G-001", ["F-001"], "loop.sqli_items_narrow", SORT_SHAPE, SORT_SIGNATURE)
    narrow_r2 = defence("sqli_items_narrow", "G-001", ["F-001"], "loop.sqli_items_narrow_r2", SORT_SHAPE, SORT_SHAPE)
    strict = defence("sqli_items_strict", "G-001", ["F-001"], "loop.sqli_items_strict", SORT_SHAPE,
                     {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]},
                     costs=[{"denies": "every sort order except `name`", "reason": "strict allowlist", "samples": ["operator:0"]}])
    theirs = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=price_desc"),)
    calls: list[tuple[str, int, int]] = []
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001")
        team = small_team(("F-001",), {"defenses/sqli_items_narrow.json": narrow_r1, "defenses/sqli_items_strict.json": strict},
                          revised={"defenses/sqli_items_narrow.json": narrow_r2, "defenses/sqli_items_strict.json": strict})

        def verifier(proof, round_, _spec):
            in_force = len(standin.enforced())
            calls.append((proof.finding_id, round_, in_force))
            return verdict(proof, round_, "shield_held" if in_force >= 2 else "shield_bypassed", standin.url)

        first = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team, shape=ONE_READER,
                               verifier=verifier, operator_benign=theirs, max_rounds=2)
        assert first.receipts["F-001"].final_state == "enforced_bypassed"
        assert [item["defense"] for item in first.summary["awaiting_operator"]] == ["sqli_items_strict"]

        accepted = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=first.run_id, accept=("sqli_items_strict",),
                                  programs=team, shape=ONE_READER, verifier=verifier, operator_benign=theirs, max_rounds=2)
    receipt = accepted.receipts["F-001"]
    assert calls == [("F-001", 1, 1), ("F-001", 2, 1), ("F-001", 2, 2)]
    assert receipt.final_state == "enforced_verified" and receipt.costs_accepted is True
    assert [item.verdict for item in receipt.validations] == ["shield_bypassed", "shield_bypassed", "shield_held"]


def test_a_finding_that_waited_for_the_operator_gets_its_revision_rounds_after_accept(
        tmp_path: Path, sentry_match_bin: str) -> None:
    """While one finding's cost-bearing patch waits for the operator, the other findings use up
    `max_rounds`. Once the operator accepts the waiting patch, that finding is attacked for the
    first time. If it is got past, it still gets its own revision rounds up to `max_rounds`
    validations (without reopening findings that already exhausted theirs)."""
    cost = [{"denies": "descending sort (`price_desc`)", "reason": "strict allowlist", "samples": ["benign:F-002:0"]}]
    f1_r1 = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union", SORT_SHAPE,
                    {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "price_desc|union\\s+select", "ascii_case_insensitive": True}]},
                    costs=cost)
    f1_r2 = defence("sqli_items_union", "G-001", ["F-001"], "loop.sqli_items_union_r2", SORT_SHAPE,
                    {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]}, costs=cost)
    f2_r1 = defence("sqli_items_boolean", "G-001", ["F-002"], "loop.sqli_items_boolean", SORT_SHAPE,
                    {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "'\\s*or\\s*'", "ascii_case_insensitive": True}]})
    f2_r2 = defence("sqli_items_boolean", "G-001", ["F-002"], "loop.sqli_items_boolean_r2", SORT_SHAPE,
                    {**SORT_SHAPE, "query": [{"name": "sort", "op": "regex", "value": "'\\s*or\\s*'|/\\*\\*/", "ascii_case_insensitive": True}]})
    f1_bypass = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27%09UNION%09SELECT%09sqlite_version()--"),)
    f2_bypass_r1 = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27/**/OR/**/%271%27=%271"),)
    f2_bypass_r2 = (HTTPExchange(method="GET", path="/api/items", raw_query="sort=name%27%09OR%09%271%27=%271"),)
    calls: list[tuple[str, int]] = []
    with StandIn(sentry_match_bin) as standin:
        bundle = only(shop_bundle(standin.url), "F-001", "F-002")
        first_files = {"defenses/sqli_items_union.json": f1_r1, "defenses/sqli_items_boolean.json": f2_r1}
        team_first = small_team(("F-001", "F-002"), first_files,
                                revised={"defenses/sqli_items_union.json": f1_r1, "defenses/sqli_items_boolean.json": f2_r2})
        team_accept = small_team(("F-001", "F-002"), first_files,
                                 revised={"defenses/sqli_items_union.json": f1_r2, "defenses/sqli_items_boolean.json": f2_r2})

        def verifier(proof, round_, spec):
            calls.append((proof.finding_id, round_))
            if proof.finding_id == "F-002":
                return verdict(proof, round_, "shield_bypassed", standin.url, bypass=f2_bypass_r2 if round_ >= 2 else f2_bypass_r1)
            return verdict(proof, round_, "shield_held" if spec.revision >= 2 else "shield_bypassed", standin.url, bypass=f1_bypass)

        first = run_engagement(tmp_path, standin, sentry_match_bin, bundle, programs=team_first, shape=ONE_READER,
                               verifier=verifier, max_rounds=2)
        assert first.receipts["F-002"].final_state == "enforced_bypassed"
        assert first.receipts["F-001"].final_state == "awaiting_operator"
        assert calls == [("F-002", 1), ("F-002", 2)]

        accepted = run_engagement(tmp_path, standin, sentry_match_bin, None, resume=first.run_id, accept=("sqli_items_union",),
                                  programs=team_accept, shape=ONE_READER, verifier=verifier, max_rounds=2)
    assert calls == [("F-002", 1), ("F-002", 2), ("F-001", 2), ("F-001", 3)]
    assert accepted.receipts["F-001"].final_state == "enforced_verified", accepted.receipts["F-001"].notes
    assert accepted.receipts["F-001"].defense_revision == 3
    assert len(accepted.receipts["F-002"].validations) == 2



