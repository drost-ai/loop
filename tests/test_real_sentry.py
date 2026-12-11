"""The whole loop against a real Sentry: its platform and a hit_only gateway, started from a
Sentry checkout, with no stand-in between Loop and either.

The other end-to-end tests run against a stand-in for Sentry's API, which answers the way this
repository believes Sentry answers. This one is what keeps that belief true: the fields Loop
reads from an action, the way the gateway marks a request it denied, what a renewal does to the
action it renews, what an impact preview says in hit_only mode, and that a patch for a binary
upload denies the upload's exact bytes on the wire.

It needs Go and a Sentry checkout beside this repository (or at `SENTRY_REPO`) that has the
harness `internal/gateway/loop_harness_test.go`. Without them it is skipped.
"""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from drost_loop import variants
from drost_loop.contracts import BypassVerdict, ExploitProof
from drost_loop.http_probe import replay_exchange
from drost_loop.sentry_client import SentryClient

from .helpers import shop_bundle
from .test_engagement import COMMENT_SPLIT, SORT_SHAPE, run_engagement

ROOT = Path(__file__).resolve().parents[1]
ACTIVE = {"authorized", "dispatched", "applied", "verified"}


@pytest.fixture
def real_sentry(tmp_path: Path):
    repo = Path(os.environ.get("SENTRY_REPO") or ROOT.parent / "sentry")
    if not (repo / "internal" / "gateway" / "loop_harness_test.go").is_file() or not shutil.which("go"):
        pytest.skip("a real Sentry needs Go and a Sentry checkout with internal/gateway/loop_harness_test.go (beside this repository, or at SENTRY_REPO)")
    where = tmp_path / "harness.json"
    log = (tmp_path / "harness.log").open("w+")
    harness = subprocess.Popen(
        ["go", "test", "./internal/gateway/", "-run", "^TestDrostLoopHarness$", "-count=1", "-timeout", "15m"], cwd=repo,
        env={**os.environ, "DROST_LOOP_HARNESS_FILE": str(where), "DROST_LOOP_HARNESS_WAIT": "10m"}, stdout=log, stderr=subprocess.STDOUT)

    def said() -> str:
        log.seek(0)
        return log.read()[-4000:]

    try:
        deadline = time.monotonic() + 600  # the first run compiles Sentry
        while not where.exists():
            if harness.poll() is not None:
                pytest.fail(f"the Sentry harness ended before it was up:\n{said()}")
            if time.monotonic() > deadline:
                pytest.fail(f"the Sentry harness did not come up:\n{said()}")
            time.sleep(0.2)
        live = json.loads(where.read_text())
        yield SimpleNamespace(url=live["platform_url"], **live)
    finally:
        Path(f"{where}.done").touch()
        try:
            code = harness.wait(timeout=120)
        except subprocess.TimeoutExpired:
            harness.kill()
            code = -1
    assert code == 0, f"the Sentry harness failed:\n{said()}"


def test_the_whole_loop_against_a_real_platform_and_gateway(tmp_path: Path, sentry_match_bin: str, real_sentry, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    target = real_sentry.target
    bundle = shop_bundle(real_sentry.gateway_url)
    bundle = dataclasses.replace(bundle, target_id=target, findings=tuple(dataclasses.replace(proof, target_id=target) for proof in bundle.findings))
    on_the_wire: dict[int, tuple[int, bool]] = {}

    def verifier(proof: ExploitProof, round_: int, _spec) -> BypassVerdict:
        """Drost Adversarial, scripted: it gets past the first sort patch with SQL comments, and past nothing else."""
        bypassed = proof.finding_id == "F-001" and round_ == 1
        if proof.finding_id == "F-001":  # what the real gateway does with the comment-split request, at this moment
            outcome = replay_exchange(real_sentry.gateway_url, COMMENT_SPLIT)
            on_the_wire[round_] = (outcome.status, outcome.blocked_by_sentry)
        return BypassVerdict(
            finding_id=proof.finding_id, round=round_, engagement_id="eng-validate", attempt_id=f"attempt-{round_}", target_id=target,
            base_url=real_sentry.gateway_url, evaluated_at="2026-12-10T19:00:00Z", verdict="shield_bypassed" if bypassed else "shield_held",
            variants_tested_count=9, blocked_examples=(), winning_bypass_sequence=(COMMENT_SPLIT,) if bypassed else (),
            bypass_technique_summary="SQL comments in place of spaces." if bypassed else "Every variant was denied.")

    run = run_engagement(tmp_path, real_sentry, sentry_match_bin, bundle, verifier=verifier, grant_id=real_sentry.grant_id,
                         grant_revision=real_sentry.grant_revision, policy_sync_wait_seconds=0.5, incident_wait_seconds=10.0,
                         action_apply_wait_seconds=30.0)
    assert run.summary["stopped_early"] == "" and run.summary["notes"] == []

    sentry = SentryClient(real_sentry.url, real_sentry.token)

    # ------------------------------------------------ how each finding stands, on what the real gateway did
    receipts = run.receipts
    assert {finding: receipt.final_state for finding, receipt in receipts.items()} == {
        "F-001": "enforced_verified", "F-002": "enforced_verified", "F-003": "enforced_verified", "F-004": "detect_only"}, \
        {finding: receipt.notes for finding, receipt in receipts.items()}
    for finding in ("F-001", "F-002", "F-003"):
        receipt = receipts[finding]
        # Its own exploit was denied by its own policy, and no legitimate request of the bundle was.
        assert receipt.live_check.exploit_replays == receipt.live_check.exploit_replays_blocked == 1, receipt.notes
        assert receipt.live_check.exploit_replays_blocked_elsewhere == receipt.live_check.exploit_replay_errors == 0
        assert receipt.live_check.benign_controls == receipt.live_check.benign_controls_passed == 4
        assert receipt.notes == "" and receipt.action_mode == "enforce"
        assert receipt.sentry_verification == "verified" and receipt.action_state == "verified"  # Sentry's own probes agree
        # Sentry says when the patch ends, and the verdict is on the very action that is in force.
        assert receipt.expires_at.startswith("20") and receipt.validations[-1].action_ids == (receipt.action_id,)
        # A hit_only gateway's records are not a traffic baseline: Sentry says so, and the grant allows acting without one.
        assert receipt.impact_preview_state == "insufficient"
    # The upload's patch names the description as a field: the real gateway took the multipart body with its binary part
    # apart, denied the attack and let the legitimate upload through. It costs legitimate use nothing, and declares nothing.
    assert receipts["F-003"].offline_check.exploit_exchanges_matched == 1 and receipts["F-003"].availability_costs == ()
    upload_patch = next(action for action in sentry.list_actions(target) if action["action_id"] == receipts["F-003"].action_id)
    assert upload_patch["request"]["deny"]["body"]["multipart"][0]["name"] == "description" and upload_patch["request"]["deny"]["body"]["form"]
    # What Loop's check said of two requests the bundle did not carry, the real gateway does. The legitimate upload
    # grown to twice the inspection limit reaches the application; the attack behind a file as large is denied by
    # the upload's own policy, which found the field as the body arrived.
    upload = bundle.finding("F-003")
    large = replay_exchange(real_sentry.gateway_url, variants.large_upload(upload.benign_controls[0], 65536))
    assert large.answered and large.status == 200 and not large.blocked_by_sentry, large
    padded = replay_exchange(real_sentry.gateway_url, variants.payload_behind_file(upload.exploit_sequence[0], 65536))
    assert padded.status == 403 and padded.blocked_by_sentry and padded.denied_by_policy == upload_patch["policy_id"], padded
    # The request that got past the first sort patch reached the application, and is denied by the revision.
    assert on_the_wire == {1: (200, False), 2: (403, True)}
    assert [item.verdict for item in receipts["F-001"].validations] == ["shield_bypassed", "shield_held"]
    assert receipts["F-004"].action_id == "" and receipts["F-004"].incident_id.startswith("in_")

    # ------------------------------------------------ what stands on Sentry, as Sentry itself says
    actions = {action["action_id"]: action for action in sentry.list_actions(target)}
    in_force = [action for action in actions.values() if action["state"] in ACTIVE]
    assert sorted(action["action_id"] for action in in_force) == sorted({receipts["F-001"].action_id, receipts["F-003"].action_id})
    assert all(action["mode"] == "enforce" for action in in_force)
    revised = actions[receipts["F-001"].action_id]
    first = actions[revised["request"]["renews"]]
    simulated = actions[first["request"]["renews"]]
    # Promotion and replacement were renewals: one policy, three revisions, each action superseded by the next.
    assert (simulated["mode"], first["mode"], revised["mode"]) == ("simulate", "enforce", "enforce")
    assert simulated["policy_id"] == first["policy_id"] == revised["policy_id"]
    assert (simulated["policy_revision"], first["policy_revision"], revised["policy_revision"]) == (1, 2, 3)
    assert (simulated["state"], simulated["superseded_by"]) == ("superseded", first["action_id"])
    assert (first["state"], first["superseded_by"]) == ("superseded", revised["action_id"])
    assert revised["request"]["deny"] == SORT_SHAPE and revised["request"]["citations"]["external_finding_id"] == "F-001"
    assert run.summary["defenses"][0]["policy_id"] == revised["policy_id"] and run.summary["defenses"][0]["policy_revision"] == 3
    rules = {rule["rule_name"]: rule for rule in sentry.list_detection_rules(target, status="active")}
    assert set(rules) == {"loop.sqli_items_sort_r2", "loop.sqli_upload_description", "loop.idor_invoices"}
    assert rules["loop.sqli_items_sort_r2"]["external_finding_id"] == "F-001"
    assert "[defence sqli_items_sort covers: F-001, F-002]" in rules["loop.sqli_items_sort_r2"]["reason"]
    # The grounding the team was given came from this Sentry.
    limits = json.loads((run.case / "project" / "grounding" / "limits.json").read_text())
    assert limits["max_predicate_conditions"] == 8 and limits["max_body_inspect_bytes"] == 65536
