"""`drost-loop run`, from a configuration file to the receipts it prints."""
from __future__ import annotations

import asyncio
import contextlib
import json
import tempfile
import threading
from pathlib import Path

import pytest

from drost_loop import cli
from drost_loop.matcher import MatcherUnavailable
from drost_loop.synthesizer import SynthesizerEngine
from drost_loop.workbench import serve as serve_workbench

from .helpers import GRANT_ID, StandIn, shop_bundle
from .test_engagement import SORT_SHAPE, UPLOAD_COST, UPLOAD_DETECT, UPLOAD_LITERAL, defence
from .test_engagement_outcomes import SIGNATURE, only, small_team

ROOT = Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def workbench(cases: Path):
    """The workbench server, as the `workbench` container runs it: here in a thread of its own."""
    socket_path = Path(tempfile.mkdtemp(prefix="dlwb-")) / "wb.sock"
    started, loop, stop = threading.Event(), asyncio.new_event_loop(), None

    def run() -> None:
        nonlocal stop
        asyncio.set_event_loop(loop)
        stop, ready = asyncio.Event(), asyncio.Event()
        task = loop.create_task(serve_workbench(socket_path, cases, ready=ready, stop=stop))
        loop.run_until_complete(ready.wait())
        started.set()
        loop.run_until_complete(task)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert started.wait(10)
    try:
        yield socket_path
    finally:
        loop.call_soon_threadsafe(stop.set)
        thread.join(10)


def configuration(tmp_path: Path, standin: StandIn, sentry_match_bin: str, socket_path: Path | str, **changes) -> Path:
    """The example configuration, pointed at this test's Sentry, workbench and folders."""
    cfg = json.loads((ROOT / "examples" / "loop-config.example.json").read_text())
    token = tmp_path / "synthesizer.token"
    token.write_text("test-token\n")
    token.chmod(0o600)
    for key in [key for key in cfg if key.startswith(("adversarial_", "customer_"))]:
        del cfg[key]  # no validation controller in this run
    cfg.update({"target_id": "shop-demo", "target_url": standin.url, "gateway_url": standin.url, "sentry_url": standin.url,
                "sentry_token_file": str(token), "providers_yaml": str(ROOT / "providers.yaml"), "state_dir": str(tmp_path / "state"),
                "cases_dir": str(tmp_path / "cases"), "workbench_socket": str(socket_path), "sentry_match_bin": sentry_match_bin,
                "team_readers": 1, "team_max_engineers": 2, "team_engineer_calls": 20, "team_engineer_warn": 16, **changes})
    path = tmp_path / "loop-config.json"
    path.write_text(json.dumps(cfg))
    return path


def test_run_takes_a_bundle_from_a_file_to_printed_receipts(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    programs: dict = {}
    made = small_team(("F-001",), {"defenses/sqli_items_sort.json": SIGNATURE})

    class Scripted(SynthesizerEngine):
        """The engine the command builds, with a scripted model in place of the provider."""

        def __init__(self, settings, sentry, matcher) -> None:
            super().__init__(settings, sentry, matcher, provider_override=lambda name: {"send": programs.setdefault(name, made(name, {})).send})
            seen.update(settings=settings, matcher=matcher)

    seen: dict = {}
    monkeypatch.setattr(cli, "SynthesizerEngine", Scripted)
    with StandIn(sentry_match_bin) as standin, workbench(tmp_path / "cases") as socket_path:
        bundle = tmp_path / "findings-bundle.json"
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-001").to_dict()))
        config = configuration(tmp_path, standin, sentry_match_bin, socket_path, allow_local_workbench_for_tests=True)
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 0
        printed = json.loads(capsys.readouterr().out)
        # No validation controller is configured: the patch is enforced, and nothing attacked it again.
        assert printed["states"] == {"F-001": "enforced_unverified"} and printed["engagement_id"] == "eng_shop_demo_0001"
        receipt = printed["receipts"][0]
        assert receipt["validations"][0]["verdict"] == "not_validated" and receipt["receipt_digest"]
        assert receipt["live_check"]["exploit_replays_blocked"] == 1 and receipt["action_mode"] == "enforce"
        assert len(standin.enforced()) == 1 and standin.rules[0]["external_finding_id"] == "F-001"
    # The grant was found on Sentry, the team was sized from the file, and nothing in a file can move the workbench in here.
    settings = seen["settings"]
    assert (settings.shape.readers, settings.shape.max_engineers, settings.shape.engineer_calls) == (1, 2, 20)
    assert settings.local_workbench is False and settings.workbench_socket == socket_path.resolve()
    assert standin.actions[0]["request"]["grant_id"] == GRANT_ID and seen["matcher"].max_inspect_bytes == 65536
    written = sorted(path.name for path in (tmp_path / "state" / "receipts").iterdir())
    assert len(written) == 2 and written[0].startswith("F-001-lr_") and written[1].startswith("engagement-lr_")


def scripted(monkeypatch: pytest.MonkeyPatch, made) -> dict:
    """Put a scripted model in the place of the provider, in the engine the command builds."""
    programs: dict = {}
    seen: dict = {}

    class Scripted(SynthesizerEngine):
        def __init__(self, settings, sentry, matcher) -> None:
            super().__init__(settings, sentry, matcher, provider_override=lambda name: {"send": programs.setdefault(name, made(name, {})).send})
            seen.update(settings=settings, matcher=matcher, programs=programs)

    monkeypatch.setattr(cli, "SynthesizerEngine", Scripted)
    return seen


def test_what_the_operator_supplies_reaches_the_team_and_the_check(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    scripted(monkeypatch, small_team(("F-001",), {"defenses/sqli_items_sort.json": SIGNATURE}))
    (tmp_path / "notes.md").write_text("Items are sorted by a column name. Uploads are photos of up to 8 MB.\n")
    (tmp_path / "benign.jsonl").write_text(json.dumps({"method": "GET", "path": "/api/items", "raw_query": "sort=created_at"}) + "\n\n")
    (tmp_path / "openapi.json").write_text(json.dumps({"openapi": "3.1.0", "paths": {"/api/items": {"get": {}}, "/api/products": {"get": {}}}}))
    with StandIn(sentry_match_bin) as standin, workbench(tmp_path / "cases") as socket_path:
        bundle = tmp_path / "findings-bundle.json"
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-001").to_dict()))
        config = configuration(tmp_path, standin, sentry_match_bin, socket_path, operator_notes_file=str(tmp_path / "notes.md"),
                               benign_samples_file=str(tmp_path / "benign.jsonl"), api_schema_file=str(tmp_path / "openapi.json"))
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 0
        printed = json.loads(capsys.readouterr().out)
        # A file that is not what it should be stops the run before anything is asked of a model.
        (tmp_path / "benign.jsonl").write_text('{"method": "get", "route": "/api/items"}\n')
        with pytest.raises(RuntimeError, match="benign_samples_file line 1 is not a usable request"):
            cli.main(["run", "--config", str(config), "--findings-json", str(bundle)])
    project = next((tmp_path / "cases").iterdir()) / "project"
    assert "Uploads are photos of up to 8 MB" in (project / "operator" / "notes.md").read_text()
    assert json.loads((project / "grounding" / "api_schema.json").read_text())["paths"].keys() == {"/api/items", "/api/products"}
    supplied = [json.loads(line) for line in (project / "legitimate" / "requests.jsonl").read_text().splitlines()]
    assert [(sample["label"], sample["raw_query"], sample["expect_match"]) for sample in supplied] == [("operator:0", "sort=created_at", False)]
    assert "`project/operator/notes.md`, where present" in (project / "task.md").read_text()
    # The operator's request stood for legitimate use beside the bundle's own control.
    assert printed["receipts"][0]["legitimate_requests_tested"] == 2 and printed["loop_run_id"].startswith("lr_")


def test_accept_enforces_a_patch_that_waited_and_renew_extends_it(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    costly = defence("sqli_upload_description", "G-001", ["F-003"], "loop.sqli_upload_description", UPLOAD_DETECT, UPLOAD_LITERAL, costs=UPLOAD_COST)
    scripted(monkeypatch, small_team(("F-003",), {"defenses/sqli_upload_description.json": costly}))
    with StandIn(sentry_match_bin) as standin, workbench(tmp_path / "cases") as socket_path:
        bundle = tmp_path / "findings-bundle.json"
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-003").to_dict()))
        config = configuration(tmp_path, standin, sentry_match_bin, socket_path)
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 0
        first = json.loads(capsys.readouterr().out)
        run_id = first["loop_run_id"]
        # The run says what is the operator's to decide, by the command that decides it.
        assert first["states"] == {"F-003": "awaiting_operator"} and not standin.enforced()
        assert first["awaiting_operator"] == [f"drost-loop accept --config {config} --run {run_id} --defense sqli_upload_description"]

        with pytest.raises(RuntimeError, match="has no defence named"):
            cli.main(["accept", "--config", str(config), "--run", run_id, "--defense", "no_such_defence"])
        assert cli.main(["accept", "--config", str(config), "--run", run_id]) == 0  # every defence that waits
        accepted = json.loads(capsys.readouterr().out)
        # Enforced. No validation controller is configured here, so nothing attacked it: it is not called verified.
        assert accepted["states"] == {"F-003": "enforced_unverified"} and accepted["awaiting_operator"] == []
        assert accepted["receipts"][0]["costs_accepted"] is True and len(standin.enforced()) == 1
        before = standin.enforced()[0]["action_id"]

        assert cli.main(["renew", "--config", str(config), "--run", run_id]) == 0
        renewed = json.loads(capsys.readouterr().out)["renewed"]
        assert [(item["defense"], item["renewed"]) for item in renewed] == [("sqli_upload_description", True)]
        assert standin.enforced()[0]["renews"] == before and renewed[0]["action_id"] == standin.enforced()[0]["action_id"]


def test_what_waits_for_the_operator_is_printed_even_when_another_patch_of_the_finding_is_enforced(
        tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """Two defences of one finding: one enforced, one that waits for its cost to be accepted. The
    finding's state is about the patch that is enforced. What the command prints for the operator
    is asked of the defences, so the one that waits is named."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    both = ["F-001", "F-002"]
    shaped = defence("sqli_items_sort", "G-001", both, "loop.sqli_items_sort", SORT_SHAPE, SORT_SHAPE)
    closing = defence("sqli_items_sort_closed", "G-001", both, "loop.sqli_items_sort_closed", SORT_SHAPE,
                      {**SORT_SHAPE, "query": [{"name": "sort", "op": "not_equals", "value": "name"}]},
                      costs=[{"denies": "every sort order but `name`", "reason": "the column list is not known", "samples": ["benign:F-002:0"]}])
    scripted(monkeypatch, small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": shaped, "defenses/sqli_items_sort_closed.json": closing}))
    with StandIn(sentry_match_bin) as standin, workbench(tmp_path / "cases") as socket_path:
        bundle = tmp_path / "findings-bundle.json"
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-001", "F-002").to_dict()))
        config = configuration(tmp_path, standin, sentry_match_bin, socket_path)
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 0
        printed = json.loads(capsys.readouterr().out)
        assert len(standin.enforced()) == 1 and [action["mode"] for action in standin.actions].count("simulate") == 2
    # No finding's state is awaiting_operator: each has a patch enforced. The defence that waits is printed all the same.
    assert set(printed["states"].values()) == {"enforced_unverified"}
    assert printed["awaiting_operator"] == [f"drost-loop accept --config {config} --run {printed['loop_run_id']} --defense sqli_items_sort_closed"]
    assert all("`sqli_items_sort_closed` is in simulate mode and denies nothing until the operator accepts what it costs" in receipt["notes"]
               for receipt in printed["receipts"])


def test_run_stops_before_any_model_when_it_cannot_decide(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    monkeypatch.setattr(cli, "SynthesizerEngine", lambda *_args, **_kwargs: pytest.fail("no engine may be started"))
    with StandIn(sentry_match_bin) as standin:
        bundle = tmp_path / "findings-bundle.json"
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-001").to_dict()))
        # Without Sentry's matcher nothing can be checked.
        config = configuration(tmp_path, standin, str(tmp_path / "no-sentry-match"), "/tmp/unused.sock")
        with pytest.raises(MatcherUnavailable, match="not found"):
            cli.main(["run", "--config", str(config), "--findings-json", str(bundle)])
        # Without a workbench there is nowhere safe to run what a model chooses.
        config = configuration(tmp_path, standin, sentry_match_bin, "")
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 2
        assert "`workbench_socket` is not set in the configuration." in capsys.readouterr().err
        # A bundle for another target is not this configuration's to act on.
        config = configuration(tmp_path, standin, sentry_match_bin, "/tmp/unused.sock", target_id="another-app")
        with pytest.raises(RuntimeError, match="No active Sentry grant found for target 'another-app'"):
            cli.main(["run", "--config", str(config), "--findings-json", str(bundle)])
        assert not standin.rules and not standin.actions


def test_what_a_run_lacks_is_said_in_plain_words_before_it_starts(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """A newcomer copies the example configuration, as the quickstart says, and runs. The run lacked
    its token, the certificates of a red-team controller it did not have, and a credential for the
    model. It stopped on a traceback for the first two. For the third it did not stop at all: every
    agent failed, and it ended with exit code 0 and every finding `not_addressed`."""
    bundle = tmp_path / "bundle.json"
    with StandIn(sentry_match_bin) as standin:
        bundle.write_text(json.dumps(only(shop_bundle(standin.url), "F-001").to_dict()))
        example = json.loads((ROOT / "examples" / "loop-config.example.json").read_text())
        (tmp_path / "customer.private.json").write_text("{}")
        (tmp_path / "customer.private.json").chmod(0o600)
        (tmp_path / "adversarial.public.json").write_text("{}")
        loose = tmp_path / "loose.token"
        loose.write_text("t\n")
        loose.chmod(0o644)
        as_copied = {**example, "sentry_url": standin.url, "target_url": standin.url, "gateway_url": standin.url, "target_id": "shop-demo",
                     "sentry_token_file": str(tmp_path / "missing.token"), "providers_yaml": str(ROOT / "providers.yaml"),
                     "state_dir": str(tmp_path / "state"), "cases_dir": str(tmp_path / "cases"), "workbench_socket": str(tmp_path / "wb.sock"),
                     "customer_private_identity_file": str(tmp_path / "customer.private.json"),
                     "adversarial_public_identity_file": str(tmp_path / "adversarial.public.json"),
                     "adversarial_ca_cert_file": str(tmp_path / "adversarial-ca.pem")}
        config = tmp_path / "loop-config.json"
        config.write_text(json.dumps(as_copied))
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        assert cli.main(["run", "--config", str(config), "--findings-json", str(bundle)]) == 2
        said = capsys.readouterr().err
        assert "drost-loop: run cannot start." in said and "Traceback" not in said
        assert f"`sentry_token_file` names {tmp_path / 'missing.token'}, which is not there." in said
        assert f"`adversarial_ca_cert_file` names {tmp_path / 'adversarial-ca.pem'}, which is not there." in said
        assert 'To run without one, set `adversarial_server_url` to ""' in said
        assert "There is no credential for the model provider `openai`: set OPENAI_API_KEY" in said
        assert standin.previews == 0 and not standin.rules  # nothing was asked of Sentry, and no model of anything

        # A token others can read is refused, and a bundle that is not there is named.
        config.write_text(json.dumps({**as_copied, "sentry_token_file": str(loose), "adversarial_server_url": ""}))
        monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
        assert cli.main(["run", "--config", str(config), "--findings-json", str(tmp_path / "no-bundle.json")]) == 2
        said = capsys.readouterr().err
        assert f"which others can read. It must be readable by its owner only (`chmod 600 {loose}`)" in said
        assert f"--findings-json names {tmp_path / 'no-bundle.json'}, which is not there." in said
        assert "adversarial" not in said and "credential" not in said  # with no controller named, its files are not asked for
