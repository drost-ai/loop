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


def test_run_stops_before_any_model_when_it_cannot_decide(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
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
        with pytest.raises(RuntimeError, match="workbench_socket is required"):
            cli.main(["run", "--config", str(config), "--findings-json", str(bundle)])
        # A bundle for another target is not this configuration's to act on.
        config = configuration(tmp_path, standin, sentry_match_bin, "/tmp/unused.sock", target_id="another-app")
        with pytest.raises(RuntimeError, match="No active Sentry grant found for target 'another-app'"):
            cli.main(["run", "--config", str(config), "--findings-json", str(bundle)])
        assert not standin.rules and not standin.actions
