"""Tests for v1.0 readiness features: structured Sentry predicates (`not_regex`, `body.multipart`,
`body.json`), binary-multipart sibling offline checks, principled site-wide exploit-header guards,
multi-finding `external_findings` citations, and `--resume <run_id>` checkpoint recovery."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from drost_loop import cli
from drost_loop.applier import ApplierConfig, LoopApplier
from drost_loop.checkpoint import RunCheckpoint
from drost_loop.contracts import (
    BypassVerdict,
    ExploitProof,
    FindingsBundle,
    HTTPExchange,
    PayloadCarrier,
)
from drost_loop.matcher import SentryMatcher
from drost_loop.sentry_client import SentryClient
from drost_loop.synthesizer import SynthesizerEngine, SynthesizerSettings
from drost_loop.team.checks import check_output
from drost_loop.team.pipeline import Shape
from drost_loop.team.project import Grounding, Limits, Project
from drost_loop.workbench import Workbench

from .helpers import GRANT_ID, StandIn, shop_bundle
from .test_cli import configuration, workbench
from .test_engagement_outcomes import small_team


def _defense_json(
    name: str,
    findings: list[str],
    rule: str,
    detection: dict,
    patch: dict | None,
    cls: str = "edge_patchable",
) -> str:
    return json.dumps(
        {
            "format": "drost.loop.defense-file.v1",
            "defense": name,
            "groups": ["G-001"],
            "findings": findings,
            "patchability_class": cls,
            "detection_rule": {
                "rule_name": rule,
                "severity": "high",
                "detection_class": "attempt",
                "predicate": detection,
                "reason": f"Detects {name}.",
            },
            "virtual_patch": {"predicate": patch, "reason": f"Denies {name}."} if patch else None,
            "rationale": "Shape-first allowlist / structured field defence.",
            "bypass_resistance_notes": ["repeated parameters, binary siblings, duplicate JSON keys"],
            "assumptions": [],
        }
    )


def test_site_wide_exploit_header_guard_and_allow_site_wide(tmp_path: Path, sentry_match_bin: str) -> None:
    hdr_exploit = ExploitProof(
        finding_id="F-HDR",
        target_id="shop-demo",
        base_url="http://127.0.0.1:9999",
        title="Framework middleware header auth bypass",
        vuln_class="auth_bypass",
        cwe="CWE-287",
        severity="critical",
        root_cause_notes="Internal x-middleware-subrequest header skips middleware across routes.",
        payload_carriers=(PayloadCarrier("header", "x-middleware-subrequest"),),
        exploit_sequence=(
            HTTPExchange(
                method="GET",
                path="/dashboard",
                headers={"x-middleware-subrequest": "middleware:middleware"},
                expected_status=200,
            ),
        ),
        benign_controls=(
            HTTPExchange(method="GET", path="/dashboard", headers={"Accept": "text/html"}, expected_status=302),
            HTTPExchange(method="GET", path="/api/items", expected_status=200),
        ),
        impact_summary="Bypassed authentication.",
    )
    bundle = FindingsBundle(
        engagement_id="eng_hdr_01",
        attempt_id="att_01",
        target_id="shop-demo",
        base_url="http://127.0.0.1:9999",
        extracted_at="2026-12-10T00:00:00Z",
        summary="Header bypass",
        findings=(hdr_exploit,),
    )
    grounding = Grounding(grant={}, route_shapes={}, active_controls={}, limits=Limits(8, 65536, 3600))
    project = Project(tmp_path / "cases", bundle, grounding, readers=1)
    project.stage()
    bench = Workbench(tmp_path / "cases", project.case_id, local=True)
    matcher = SentryMatcher(sentry_match_bin)

    hdr_guard = {"headers": [{"name": "x-middleware-subrequest", "op": "present"}]}
    asyncio.run(
        bench.write(
            f"{project.places.output}/defenses/mw_header.json",
            _defense_json("mw_header", ["F-HDR"], "loop.mw_hdr", hdr_guard, hdr_guard, "structural_guard").encode(),
        )
    )
    res = asyncio.run(
        check_output(
            bench,
            bundle,
            matcher,
            grounding.limits,
            places=project.places,
            revision=1,
            desired_mode="enforce",
            duration_seconds=3600,
            synthesizer_mode="test",
        )
    )
    assert res.ok, res.report()


def test_ascii_multipart_proof_refuses_blind_raw_pattern_and_accepts_body_multipart(
    tmp_path: Path, sentry_match_bin: str
) -> None:
    boundary = "----AsciiProofBoundary"
    ct = f"multipart/form-data; boundary={boundary}"
    # Pure-ASCII multipart body with NO body_base64 and NO U+FFFD — reproducing LLM-reconstructed proofs!
    ascii_exploit = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="caption"\r\n\r\n'
        "hello'); INSERT INTO studio_sessions VALUES ('tok')--\r\n"
        f"--{boundary}--\r\n"
    )
    ascii_benign = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="caption"\r\n\r\n'
        "Trip to O'Connor's beach\r\n"
        f"--{boundary}--\r\n"
    )
    proof = ExploitProof(
        finding_id="F-MP",
        target_id="shop-demo",
        base_url="http://127.0.0.1:9999",
        title="Multipart caption SQLi",
        vuln_class="sqli",
        cwe="CWE-89",
        severity="critical",
        root_cause_notes="Caption part concatenated into SQL.",
        payload_carriers=(PayloadCarrier("body", "caption"),),
        exploit_sequence=(
            HTTPExchange(method="POST", path="/api/studio/photos", content_type=ct, body=ascii_exploit, expected_status=201),
        ),
        benign_controls=(
            HTTPExchange(method="POST", path="/api/studio/photos", content_type=ct, body=ascii_benign, expected_status=201),
        ),
        impact_summary="SQLi confirmed.",
    )
    bundle = FindingsBundle(
        engagement_id="eng_mp_01",
        attempt_id="att_01",
        target_id="shop-demo",
        base_url="http://127.0.0.1:9999",
        extracted_at="2026-12-10T00:00:00Z",
        summary="Multipart SQLi",
        findings=(proof,),
    )
    grounding = Grounding(grant={}, route_shapes={}, active_controls={}, limits=Limits(8, 65536, 3600))
    project = Project(tmp_path / "cases", bundle, grounding, readers=1)
    project.stage()
    bench = Workbench(tmp_path / "cases", project.case_id, local=True)
    matcher = SentryMatcher(sentry_match_bin)

    # 1. Raw body.pattern + on_indeterminate: "pass" MUST be refused because binary file sibling makes raw pattern blind!
    blind_raw = {
        "methods": ["POST"],
        "route": {"path": {"op": "exact", "value": "/api/studio/photos"}},
        "body": {
            "representation": "payload_bytes.v1",
            "max_inspect_bytes": 65536,
            "pattern": "insert\\s+into",
            "pattern_case_insensitive": True,
            "on_indeterminate": "pass",
        },
    }
    asyncio.run(
        bench.write(
            f"{project.places.output}/defenses/caption_sqli.json",
            _defense_json("caption_sqli", ["F-MP"], "loop.caption_sqli", blind_raw, blind_raw).encode(),
        )
    )
    failed = asyncio.run(
        check_output(
            bench,
            bundle,
            matcher,
            grounding.limits,
            places=project.places,
            revision=1,
            desired_mode="enforce",
            duration_seconds=3600,
            synthesizer_mode="test",
        )
    )
    assert not failed.ok and "binary multipart file part" in failed.report()

    # 2. Structured body.multipart + on_indeterminate: "deny" PASSES on both ASCII and binary-PNG-sibling uploads!
    structured_mp = {
        "methods": ["POST"],
        "route": {"path": {"op": "exact", "value": "/api/studio/photos"}},
        "body": {
            "representation": "payload_bytes.v1",
            "max_inspect_bytes": 65536,
            "on_indeterminate": "deny",
            "multipart": [
                {
                    "name": "caption",
                    "op": "regex",
                    "value": "\\b(insert\\s+into|union\\s+select)\\b",
                    "ascii_case_insensitive": True,
                }
            ],
        },
    }
    asyncio.run(
        bench.write(
            f"{project.places.output}/defenses/caption_sqli.json",
            _defense_json("caption_sqli", ["F-MP"], "loop.caption_sqli", structured_mp, structured_mp).encode(),
        )
    )
    passed = asyncio.run(
        check_output(
            bench,
            bundle,
            matcher,
            grounding.limits,
            places=project.places,
            revision=1,
            desired_mode="enforce",
            duration_seconds=3600,
            synthesizer_mode="test",
        )
    )
    assert passed.ok, passed.report()


def test_json_not_regex_allowlist_and_duplicate_key_protection(tmp_path: Path, sentry_match_bin: str) -> None:
    matcher = SentryMatcher(sentry_match_bin)
    pred = {
        "methods": ["POST"],
        "route": {"path": {"op": "exact", "value": "/api/photos/confirm"}},
        "body": {
            "representation": "payload_bytes.v1",
            "max_inspect_bytes": 65536,
            "on_indeterminate": "deny",
            "json": [{"path": "storage_key", "op": "not_regex", "value": "uploads/[A-Za-z0-9._-]{1,64}"}],
        },
    }
    samples = [
        HTTPExchange(
            method="POST",
            path="/api/photos/confirm",
            content_type="application/json",
            body='{"storage_key":"uploads/photo_1.png"}',
        ).sample("benign"),
        HTTPExchange(
            method="POST",
            path="/api/photos/confirm",
            content_type="application/json",
            body='{"storage_key":"uploads/../../etc/passwd"}',
        ).sample("traversal"),
        HTTPExchange(
            method="POST",
            path="/api/photos/confirm",
            content_type="application/json",
            body='{"storage_key":"uploads/photo_1.png","storage_key":"../evil"}',
        ).sample("dup_key"),
    ]
    rep = asyncio.run(matcher.evaluate(pred, samples, target="shop-demo"))
    assert rep.valid
    by_lbl = rep.by_label()
    assert not by_lbl["benign"].matched
    assert by_lbl["traversal"].matched and by_lbl["traversal"].outcome == "match"
    assert by_lbl["dup_key"].matched and "body:duplicate_json_key" in by_lbl["dup_key"].reasons


def test_resume_recovers_mid_validation_and_preserves_multi_finding_citations(
    tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")
    sort_sig = {
        "methods": ["GET"],
        "route": {"path": {"op": "exact", "value": "/api/items"}},
        "query": [{"name": "sort", "op": "regex", "value": "(union\\s+select|'\\s*or\\s*')", "ascii_case_insensitive": True}],
    }
    sort_allowlist = {
        "methods": ["GET"],
        "route": {"path": {"op": "exact", "value": "/api/items"}},
        "query": [{"name": "sort", "op": "not_regex", "value": "[A-Za-z0-9_]{1,32}"}],
    }
    round1_def = _defense_json("sqli_items_sort", ["F-001", "F-002"], "loop.sqli_sort_r1", sort_sig, sort_sig)
    round2_def = _defense_json("sqli_items_sort", ["F-001", "F-002"], "loop.sqli_sort_r2", sort_allowlist, sort_allowlist)

    with StandIn(sentry_match_bin) as standin, workbench(tmp_path / "cases") as socket_path:
        full = shop_bundle(standin.url)
        two_bundle = FindingsBundle(
            engagement_id=full.engagement_id,
            attempt_id=full.attempt_id,
            target_id=full.target_id,
            base_url=full.base_url,
            extracted_at=full.extracted_at,
            summary="Two findings sharing one root cause",
            findings=tuple(f for f in full.findings if f.finding_id in ("F-001", "F-002")),
        )
        sentry = SentryClient(standin.url, "test-token")
        settings = SynthesizerSettings(
            state_dir=tmp_path / "state",
            cases_dir=tmp_path / "cases",
            providers_yaml=Path(__file__).resolve().parents[1] / "providers.yaml",
            workbench_socket=socket_path,
            shape=Shape(readers=1, max_engineers=2, engineer_calls=20, engineer_warn=16, revise_engineers=1),
        )
        matcher = SentryMatcher(sentry_match_bin)
        programs_r1: dict = {}
        made_r1 = small_team(("F-001", "F-002"), {"defenses/sqli_items_sort.json": round1_def})
        engine1 = SynthesizerEngine(
            settings,
            sentry,
            matcher,
            provider_override=lambda name: {"send": programs_r1.setdefault(name, made_r1(name, {})).send},
        )
        asyncio.run(engine1.start())

        validation_calls: list[tuple[str, int]] = []
        comment_split = HTTPExchange(
            method="GET",
            path="/api/items",
            raw_query="sort=name%27/**/UNION/**/SELECT/**/1--",
            expected_status=200,
        )

        def crashing_verifier(proof: ExploitProof, round_num: int, _spec) -> BypassVerdict:
            validation_calls.append((proof.finding_id, round_num))
            if proof.finding_id == "F-001" and round_num == 1:
                return BypassVerdict(
                    finding_id="F-001",
                    round=1,
                    engagement_id=two_bundle.engagement_id,
                    attempt_id="att_r1",
                    target_id="shop-demo",
                    base_url=standin.url,
                    evaluated_at="2026-12-10T00:00:00Z",
                    verdict="shield_bypassed",
                    variants_tested_count=12,
                    blocked_examples=(),
                    winning_bypass_sequence=(comment_split,),
                    bypass_technique_summary="Comment-split SQLi bypassed keyword regex.",
                )
            raise BaseException("Simulated process interruption mid-validation")  # BaseException bypasses applier's except Exception!

        applier1 = LoopApplier(
            sentry=sentry,
            synthesizer=engine1,
            cfg=ApplierConfig(grant_id=GRANT_ID, grant_revision=1, gateway_url=standin.url, max_rounds=2),
            custom_bypass_verifier=crashing_verifier,
            receipts_dir=settings.state_dir / "receipts",
            runs_dir=settings.state_dir / "runs",
        )
        with pytest.raises(BaseException, match="Simulated process interruption"):
            asyncio.run(applier1.process_findings_bundle(two_bundle))
        asyncio.run(engine1.stop())

        run_id = applier1.run_id
        ckpt = RunCheckpoint.load(settings.state_dir / "runs", run_id)
        assert ckpt.synthesis_round == 1 and "sqli_items_sort" in ckpt.installed
        assert len(ckpt.validations["F-001"]) == 1 and "F-002" not in ckpt.validations
        # Multi-finding citations were sent to Sentry in Round 1!
        assert len(standin.rules[0]["external_findings"]) == 2
        assert standin.enforced()[0]["external_finding_ids"] == ["F-001", "F-002"]

        # Now resume via `--resume <run_id>`: F-001 Round 1 must NOT be re-validated, F-002 finishes Round 1,
        # Round 2 revises to `not_regex` allowlist, and Round 2 validates F-001 + F-002 -> shield_held!
        programs_r2: dict = {}
        made_r2 = small_team(
            ("F-001", "F-002"),
            {"defenses/sqli_items_sort.json": round1_def},
            revised={"defenses/sqli_items_sort.json": round2_def},
        )
        engine2 = SynthesizerEngine(
            settings,
            sentry,
            matcher,
            provider_override=lambda name: {
                "send": pytest.fail("Round 1 reader must not re-run on resume")
                if name.startswith("reader")
                else programs_r2.setdefault(name, made_r2(name, {})).send
            },
        )
        asyncio.run(engine2.start())

        def resumed_verifier(proof: ExploitProof, round_num: int, _spec) -> BypassVerdict:
            validation_calls.append((proof.finding_id, round_num))
            return BypassVerdict(
                finding_id=proof.finding_id,
                round=round_num,
                engagement_id=two_bundle.engagement_id,
                attempt_id=f"att_r{round_num}",
                target_id="shop-demo",
                base_url=standin.url,
                evaluated_at="2026-12-10T00:00:00Z",
                verdict="shield_held",
                variants_tested_count=20,
                blocked_examples=(),
                winning_bypass_sequence=(),
                bypass_technique_summary="Allowlist blocked all variants.",
            )

        applier2 = LoopApplier(
            sentry=sentry,
            synthesizer=engine2,
            cfg=ApplierConfig(grant_id=GRANT_ID, grant_revision=1, gateway_url=standin.url, max_rounds=2),
            custom_bypass_verifier=resumed_verifier,
            receipts_dir=settings.state_dir / "receipts",
            runs_dir=settings.state_dir / "runs",
        )
        receipts = asyncio.run(applier2.process_findings_bundle(resume_run_id=run_id))
        asyncio.run(engine2.stop())

        assert {r.finding_id: r.final_state for r in receipts} == {
            "F-001": "enforced_verified",
            "F-002": "enforced_verified",
        }
        # F-001 Round 1 ran ONLY once (before the crash), never repeated after resume!
        assert validation_calls.count(("F-001", 1)) == 1
        assert ("F-002", 1) in validation_calls
        assert ("F-001", 2) in validation_calls and ("F-002", 2) in validation_calls
        final_ckpt = RunCheckpoint.load(settings.state_dir / "runs", run_id)
        assert final_ckpt.status == "completed" and final_ckpt.phase == "done"

        # Also test CLI `--resume` flag parses and executes cleanly on a completed checkpoint.
        config_path = configuration(tmp_path, standin, sentry_match_bin, socket_path)
        monkeypatch.setattr(
            cli,
            "SynthesizerEngine",
            lambda s, sc, m: SynthesizerEngine(s, sc, m, provider_override=lambda _n: {"send": lambda *_a: None}),
        )
        assert cli.main(["run", "--config", str(config_path), "--resume", run_id]) == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert cli_out["receipts"][0]["loop_run_id"] == run_id


def test_grounding_excluding_installed_filters_own_controls_on_resume() -> None:
    grounding = Grounding(
        grant={"grant_id": "gr_1"},
        route_shapes={},
        active_controls={
            "target": "shop-demo",
            "active_detection_rules": [
                {"rule_id": "dr_pre", "rule_name": "shop.preexisting_rule"},
                {"rule_id": "dr_own1", "rule_name": "shop.own_held_rule"},
                {"rule_id": "dr_own2", "rule_name": "shop.own_bypassed_rule"},
            ],
            "active_actions": [
                {"action_id": "ac_pre", "mode": "enforce", "state": "verified"},
                {"action_id": "ac_own1", "mode": "enforce", "state": "verified"},
            ],
        },
        limits=Limits(8, 65536, 3600),
    )
    filtered = grounding.excluding_installed(
        rule_ids={"dr_own1"},
        rule_names={"shop.own_bypassed_rule"},
        action_ids={"ac_own1"},
    )
    assert [r["rule_id"] for r in filtered.active_controls["active_detection_rules"]] == ["dr_pre"]
    assert [a["action_id"] for a in filtered.active_controls["active_actions"]] == ["ac_pre"]
