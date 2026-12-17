"""CLI entrypoints for Drost Loop: the workbench, key generation, and the run of one engagement."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import stat
import sys
from pathlib import Path
from typing import Any

from .adversarial_client import AdversarialLoopClient
from .applier import ApplierConfig, LoopApplier
from .checkpoint import RunCheckpoint
from .contracts import FORMAT_FINDINGS_BUNDLE, BypassVerdict, ExploitProof, FindingsBundle, HTTPExchange
from .envelope import (
    LoopPrivateIdentity,
    LoopPublicIdentity,
    generate_loop_identity,
    open_loop_envelope,
)
from .matcher import DEFAULT_MAX_INSPECT_BYTES, SentryMatcher
from .redteam import review_bundle
from .sentry_client import SentryClient, read_token
from .synthesizer import SynthesizerEngine, SynthesizerSettings
from .team.pipeline import Shape
from .workbench import serve as serve_workbench


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(prog="drost-loop")
    sub = parser.add_subparsers(dest="cmd", required=True)

    wb = sub.add_parser("workbench", help="Run the networkless workbench Unix-socket server")
    wb.add_argument("--socket", default="/run/workbench/workbench.sock")
    wb.add_argument("--cases-dir", default="/cases")

    kg = sub.add_parser("keygen", help="Generate Ed25519+X25519 identity pair")
    kg.add_argument("--role", choices=["adversarial", "customer"], required=True)
    kg.add_argument("--out-dir", required=True)
    kg.add_argument("--key-id", default=None)

    run_p = sub.add_parser(
        "run",
        help="Take one findings bundle through synthesis, installation on Sentry, adversarial validation and revision",
    )
    run_p.add_argument("--config", required=True, help="Path to JSON loop configuration file")
    run_p.add_argument(
        "--discovery-seconds",
        type=int,
        default=None,
        help="Override discovery_max_duration_seconds from config",
    )
    run_p.add_argument(
        "--bypass-seconds",
        type=int,
        default=None,
        help="Override bypass_max_duration_seconds from config",
    )
    src = run_p.add_mutually_exclusive_group(required=True)
    src.add_argument("--discover", action="store_true", help="Ask the red team to attack the target first (RED_TEAM_PROTOCOL.md), and take what it finds through the loop")
    src.add_argument("--remote-attempt-dir", help="Ask the red team for the findings of an engagement it has already run, named in its own terms")
    src.add_argument("--sealed-envelope", help="Path to a sealed findings-bundle envelope file")
    src.add_argument("--findings-json", help="Path to a local findings-bundle.json or findings.jsonl file")
    src.add_argument("--resume", help="Resume an interrupted engagement run by its loop_run_id (e.g. lr_...)")

    acc = sub.add_parser(
        "accept",
        help="Accept the availability cost a defence of a run declared, and enforce it. Without --defense: every defence that awaits it",
    )
    acc.add_argument("--config", required=True, help="Path to JSON loop configuration file")
    acc.add_argument("--run", required=True, help="The run's loop_run_id (lr_...)")
    acc.add_argument("--defense", action="append", default=[], help="A defence to accept the cost of; may be given more than once")
    acc.add_argument("--bypass-seconds", type=int, default=None, help="Override bypass_max_duration_seconds from config")

    chk = sub.add_parser(
        "check-bundle",
        help="Say whether a findings bundle is one Loop will take, and what it still lacks. For whoever writes a red-team agent",
    )
    chk.add_argument("file", help="A findings bundle (drost.loop.findings-bundle.v1) as JSON")
    chk.add_argument("--target-id", default=None, help="The target the bundle must be for")
    chv = sub.add_parser("check-verdict", help="Say whether a bypass verdict is one Loop will take")
    chv.add_argument("file", help="A verdict (drost.loop.bypass-verdict.v1) as JSON")
    chv.add_argument("--finding-id", default=None, help="The finding the verdict must be on")

    ren = sub.add_parser("renew", help="Renew every patch a run left in force, before it expires")
    ren.add_argument("--config", required=True, help="Path to JSON loop configuration file")
    ren.add_argument("--run", required=True, help="The run's loop_run_id (lr_...)")

    args = parser.parse_args(argv)

    if args.cmd == "workbench":
        return asyncio.run(_cmd_workbench(args))
    if args.cmd == "keygen":
        return _cmd_keygen(args)
    if args.cmd in ("check-bundle", "check-verdict"):
        return _cmd_check(args)
    if args.cmd in ("run", "accept", "renew"):
        try:
            return asyncio.run(_cmd_run(args))
        except SetupError as err:
            # What has to be put right before anything can start is said in plain words, with no traceback.
            print(f"drost-loop: {args.cmd} cannot start.\n" + "\n".join(f"  - {line}" for line in err.problems), file=sys.stderr)
            return 2
    return 1


class SetupError(Exception):
    """What must be put right before a run can start: every problem that can be seen without starting."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


_PROVIDER_ENV = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "google": "GEMINI_API_KEY", "kimi": "KIMI_API_KEY", "codex": "OPENAI_API_KEY"}


def _preflight(cfg: dict[str, Any], args: argparse.Namespace) -> None:
    """Look at everything a run needs that can be looked at before it starts, and say all of what is missing at once.

    A run that lacks its token, its red-team certificates or its model credential once stopped on a traceback, or
    worse did not stop: with no credential for the model every agent failed, and the run ended with exit code 0
    and every finding `not_addressed`."""
    problems: list[str] = []
    for key in ("target_id", "sentry_url", "sentry_token_file", "gateway_url", "state_dir", "cases_dir", "providers_yaml", "workbench_socket"):
        if not str(cfg.get(key) or "").strip():
            problems.append(f"`{key}` is not set in the configuration.")

    def named(key: str, what: str, private: bool = False) -> None:
        raw = str(cfg.get(key) or "").strip()
        if not raw:
            return
        path = Path(raw)
        try:
            mode = os.stat(path).st_mode
            with open(path, "rb"):
                pass
        except FileNotFoundError:
            problems.append(f"`{key}` names {path}, which is not there. It is {what}.")
            return
        except PermissionError:
            problems.append(f"`{key}` names {path}, which this user (uid {os.getuid()}) cannot read. It is {what}. In the container Loop runs as "
                            "uid 10001: the files of the secrets directory must be readable by it (`chown -R 10001:10001 <secrets dir>`).")
            return
        if private and mode & (stat.S_IRWXG | stat.S_IRWXO):
            problems.append(f"`{key}` names {path}, which others can read. It must be readable by its owner only (`chmod 600 {path}`).")

    named("sentry_token_file", "the token of the Sentry principal Loop acts as: one that holds a standing grant on the target", private=True)
    named("providers_yaml", "the description of the model providers (the image has one at /etc/drost-loop/providers.yaml)")
    named("provider_api_key_file", "the model provider's API key", private=True)
    named("operator_notes_file", "the operator's notes")
    named("benign_samples_file", "the operator's legitimate requests")
    named("api_schema_file", "the application's API description")

    # The red team's controller is optional. Named and not reachable for want of a file, it is a mistake, and the
    # way to do without it is said: the example configuration names one, and a first run has none.
    controller = str(cfg.get("adversarial_server_url") or "").strip()
    identities = [key for key in ("customer_private_identity_file", "adversarial_public_identity_file") if str(cfg.get(key) or "").strip()]
    needs_controller = bool(getattr(args, "discover", None) or getattr(args, "remote_attempt_dir", None))
    if controller and len(identities) == 2:
        before = len(problems)
        named("customer_private_identity_file", "this side's identity for the sealed transport (`drost-loop keygen --role customer`)", private=True)
        named("adversarial_public_identity_file", "the red team's public identity for the sealed transport")
        named("adversarial_ca_cert_file", "the certificate authority of the red team's controller")
        named("adversarial_client_cert_file", "this side's client certificate for the red team's controller")
        named("adversarial_client_key_file", "the key of that client certificate")
        if len(problems) > before and not needs_controller:
            problems.append("`adversarial_server_url` names a red-team controller, which those files are for. To run without one, set "
                            "`adversarial_server_url` to \"\": patches are then installed and reported `enforced_unverified`, because nothing attacks them again.")

    for flag, what in (("findings_json", "--findings-json"), ("sealed_envelope", "--sealed-envelope")):
        raw = getattr(args, flag, None)
        if raw and not Path(raw).is_file():
            problems.append(f"{what} names {raw}, which is not there.")

    if args.cmd != "renew":  # renewing a patch asks no model anything
        provider = str(cfg.get("provider", "openai")).strip()
        env_var = str(cfg.get("provider_api_key_env") or _PROVIDER_ENV.get(provider, "")).strip()
        has_file = bool(str(cfg.get("provider_api_key_file") or "").strip())
        has_auth = bool(str(cfg.get("provider_auth_path") or cfg.get("codex_auth_path") or "").strip())
        if env_var and not has_file and not has_auth and not os.environ.get(env_var, "").strip():
            problems.append(f"There is no credential for the model provider `{provider}`: set {env_var} in the environment "
                            "(with Compose, in the shell that runs `docker compose run`), or name a key file as `provider_api_key_file`.")
    if problems:
        raise SetupError(problems)


async def _cmd_workbench(args: argparse.Namespace) -> int:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await serve_workbench(args.socket, args.cases_dir, stop=stop)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    """Read a document a red team would send, as Loop reads it. Exit code 0: Loop takes it. 1: it does not, and why."""
    try:
        raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("the file does not hold a JSON object")
        if args.cmd == "check-bundle":
            bundle = FindingsBundle.from_dict(raw)
            bundle.validate()
            if args.target_id and bundle.target_id != args.target_id:
                raise ValueError(f"the bundle is for target {bundle.target_id!r}, not {args.target_id!r}")
            out: dict[str, Any] = {
                "valid": True, "format": bundle.format, "target_id": bundle.target_id, "base_url": bundle.base_url,
                "findings": [{"finding_id": proof.finding_id, "severity": proof.severity, "exploit_requests": len(proof.exploit_sequence),
                              "benign_controls": len(proof.benign_controls), "proof_digest": proof.digest()} for proof in bundle.findings],
                "legitimate_use": len(bundle.legitimate_use), "attack_surface": len(bundle.attack_surface),
                "bundle_digest": bundle.digest(), "notes": review_bundle(bundle)}
        else:
            verdict = BypassVerdict.from_dict(raw)
            if args.finding_id and verdict.finding_id != args.finding_id:
                raise ValueError(f"the verdict is on finding {verdict.finding_id!r}, not {args.finding_id!r}")
            # As Loop reads it: nothing past in an attempt that was cut short is no verdict.
            counted = "inconclusive" if verdict.verdict == "shield_held" and not verdict.attempt_complete else verdict.verdict
            out = {"valid": True, "format": verdict.format, "finding_id": verdict.finding_id, "round": verdict.round, "verdict": verdict.verdict,
                   "counted_as": counted, "winning_requests": len(verdict.winning_bypass_sequence),
                   "legitimate_requests_denied": len(verdict.legitimate_requests_denied), "stored_state_triggered": len(verdict.stored_state_triggered)}
    except (OSError, ValueError, KeyError, TypeError) as err:
        said = f"missing field {err}" if isinstance(err, KeyError) else str(err)
        print(json.dumps({"valid": False, "error": said}, indent=2))
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    priv, pub = generate_loop_identity(args.role, key_id=args.key_id)
    priv_path = out_dir / f"{args.role}.private.json"
    pub_path = out_dir / f"{args.role}.public.json"
    priv_path.write_text(json.dumps(priv.to_dict(), indent=2) + "\n", encoding="utf-8")
    os.chmod(priv_path, 0o600)
    pub_path.write_text(json.dumps(pub.to_dict(), indent=2) + "\n", encoding="utf-8")
    print(f"Generated {args.role} Loop identity ({pub.key_id}):")
    print(f"  private (0600): {priv_path}")
    print(f"  public:         {pub_path}")
    return 0


MAX_OPERATOR_FILE = 2 * 1024 * 1024


def _text_file(path: Any, key: str) -> str:
    """A file the operator names in the configuration, as text: "" when none is named."""
    if not path:
        return ""
    raw = Path(str(path)).expanduser().read_bytes()
    if len(raw) > MAX_OPERATOR_FILE:
        raise RuntimeError(f"{key} is {len(raw):,} bytes: at most {MAX_OPERATOR_FILE:,}")
    return raw.decode("utf-8")


def _json_file(path: Any, key: str) -> dict[str, Any] | None:
    text = _text_file(path, key)
    if not text:
        return None
    loaded = json.loads(text)
    if not isinstance(loaded, dict):
        raise RuntimeError(f"{key} must hold a JSON object")
    return loaded


def _benign_samples(path: Any) -> tuple[HTTPExchange, ...]:
    """Legitimate requests the operator supplies, one JSON object a line, in the form of a bundle's
    HTTP exchange (`method`, `path`, `raw_query`, `headers`, `content_type`, `body` or `body_base64`)."""
    text = _text_file(path, "benign_samples_file")
    samples = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            samples.append(HTTPExchange.from_dict(json.loads(line)))
        except (ValueError, KeyError, TypeError) as err:
            raise RuntimeError(f"benign_samples_file line {number} is not a usable request: {err}") from None
    return tuple(samples)


async def _cmd_run(args: argparse.Namespace) -> int:
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    for name in ("discover", "remote_attempt_dir", "sealed_envelope", "findings_json", "resume", "discovery_seconds", "bypass_seconds"):
        if not hasattr(args, name):
            setattr(args, name, None)
    _preflight(cfg, args)

    sentry = SentryClient(
        cfg["sentry_url"],
        read_token(cfg["sentry_token_file"]),
        timeout=float(cfg.get("sentry_timeout_seconds", 30.0)),
    )

    adv_client: AdversarialLoopClient | None = None
    cust_priv: LoopPrivateIdentity | None = None
    adv_pub: LoopPublicIdentity | None = None
    if cfg.get("customer_private_identity_file") and cfg.get("adversarial_public_identity_file"):
        cust_priv = LoopPrivateIdentity.from_dict(
            json.loads(Path(cfg["customer_private_identity_file"]).read_text(encoding="utf-8"))
        )
        adv_pub = LoopPublicIdentity.from_dict(
            json.loads(Path(cfg["adversarial_public_identity_file"]).read_text(encoding="utf-8"))
        )
        if cfg.get("adversarial_server_url"):
            adv_client = AdversarialLoopClient(
                cfg["adversarial_server_url"],
                customer_identity=cust_priv,
                adversarial_public=adv_pub,
                ca_cert_file=cfg.get("adversarial_ca_cert_file"),
                client_cert_file=cfg.get("adversarial_client_cert_file"),
                client_key_file=cfg.get("adversarial_client_key_file"),
            )

    # Resolve active grant automatically if grant_id not hardcoded
    target_id = str(cfg["target_id"])
    grant_id = cfg.get("grant_id")
    grant_rev = cfg.get("grant_revision")
    if not grant_id or not grant_rev:
        grants = [
            g
            for g in sentry.grants()
            if target_id in (g.get("targets") or []) and g.get("status", "active") == "active"
        ]
        if not grants:
            raise RuntimeError(f"No active Sentry grant found for target {target_id!r}")
        best = max(grants, key=lambda g: int(g.get("revision") or 0))
        grant_id = str(best["grant_id"])
        grant_rev = int(best["revision"])

    provider_name = str(cfg.get("provider", "openai")).strip()
    api_key_file = str(cfg.get("provider_api_key_file") or "").strip()
    if api_key_file:
        default_env_map = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "google": "GEMINI_API_KEY",
            "kimi": "KIMI_API_KEY",
            "codex": "OPENAI_API_KEY",
        }
        env_var = str(
            cfg.get("provider_api_key_env") or default_env_map.get(provider_name, "OPENAI_API_KEY")
        ).strip()
        key_val = read_token(api_key_file)
        if env_var and key_val:
            os.environ[env_var] = key_val

    raw_auth_path = cfg.get("provider_auth_path") or (
        cfg.get("codex_auth_path") if provider_name == "codex" else ""
    ) or ""
    auth_path = Path(raw_auth_path).expanduser().resolve() if str(raw_auth_path).strip() else None

    raw_model = str(cfg.get("model", "gpt-5.4")).strip()
    if provider_name == "kimi" and raw_model.lower().startswith("kimi-"):
        raw_model = raw_model[5:].lower()

    if not cfg.get("workbench_socket"):
        raise RuntimeError("workbench_socket is required: commands a model chooses run in the workbench, never here")
    defaults = Shape()
    shape = Shape(
        readers=int(cfg.get("team_readers", defaults.readers)),
        read_minutes=int(cfg.get("team_read_minutes", defaults.read_minutes)),
        read_calls=int(cfg.get("team_read_calls", defaults.read_calls)),
        cross_check_minutes=int(cfg.get("team_cross_check_minutes", defaults.cross_check_minutes)),
        cross_check_calls=int(cfg.get("team_cross_check_calls", defaults.cross_check_calls)),
        max_engineers=int(cfg.get("team_max_engineers", defaults.max_engineers)),
        concurrent=int(cfg.get("team_concurrent", defaults.concurrent)),
        engineer_calls=int(cfg.get("team_engineer_calls", defaults.engineer_calls)),
        engineer_warn=int(cfg.get("team_engineer_warn", defaults.engineer_warn)),
        revise_engineers=int(cfg.get("team_revise_engineers", defaults.revise_engineers)),
    )
    synth_settings = SynthesizerSettings(
        state_dir=Path(cfg["state_dir"]).resolve(),
        cases_dir=Path(cfg["cases_dir"]).resolve(),
        providers_yaml=Path(cfg["providers_yaml"]).resolve(),
        provider_auth_path=auth_path,
        workbench_socket=Path(cfg["workbench_socket"]).resolve(),
        provider=provider_name,
        model=raw_model,
        effort=str(cfg.get("effort", "high")),
        desired_mode=str(cfg.get("desired_mode", "enforce")),
        duration_seconds=int(cfg.get("duration_seconds", 3600)),
        allow_site_wide_patches=bool(cfg.get("allow_site_wide_patches", False)),
        shape=shape,
        operator_notes=_text_file(cfg.get("operator_notes_file"), "operator_notes_file"),
        operator_benign=_benign_samples(cfg.get("benign_samples_file")),
        api_schema=_json_file(cfg.get("api_schema_file"), "api_schema_file"),
        check_previews_per_hour=int(cfg.get("check_previews_per_hour", 24)),
    )
    max_inspect = int(cfg.get("sentry_max_inspect_bytes", DEFAULT_MAX_INSPECT_BYTES))
    # Sentry's own matcher, run here and nowhere else. Without one that reads exact request bytes
    # nothing may be decided, so the run stops before any model is asked anything.
    matcher = SentryMatcher(str(cfg.get("sentry_match_bin", "sentry-match")), max_inspect_bytes=max_inspect)
    matcher.check_available()

    applier_cfg = ApplierConfig(
        grant_id=str(grant_id),
        grant_revision=int(grant_rev),
        gateway_url=str(cfg["gateway_url"]),
        desired_mode=synth_settings.desired_mode,
        max_rounds=int(cfg.get("max_rounds", 3)),
        max_concurrent_validations=int(cfg.get("max_concurrent_validations", 1)),
        verify_live_before_patch=bool(cfg.get("verify_live_before_patch", True)),
        confirm_detection_live=bool(cfg.get("confirm_detection_live", True)),
        verify_tls=bool(cfg.get("verify_tls", True)),
        host_header_override=cfg.get("host_header_override"),
        bypass_max_duration_seconds=int(
            args.bypass_seconds
            if args.bypass_seconds is not None
            else cfg.get("bypass_max_duration_seconds", 1800)
        ),
        on_exhausted_bypass=str(cfg.get("on_exhausted_bypass", "keep")),
        sentry_max_inspect_bytes=max_inspect,
        accept_availability_costs=bool(cfg.get("accept_availability_costs", False)),
        renew_margin_seconds=int(cfg.get("renew_margin_seconds", 600)),
        keep_alive_seconds=float(cfg.get("keep_alive_seconds", 60.0)),
        preview_wait_seconds=float(cfg.get("preview_wait_seconds", 900.0)),
        validation_retries=int(cfg.get("validation_retries", 1)),
    )

    # Load or obtain FindingsBundle (or load checkpoint when --resume is given)
    runs_dir = synth_settings.state_dir / "runs"
    resume_run_id: str | None = None
    accept_costs: list[str] = []
    bundle: FindingsBundle | None = None
    if args.cmd == "renew":
        applier = LoopApplier(sentry=sentry, synthesizer=SynthesizerEngine(synth_settings, sentry, matcher), cfg=applier_cfg,
                              receipts_dir=synth_settings.state_dir / "receipts", runs_dir=runs_dir)
        print(json.dumps({"loop_run_id": args.run, "renewed": await applier.renew_run(str(args.run).strip())}, indent=2))
        return 0
    if args.cmd == "accept":
        # Accepting a cost is taking the run up again with that decision made.
        resume_run_id = str(args.run).strip()
        loaded_ckpt = RunCheckpoint.load(runs_dir, resume_run_id)
        bundle = loaded_ckpt.bundle
        waiting = [name for name, snap in loaded_ckpt.installed.items() if snap.awaiting_operator]
        held_back = [name for name, item in loaded_ckpt.accepted_texts.items() if '"availability_costs"' in item["text"]]
        accept_costs = list(args.defense) or sorted(set(waiting) | set(held_back))
        if unknown := [name for name in accept_costs if name not in loaded_ckpt.accepted_texts]:
            raise RuntimeError(f"run {resume_run_id} has no defence named {unknown}: it has {sorted(loaded_ckpt.accepted_texts)}")
    elif args.resume:
        resume_run_id = str(args.resume).strip()
        loaded_ckpt = RunCheckpoint.load(runs_dir, resume_run_id)
        bundle = loaded_ckpt.bundle
    elif args.discover:
        if adv_client is None:
            raise RuntimeError("adversarial_server_url and Loop identities are required for --discover")
        discovery_seconds = int(
            args.discovery_seconds
            if args.discovery_seconds is not None
            else cfg.get("discovery_max_duration_seconds", 0)
        )
        bundle = adv_client.run_discovery(
            target_id=target_id,
            target_url=str(cfg["target_url"]),
            scope_notes=cfg.get("scope_notes"),
            max_duration_seconds=discovery_seconds,
            no_taste_checkpoints=bool(cfg.get("discovery_no_taste_checkpoints", False)),
            no_skill_checkpoints=bool(cfg.get("discovery_no_skill_checkpoints", True)),
        )
    elif args.remote_attempt_dir:
        if adv_client is None:
            raise RuntimeError("adversarial_server_url and Loop identities are required for --remote-attempt-dir")
        bundle = adv_client.extract_existing_attempt(
            attempt_dir=args.remote_attempt_dir,
            target_id=target_id,
        )
    elif args.sealed_envelope:
        if cust_priv is None or adv_pub is None:
            raise RuntimeError("Loop identities are required for --sealed-envelope")
        env = json.loads(Path(args.sealed_envelope).read_text(encoding="utf-8"))
        opened = open_loop_envelope(
            envelope=env,
            recipient=cust_priv,
            expected_sender=adv_pub,
            expected_payload_type=FORMAT_FINDINGS_BUNDLE,
        )
        bundle = FindingsBundle.from_dict(opened["body"])
    else:
        p = Path(args.findings_json)
        if p.suffix == ".jsonl":
            proofs = [
                ExploitProof.from_dict(json.loads(line))
                for line in p.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            bundle = FindingsBundle(
                engagement_id="local",
                attempt_id="local",
                target_id=target_id,
                base_url=str(cfg["target_url"]),
                extracted_at="",
                summary=f"Loaded {len(proofs)} finding(s) from {p.name}",
                findings=tuple(proofs),
            )
        else:
            bundle = FindingsBundle.from_dict(json.loads(p.read_text(encoding="utf-8")))

    bundle.validate()
    if bundle.target_id != target_id:
        raise RuntimeError(f"the findings bundle is for target {bundle.target_id!r}; this configuration is for {target_id!r}")

    engine = SynthesizerEngine(synth_settings, sentry, matcher)
    await engine.start()
    try:
        applier = LoopApplier(
            sentry=sentry,
            synthesizer=engine,
            cfg=applier_cfg,
            adversarial_client=adv_client,
            receipts_dir=synth_settings.state_dir / "receipts",
            runs_dir=runs_dir,
        )
        receipts = await applier.process_findings_bundle(bundle, resume_run_id=resume_run_id, accept_costs=accept_costs)
    finally:
        await engine.stop()

    output = {
        "target_id": bundle.target_id,
        "engagement_id": bundle.engagement_id,
        "loop_run_id": applier.run_id,
        "findings_count": len(bundle.findings),
        "states": {r.finding_id: r.final_state for r in receipts},
        # What is the operator's to decide: each patch that waits for them, by the command that accepts it. A finding
        # may have another patch enforced meanwhile, so this is asked of the defences and not read off the findings' states.
        "awaiting_operator": sorted(f"drost-loop accept --config {args.config} --run {applier.run_id} --defense {item['defense']}"
                                    for item in applier.awaiting()),
        "receipts": [r.sealed() for r in receipts],
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
