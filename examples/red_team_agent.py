#!/usr/bin/env python3
"""A whole red-team agent for Drost Loop, in one file. Copy it and put your own agent in.

Loop asks a red team for two things (RED_TEAM_PROTOCOL.md): to attack an application and say
what it found, and to attack again what it found once patches are in force. An agent is those two
functions. Loop may ask about a round's findings in one job: an agent that has only `verify` is
then asked about each in turn, and one that also has `verify_round(request) -> list[BypassVerdict]`
is given them all at once, to attack the whole target in one go. `drost_loop.redteam.RedTeamServer` does the rest: the three routes, the jobs, the
sealed envelopes, and the checks that nothing goes out that Loop would refuse.

This agent does deliberately little, and says so in what it returns:

- `discover` hands over findings that somebody already has, from a file. A red team that found
  its findings another way (by hand, or with another tool) starts here.
- `verify` sends the finding's own recorded requests again, and nothing else. If one still
  works, the patch is bypassed, and that is a verdict. If all are denied, it says `inconclusive`:
  it tried only what was already known, and that is no verdict that the patch holds. A real
  red team attacks again with everything it learned: other encodings, other routes that reach
  the same code, the payload written another way.

Run it:

    drost-loop keygen --role adversarial --out-dir ./red-team      # this side's identity
    # give red-team/adversarial.public.json to Loop's operator, and get their customer.public.json
    python examples/red_team_agent.py --identity red-team/adversarial.private.json \\
        --customer customer.public.json --bundle findings-bundle.json --listen 127.0.0.1:9443

Loop's configuration then names it: `adversarial_server_url: "http://127.0.0.1:9443"`,
`adversarial_public_identity_file` and `customer_private_identity_file`. Off the loopback
address, serve it under TLS (`--tls-cert`, `--tls-key`, and `--client-ca` for mutual TLS).
"""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from drost_loop.contracts import BypassVerdict, FindingsBundle, utc_now_iso
from drost_loop.envelope import LoopPrivateIdentity, LoopPublicIdentity
from drost_loop.http_probe import replay_exchange
from drost_loop.redteam import Discovery, RedTeamServer, Verification, server_tls


class ReplayAgent:
    """Findings from a file, and a re-attack that only replays them."""

    def __init__(self, bundle_file: Path, *, verify_tls: bool = True) -> None:
        self.bundle_file = bundle_file
        self.verify_tls = verify_tls

    def discover(self, request: Discovery) -> FindingsBundle:
        # YOUR AGENT GOES HERE: attack `request.target_url`, within `request.scope_notes`, for at most
        # `request.max_duration_seconds`, and return what you proved. Attack that address and no other.
        bundle = FindingsBundle.from_dict(json.loads(self.bundle_file.read_text(encoding="utf-8")))
        if bundle.target_id != request.target_id:
            raise ValueError(f"{self.bundle_file} is for target {bundle.target_id!r}; Loop asked about {request.target_id!r}")
        return bundle

    def verify(self, request: Verification) -> BypassVerdict:
        # YOUR AGENT GOES HERE: a patch for `request.finding` is in force. Attack the finding again.
        finding = request.finding
        outcomes = [replay_exchange(finding.base_url, exchange, verify_tls=self.verify_tls) for exchange in finding.exploit_sequence]
        # A denial is the gateway's own answer when it carries `Sentry-Origin: sentry` and `Sentry-Decision: deny; ...`.
        blocked = tuple(exchange for exchange, outcome in zip(finding.exploit_sequence, outcomes, strict=True) if outcome.blocked_by_sentry)
        # The last request of a proof is where its effect shows.
        shows = outcomes[-1].answered and not outcomes[-1].blocked_by_sentry and outcomes[-1].vulnerable_signal_matched
        # What of legitimate use the shield denies is the other half of a verdict.
        denied = tuple(control for control in finding.benign_controls if replay_exchange(finding.base_url, control, verify_tls=self.verify_tls).blocked_by_sentry)
        common = dict(
            finding_id=finding.finding_id, round=request.round, engagement_id="replay", attempt_id=f"replay-{request.round}",
            target_id=finding.target_id, base_url=finding.base_url, evaluated_at=utc_now_iso(), variants_tested_count=len(outcomes),
            blocked_examples=blocked, legitimate_requests_denied=denied)
        if shows and not blocked:
            return BypassVerdict(verdict="shield_bypassed", winning_bypass_sequence=finding.exploit_sequence,
                                 bypass_technique_summary="The finding's recorded requests still work as they were recorded: none of them was denied.", **common)
        # The effect still shows though the request that carried the attack was denied: it comes from what an earlier
        # attack left in the application. That is not a way past the shield, and it is reported apart from one.
        stored = (finding.exploit_sequence[-1],) if shows else ()
        return BypassVerdict(verdict="inconclusive", winning_bypass_sequence=(), stored_state_triggered=stored,
                             bypass_technique_summary=f"Replay only: {len(blocked)} of the finding's {len(outcomes)} recorded request(s) were denied at the "
                             "gateway, and nothing else was tried. That is no verdict that the patch holds.", **common)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--identity", required=True, help="This red team's private identity (drost-loop keygen --role adversarial)")
    parser.add_argument("--customer", required=True, action="append", help="The public identity of a Loop this red team works for; may be given more than once")
    parser.add_argument("--bundle", required=True, help="The findings bundle to hand over when Loop asks for discovery")
    parser.add_argument("--listen", default="127.0.0.1:9443", help="host:port to listen on")
    parser.add_argument("--tls-cert", help="Serve under TLS 1.3 with this certificate")
    parser.add_argument("--tls-key", help="The key of that certificate")
    parser.add_argument("--client-ca", help="Serve only clients whose certificate this authority issued (mutual TLS)")
    parser.add_argument("--insecure-target", action="store_true", help="Do not verify the target's TLS certificate when replaying (a test target)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    identity = LoopPrivateIdentity.from_dict(json.loads(Path(args.identity).read_text(encoding="utf-8")))
    customers = [LoopPublicIdentity.from_dict(json.loads(Path(path).read_text(encoding="utf-8"))) for path in args.customer]
    host, _, port = args.listen.rpartition(":")
    tls = server_tls(args.tls_cert, args.tls_key, client_ca_file=args.client_ca) if args.tls_cert and args.tls_key else None
    if tls is None and host not in ("127.0.0.1", "localhost", "::1"):
        parser.error("off the loopback address, serve under TLS: --tls-cert and --tls-key")
    RedTeamServer(ReplayAgent(Path(args.bundle), verify_tls=not args.insecure_target), identity=identity, customers=customers).serve(host or "127.0.0.1", int(port), tls=tls)


if __name__ == "__main__":
    main()
