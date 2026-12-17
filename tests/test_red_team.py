"""The red-team protocol, from both sides: Loop's client, and a red team that is not Drost's.

Loop does not care who its red team is. It asks for two things over three routes, in sealed
envelopes, and reads what comes back by a fixed structure (RED_TEAM_PROTOCOL.md). These tests
put Loop's own client against the reference server any agent can stand behind, and hold the
written contract (the schemas and the examples) to what the code does.
"""
from __future__ import annotations

import contextlib
import dataclasses
import importlib.util
import json
import threading
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from drost_loop import adversarial_client, cli, redteam
from drost_loop.adversarial_client import AdversarialLoopClient, AdversarialLoopError
from drost_loop.contracts import BypassVerdict, ExploitProof, FindingsBundle, HTTPExchange, PayloadCarrier
from drost_loop.envelope import generate_loop_identity, seal_loop_envelope
from drost_loop.redteam import Discovery, RedTeamServer, Refused, Verification, review_bundle

from .helpers import StandIn, shop_bundle
from .test_engagement import run_engagement
from .test_engagement_outcomes import ONE_READER, SHAPED, only, small_team, verdict

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {path.name: json.loads(path.read_text()) for path in sorted((ROOT / "schemas").glob("*.json"))}
REGISTRY = Registry().with_resources([(schema["$id"], Resource.from_contents(schema)) for schema in SCHEMAS.values()])


def conforms(name: str, document: dict) -> list[str]:
    """What the written schema has against a document: nothing, when it conforms."""
    validator = Draft202012Validator(SCHEMAS[name], registry=REGISTRY)
    return [f"{'/'.join(str(part) for part in error.path)}: {error.message}" for error in validator.iter_errors(document)]


class Scripted:
    """A red team that is nobody's product: it returns what it is given, and remembers what it was asked."""

    def __init__(self, bundle: FindingsBundle, said: str = "shield_held") -> None:
        self.bundle, self.said = bundle, said
        self.asked: list[Discovery | Verification] = []

    def discover(self, request: Discovery) -> FindingsBundle:
        self.asked.append(request)
        return self.bundle

    def verify(self, request: Verification) -> BypassVerdict:
        self.asked.append(request)
        return verdict(request.finding, request.round, self.said, request.finding.base_url)


@contextlib.contextmanager
def red_team(agent, *, strangers: bool = False):
    """A red team listening on the loopback address, and Loop's own client for it."""
    theirs, their_public = generate_loop_identity("adversarial")
    mine, my_public = generate_loop_identity("customer")
    server = RedTeamServer(agent, identity=theirs, customers=[] if strangers else [my_public])
    http = server.bind("127.0.0.1", 0)
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, AdversarialLoopClient(f"http://127.0.0.1:{http.server_address[1]}", customer_identity=mine, adversarial_public=their_public), mine
    finally:
        server.close()
        thread.join(5)


def test_loop_asks_any_red_team_for_findings_and_for_a_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole exchange, as Loop makes it: who is there, attack this address, attack this finding
    again. Every message that crosses is what the written contract says it is."""
    crossed: list[tuple[str, dict]] = []
    for module in (adversarial_client, redteam):
        def sealing(*, payload_type, body, _seal=module.seal_loop_envelope, **rest):
            crossed.append((payload_type, json.loads(json.dumps(body))))
            return _seal(payload_type=payload_type, body=body, **rest)
        monkeypatch.setattr(module, "seal_loop_envelope", sealing)

    bundle = shop_bundle("https://shop.example.test")
    agent = Scripted(bundle)
    with red_team(agent) as (server, client, _mine):
        health = client.health()
        assert health["protocol"] == "drost.loop.red-team.v1" and health["actions"] == ["run_discovery", "run_bypass_verification"]
        found = client.run_discovery(target_id="shop-demo", target_url="https://shop.example.test/", scope_notes="the shop, and nothing else",
                                     max_duration_seconds=900, poll_interval=0.02)
        assert found.to_dict() == bundle.to_dict() and found.digest() == bundle.digest()
        said = client.run_bypass_verification(finding=found.finding("F-001"), round_num=2, defense_summary="one patch on the sort key",
                                              max_duration_seconds=600, poll_interval=0.02)
        assert (said.verdict, said.finding_id, said.round) == ("shield_held", "F-001", 2)

    # What the agent was handed: the address to attack and the scope, then the finding and the round. What only
    # Drost's own red team understands arrives as options, which another red team leaves alone.
    asked, again = agent.asked
    assert (asked.target_id, asked.target_url, asked.scope_notes, asked.max_duration_seconds) == ("shop-demo", "https://shop.example.test", "the shop, and nothing else", 900)
    assert set(asked.options) == {"no_taste_checkpoints", "no_skill_checkpoints"}
    assert (again.finding.digest(), again.round, again.defense_summary, again.max_duration_seconds) == (bundle.finding("F-001").digest(), 2, "one patch on the sort key", 600)

    # Every message, against the schema of its kind.
    kinds = {"drost.loop.job-request.v1": "job-request.v1.json", "drost.loop.job-accepted.v1": "job-accepted.v1.json",
             "drost.loop.job-status-request.v1": "job-status-request.v1.json", "drost.loop.job-status-response.v1": "job-status-response.v1.json"}
    assert {kind for kind, _body in crossed} == set(kinds)
    for kind, body in crossed:
        assert conforms(kinds[kind], body) == [], (kind, body.get("action") or body.get("status"))
    assert [body["action"] for kind, body in crossed if kind == "drost.loop.job-request.v1"] == ["run_discovery", "run_bypass_verification"]
    done = [body for kind, body in crossed if kind == "drost.loop.job-status-response.v1" and body["status"] == "completed"]
    assert [sorted(set(body) & {"findings_bundle", "bypass_verdict"}) for body in done] == [["findings_bundle"], ["bypass_verdict"]]


def test_a_red_team_answers_only_the_loop_it_works_for_and_lets_nothing_out_that_loop_would_refuse() -> None:
    bundle = shop_bundle("https://shop.example.test")
    # Somebody whose key the red team does not have is refused in the clear: there is nobody to seal a reply to.
    with red_team(Scripted(bundle), strangers=True) as (_server, client, _mine):
        with pytest.raises(AdversarialLoopError, match="HTTP 403"):
            client.run_discovery(target_id="shop-demo", target_url="https://shop.example.test", poll_interval=0.02)

    with red_team(Scripted(bundle)) as (server, client, mine):
        # An envelope is taken once.
        envelope = seal_loop_envelope(payload_type="drost.loop.job-request.v1", body={"action": "run_discovery", "target_id": "shop-demo", "target_url": "https://x.test"},
                                      sender=mine, recipient=server.identity.public_identity())
        server.submit(envelope)
        with pytest.raises(Refused, match="taken before") as refused:
            server.submit(envelope)
        assert refused.value.status == 409
        # A job that is nobody's, or somebody else's, is not there.
        ask = seal_loop_envelope(payload_type="drost.loop.job-status-request.v1", body={"job_id": "job_of_another"}, sender=mine, recipient=server.identity.public_identity())
        with pytest.raises(Refused, match="no such job"):
            server.status(ask)
        # What the red team cannot do, it says: the job fails, and Loop is told why.
        with pytest.raises(AdversarialLoopError, match="unsupported_action"):
            client.extract_existing_attempt(attempt_dir="/attempts/1", target_id="shop-demo", poll_interval=0.02)
        # A bundle for another target than the one asked about does not leave the red team.
        with pytest.raises(AdversarialLoopError, match="a bundle for target 'shop-demo'; it was asked about 'another-app'"):
            client.run_discovery(target_id="another-app", target_url="https://another.example.test", poll_interval=0.02)

    class Wrong(Scripted):
        def verify(self, request: Verification) -> BypassVerdict:
            return verdict(self.bundle.finding("F-002"), request.round, "shield_held", request.finding.base_url)

    with red_team(Wrong(bundle)) as (_server, client, _mine):
        with pytest.raises(AdversarialLoopError, match="a verdict on 'F-002'; it was asked about 'F-001'"):
            client.run_bypass_verification(finding=bundle.finding("F-001"), round_num=1, defense_summary="", poll_interval=0.02)


def full_exchange() -> HTTPExchange:
    return HTTPExchange(method="POST", path="/api/x", raw_query="a=1", query={"a": "1"}, headers={"Accept": "*/*"}, content_type="application/json",
                        body="{}", expected_status=200, expected_body_contains="ok", expected_header_contains={"x": "y"}, body_base64="e30=")


def test_the_written_structure_is_the_structure_loop_reads() -> None:
    """The schemas are what another red team builds to. A field Loop reads that the schema does not
    name, or the other way round, is a contract that says one thing and a Loop that does another:
    Loop refuses a document with a field it does not know."""
    exchange = full_exchange()
    proof = ExploitProof(finding_id="F-1", target_id="t", base_url="https://t.test", title="x", vuln_class="x", cwe="CWE-1", severity="high",
                         exploit_sequence=(exchange,), impact_summary="x", root_cause_notes="x", payload_carriers=(PayloadCarrier("query", "a", "n"),),
                         benign_controls=(exchange,), oob_callback_nonce="n", source_attempt_id="a", source_commit="c")
    bundle = FindingsBundle(engagement_id="e", attempt_id="a", target_id="t", base_url="https://t.test", extracted_at="2026-12-17T00:00:00Z", summary="s",
                            findings=(proof,), legitimate_use=(exchange,), attack_surface=({"method": "GET", "path": "/api/x", "fields": ["a", {"name": "b", "in": "json"}]},))
    said = BypassVerdict(finding_id="F-1", round=1, engagement_id="e", attempt_id="a", target_id="t", base_url="https://t.test", evaluated_at="2026-12-17T00:00:00Z",
                         verdict="shield_bypassed", variants_tested_count=3, blocked_examples=(exchange,), winning_bypass_sequence=(exchange,),
                         bypass_technique_summary="x", attempt_complete=False, legitimate_requests_denied=(exchange,), stored_state_triggered=(exchange,))
    defs = SCHEMAS["findings-bundle.v1.json"]["$defs"]
    for schema, document in ((defs["exchange"], exchange.to_dict()), (defs["carrier"], dataclasses.asdict(proof.payload_carriers[0])), (defs["proof"], proof.to_dict()),
                             (SCHEMAS["findings-bundle.v1.json"], bundle.to_dict()), (SCHEMAS["bypass-verdict.v1.json"], said.to_dict())):
        assert set(schema["properties"]) == set(document), schema.get("title") or schema["description"][:40]
        assert schema["additionalProperties"] is False
    assert conforms("findings-bundle.v1.json", bundle.to_dict()) == [] and conforms("bypass-verdict.v1.json", said.to_dict()) == []
    # What the schema requires is what Loop cannot read a document without.
    held = {**said.to_dict(), "verdict": "shield_held"}  # a way past must be shown: that rule is tried below
    for cls, schema, document in ((FindingsBundle, SCHEMAS["findings-bundle.v1.json"], bundle.to_dict()), (BypassVerdict, SCHEMAS["bypass-verdict.v1.json"], held),
                                  (ExploitProof, defs["proof"], proof.to_dict()), (HTTPExchange, defs["exchange"], exchange.to_dict())):
        for name in document:
            without = {key: value for key, value in document.items() if key != name}
            try:
                read = cls.from_dict(without)
                if cls is FindingsBundle:
                    read.validate()
                needed = False
            except (KeyError, ValueError):
                needed = True
            assert needed == (name in schema["required"]), (cls.__name__, name)
    # And the rules that are not about one field.
    assert conforms("bypass-verdict.v1.json", {**said.to_dict(), "winning_bypass_sequence": []}) != []
    with pytest.raises(ValueError, match="requires winning_bypass_sequence"):
        BypassVerdict.from_dict({**said.to_dict(), "winning_bypass_sequence": []})
    assert conforms("findings-bundle.v1.json", {**bundle.to_dict(), "surprise": 1}) != []
    with pytest.raises(ValueError, match="unknown fields"):
        FindingsBundle.from_dict({**bundle.to_dict(), "surprise": 1})


def test_the_examples_are_documents_loop_takes(capsys) -> None:
    bundle_file, verdict_file = ROOT / "examples" / "findings-bundle.example.json", ROOT / "examples" / "bypass-verdict.example.json"
    assert conforms("findings-bundle.v1.json", json.loads(bundle_file.read_text())) == []
    assert conforms("bypass-verdict.v1.json", json.loads(verdict_file.read_text())) == []
    assert cli.main(["check-bundle", str(bundle_file), "--target-id", "my-app"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] and [item["finding_id"] for item in out["findings"]] == ["F-001", "F-002"] and out["notes"] == []
    assert cli.main(["check-verdict", str(verdict_file), "--finding-id", "F-001"]) == 0
    assert json.loads(capsys.readouterr().out)["counted_as"] == "shield_held"
    assert cli.main(["check-bundle", str(bundle_file), "--target-id", "another-app"]) == 1
    assert "is for target 'my-app', not 'another-app'" in json.loads(capsys.readouterr().out)["error"]


def test_a_bundle_is_checked_as_loop_reads_it_and_told_what_it_lacks(tmp_path: Path, capsys) -> None:
    """For whoever writes an agent: is this a bundle Loop takes, and what would make it worth more."""
    poor = {"engagement_id": "e", "attempt_id": "a", "target_id": "t", "base_url": "https://t.test", "extracted_at": "", "summary": "",
            "findings": [{"finding_id": "F-1", "target_id": "t", "base_url": "https://other.test", "title": "x", "vuln_class": "x", "severity": "high", "impact_summary": "x",
                          "secret_redaction_checked": False,
                          "exploit_sequence": [{"method": "POST", "path": "/upload", "body": "a file that was not text \ufffd\ufffd"}]}]}
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(poor))
    assert conforms("findings-bundle.v1.json", poor) == []
    assert cli.main(["check-bundle", str(path)]) == 0
    notes = " | ".join(json.loads(capsys.readouterr().out)["notes"])
    for said in ("its base_url (https://other.test) is not the bundle's", "exploit_sequence[0] carry a body as text that has lost bytes", "Give the exact bytes as body_base64",
                 "no benign_controls, and the bundle has no legitimate_use", "no payload_carriers", "no root_cause_notes", "has a body and no content type",
                 "says what answer shows that it worked", "secret_redaction_checked is false", "no attack_surface"):
        assert said in notes, said
    assert review_bundle(FindingsBundle.from_dict(json.loads((ROOT / "examples" / "findings-bundle.example.json").read_text()))) == []
    # What Loop does not take is said, with exit code 1.
    for change, why in (({"findings": []}, "carries no findings"), ({"colour": "red"}, "unknown fields ['colour']"), ({"target_id": "u"}, "is for target 't'; the bundle is for 'u'")):
        path.write_text(json.dumps({**poor, **change}))
        assert cli.main(["check-bundle", str(path)]) == 1
        assert why in json.loads(capsys.readouterr().out)["error"]
    del poor["summary"]
    path.write_text(json.dumps(poor))
    assert cli.main(["check-bundle", str(path)]) == 1 and "missing field 'summary'" in json.loads(capsys.readouterr().out)["error"]
    verdict_path = tmp_path / "verdict.json"
    verdict_path.write_text(json.dumps({**json.loads((ROOT / "examples" / "bypass-verdict.example.json").read_text()), "attempt_complete": False}))
    assert cli.main(["check-verdict", str(verdict_path)]) == 0
    assert json.loads(capsys.readouterr().out)["counted_as"] == "inconclusive"  # nothing past in an attempt that was cut short is no verdict


def test_a_run_validated_by_a_red_team_that_is_not_drosts(tmp_path: Path, sentry_match_bin: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A whole engagement in which the attack that validates each patch comes over the protocol from
    another red team. The example agent only replays the proof: where the patch denies it, it
    says so and claims nothing more, and the finding is enforced and not verified. A red team that
    attacks in earnest and finds no way past makes the same finding verified."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")  # the team's models are scripted: no request leaves
    spec = importlib.util.spec_from_file_location("red_team_agent", ROOT / "examples" / "red_team_agent.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    files = {"defenses/sqli_items_sort.json": SHAPED}
    for name, state in (("replay", "enforced_unverified"), ("in-earnest", "enforced_verified")):
        with StandIn(sentry_match_bin) as standin:
            bundle = only(shop_bundle(standin.url), "F-001")
            bundle_file = tmp_path / f"{name}.json"
            bundle_file.write_text(json.dumps(bundle.to_dict()))
            agent = example.ReplayAgent(bundle_file) if name == "replay" else Scripted(bundle)
            with red_team(agent) as (_server, client, _mine):
                found = client.run_discovery(target_id="shop-demo", target_url=standin.url, poll_interval=0.02)
                assert found.digest() == bundle.digest()
                run = run_engagement(tmp_path / name, standin, sentry_match_bin, found, shape=ONE_READER, programs=small_team(("F-001",), files),
                                     verifier=lambda proof, round_, spec, client=client: client.run_bypass_verification(
                                         finding=proof, round_num=round_, defense_summary=spec.rationale, poll_interval=0.02))
        receipt = run.receipts["F-001"]
        assert receipt.final_state == state, receipt.notes
        if name == "replay":
            (said,) = receipt.validations
            assert said.verdict == "inconclusive" and "Replay only: 1 of the finding's 1 recorded request(s) were denied at the gateway" in said.technique_summary
            assert "Its validation reached no verdict (inconclusive" in receipt.notes


def test_the_envelope_another_implementation_is_tested_against_opens() -> None:
    """The test vector is what somebody writing the envelope in another language checks their work
    against: Loop opens it, verifies it, and finds in it what the file says is there."""
    vector = json.loads((ROOT / "examples" / "sealed-envelope.vector.json").read_text())
    from drost_loop.contracts import canonical_json
    from drost_loop.envelope import LoopPrivateIdentity, LoopPublicIdentity, open_loop_envelope
    recipient = LoopPrivateIdentity.from_dict(vector["recipient_private_identity"])
    sender = LoopPublicIdentity.from_dict(vector["sender_public_identity"])
    inner = open_loop_envelope(envelope=vector["envelope"], recipient=recipient, expected_sender=sender, expected_payload_type="drost.loop.job-request.v1")
    assert inner == vector["opened"] and conforms("job-request.v1.json", inner["body"]) == []
    assert conforms("sealed-envelope.v1.json", vector["envelope"]) == [] and conforms("public-identity.v1.json", vector["sender_public_identity"]) == []
    assert vector["signing_input_utf8"] == "\n".join(["drost.loop.sig.v1", inner["payload_type"], inner["envelope_id"], inner["sender_key_id"], inner["recipient_key_id"],
                                                        inner["issued_at"], canonical_json(inner["body"])])
    # An envelope that was tampered with, or is from somebody else, does not open.
    for change in ({"ciphertext_b64u": vector["envelope"]["ciphertext_b64u"][:-2] + "AA"}, {"envelope_id": "env_other"}, {"sender_key_id": "customer-somebody-else"}):
        with pytest.raises(Exception):  # noqa: B017, PT011  whatever the fault, it is refused
            open_loop_envelope(envelope={**vector["envelope"], **change}, recipient=recipient, expected_sender=sender)
