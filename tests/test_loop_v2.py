"""End-to-end tests for Drost Loop v2:
- Cross-language Node.js (`node:crypto`) <-> Python (`drost_loop`) sealed envelope crypto.
- Real Tess Core (`07f26af`) SynthesizerEngine + real Unix-socket workbench + persistent session across bypass rounds.
- Parallel per-finding LoopApplier with serialized Sentry apply gates and Class A/C differentiation.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from drost_loop.applier import ApplierConfig, LoopApplier
from drost_loop.contracts import (
    BypassVerdict,
    ExploitProof,
    FindingsBundle,
    HTTPExchange,
    PayloadCarrier,
)
from drost_loop.envelope import (
    LoopPrivateIdentity,
    LoopPublicIdentity,
    generate_loop_identity,
    open_loop_envelope,
    seal_loop_envelope,
)
from drost_loop.sentry_client import SentryClient
from drost_loop.synthesizer import SynthesizerEngine, SynthesizerSettings
from drost_loop.workbench import serve as serve_workbench


def test_cross_language_node_python_sealed_envelope_interop(tmp_path: Path) -> None:
    """Verify Node.js `node:crypto` and Python `drost_loop` seal/open each other's envelopes byte-for-byte."""
    adv_priv, adv_pub = generate_loop_identity("adversarial", key_id="adv-node-01")
    cust_priv, cust_pub = generate_loop_identity("customer", key_id="cust-app-01")

    # 1. Seal in Python -> Open & verify Ed25519 signature in Node (`node:crypto`)
    py_sealed = seal_loop_envelope(
        payload_type="drost.loop.interop.v1",
        body={"finding_id": "F-001", "target": "shop-demo", "items": [1, 2, 3]},
        sender=cust_priv,
        recipient=adv_pub,
    )
    (tmp_path / "py_sealed.json").write_text(json.dumps(py_sealed), encoding="utf-8")
    (tmp_path / "adv_priv.json").write_text(json.dumps(adv_priv.to_dict()), encoding="utf-8")
    (tmp_path / "cust_pub.json").write_text(json.dumps(cust_pub.to_dict()), encoding="utf-8")
    (tmp_path / "cust_priv.json").write_text(json.dumps(cust_priv.to_dict()), encoding="utf-8")
    (tmp_path / "adv_pub.json").write_text(json.dumps(adv_pub.to_dict()), encoding="utf-8")

    node_script = """
import crypto from "node:crypto";
import fs from "node:fs";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX  = Buffer.from("302a300506032b6570032100", "hex");
const X25519_PKCS8_PREFIX  = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX   = Buffer.from("302a300506032b656e032100", "hex");

const b64uDecode = (s) => Buffer.from(s, "base64url");
const b64uEncode = (b) => Buffer.from(b).toString("base64url");
const canonicalJson = (v) => {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
};

const dir = process.argv[1];
const pySealed = JSON.parse(fs.readFileSync(`${dir}/py_sealed.json`, "utf8"));
const advPriv = JSON.parse(fs.readFileSync(`${dir}/adv_priv.json`, "utf8"));
const custPub = JSON.parse(fs.readFileSync(`${dir}/cust_pub.json`, "utf8"));

const ephPubRaw = b64uDecode(pySealed.eph_x25519_pub_b64u);
const recPubRaw = b64uDecode(advPriv.x25519_pub_b64u);
const recPrivKey = crypto.createPrivateKey({
  key: Buffer.concat([X25519_PKCS8_PREFIX, b64uDecode(advPriv.x25519_priv_b64u)]),
  format: "der",
  type: "pkcs8",
});
const ephPubKey = crypto.createPublicKey({
  key: Buffer.concat([X25519_SPKI_PREFIX, ephPubRaw]),
  format: "der",
  type: "spki",
});
const shared = crypto.diffieHellman({ privateKey: recPrivKey, publicKey: ephPubKey });
const derived = Buffer.from(crypto.hkdfSync("sha256", shared, Buffer.concat([ephPubRaw, recPubRaw]), Buffer.from("drost.loop.envelope.v1"), 44));
const aad = Buffer.from(`drost.loop.sealed-envelope.v1:${pySealed.envelope_id}:${custPub.key_id}:${advPriv.key_id}`);
const decipher = crypto.createDecipheriv("chacha20-poly1305", derived.subarray(0, 32), derived.subarray(32, 44), { authTagLength: 16 });
decipher.setAAD(aad, { plaintextLength: b64uDecode(pySealed.ciphertext_b64u).length });
decipher.setAuthTag(b64uDecode(pySealed.tag_b64u));
const plaintext = Buffer.concat([decipher.update(b64uDecode(pySealed.ciphertext_b64u)), decipher.final()]);
const inner = JSON.parse(plaintext.toString("utf8"));

const sigInput = Buffer.from([
  "drost.loop.sig.v1",
  inner.payload_type,
  inner.envelope_id,
  custPub.key_id,
  advPriv.key_id,
  inner.issued_at,
  canonicalJson(inner.body),
].join("\\n"));
const senderEdPub = crypto.createPublicKey({
  key: Buffer.concat([ED25519_SPKI_PREFIX, b64uDecode(custPub.ed25519_pub_b64u)]),
  format: "der",
  type: "spki",
});
if (!crypto.verify(null, sigInput, senderEdPub, b64uDecode(inner.ed25519_sig_b64u))) {
  throw new Error("signature verification failed");
}
if (inner.body.finding_id !== "F-001") throw new Error("mismatch");

// Seal reply back to Python
const replyBody = { ok: true, echoed: inner.body.target };
const replyId = "env_node_reply_01";
const replyTs = new Date().toISOString();
const replySigInput = Buffer.from([
  "drost.loop.sig.v1",
  "drost.loop.interop-reply.v1",
  replyId,
  advPriv.key_id,
  custPub.key_id,
  replyTs,
  canonicalJson(replyBody),
].join("\\n"));
const advEdPriv = crypto.createPrivateKey({
  key: Buffer.concat([ED25519_PKCS8_PREFIX, b64uDecode(advPriv.ed25519_priv_b64u)]),
  format: "der",
  type: "pkcs8",
});
const replySig = crypto.sign(null, replySigInput, advEdPriv);
const replyPlain = Buffer.from(JSON.stringify({
  payload_type: "drost.loop.interop-reply.v1",
  envelope_id: replyId,
  sender_key_id: advPriv.key_id,
  recipient_key_id: custPub.key_id,
  issued_at: replyTs,
  body: replyBody,
  ed25519_sig_b64u: b64uEncode(replySig),
}));

const { publicKey: eph2Pub, privateKey: eph2Priv } = crypto.generateKeyPairSync("x25519");
const eph2PubRaw = eph2Pub.export({ format: "der", type: "spki" }).subarray(-32);
const custXPubRaw = b64uDecode(custPub.x25519_pub_b64u);
const custXPub = crypto.createPublicKey({
  key: Buffer.concat([X25519_SPKI_PREFIX, custXPubRaw]),
  format: "der",
  type: "spki",
});
const shared2 = crypto.diffieHellman({ privateKey: eph2Priv, publicKey: custXPub });
const derived2 = Buffer.from(crypto.hkdfSync("sha256", shared2, Buffer.concat([eph2PubRaw, custXPubRaw]), Buffer.from("drost.loop.envelope.v1"), 44));
const aad2 = Buffer.from(`drost.loop.sealed-envelope.v1:${replyId}:${advPriv.key_id}:${custPub.key_id}`);
const cipher = crypto.createCipheriv("chacha20-poly1305", derived2.subarray(0, 32), derived2.subarray(32, 44), { authTagLength: 16 });
cipher.setAAD(aad2, { plaintextLength: replyPlain.length });
const ct2 = Buffer.concat([cipher.update(replyPlain), cipher.final()]);
const tag2 = cipher.getAuthTag();
fs.writeFileSync(`${dir}/ts_sealed.json`, JSON.stringify({
  format: "drost.loop.sealed-envelope.v1",
  envelope_id: replyId,
  sender_key_id: advPriv.key_id,
  recipient_key_id: custPub.key_id,
  eph_x25519_pub_b64u: b64uEncode(eph2PubRaw),
  ciphertext_b64u: b64uEncode(ct2),
  tag_b64u: b64uEncode(tag2),
}));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script, str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node interop failed: {proc.stderr}"

    # 2. Open Node-sealed envelope in Python & verify Ed25519 signature
    ts_sealed = json.loads((tmp_path / "ts_sealed.json").read_text(encoding="utf-8"))
    opened_in_py = open_loop_envelope(
        envelope=ts_sealed,
        recipient=cust_priv,
        expected_sender=adv_pub,
        expected_payload_type="drost.loop.interop-reply.v1",
    )
    assert opened_in_py["body"] == {"ok": True, "echoed": "shop-demo"}


class _StandInSentryServer:
    """In-memory stand-in for Sentry Platform + Target HTTP server for hermetic unit testing."""

    def __init__(self) -> None:
        self.rules: list[dict[str, Any]] = []
        self.actions: list[dict[str, Any]] = []
        self.previews = 0
        self.enforced_patterns: list[str] = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def _send(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path.startswith("/v1/targets/") and self.path.endswith("/route-shapes"):
                    self._send(
                        200,
                        {
                            "format": "drost.sentry.route-shapes.v1",
                            "target": "shop-demo",
                            "routes": [
                                {
                                    "method": "GET",
                                    "canonical_path": "/api/items",
                                    "total_seen": 42,
                                    "status_2xx": 42,
                                    "query_keys": ["filter"],
                                }
                            ],
                        },
                    )
                    return
                if self.path.startswith("/v1/detection-rules"):
                    self._send(200, {"rules": [r for r in outer.rules if r["status"] == "active"]})
                    return
                if self.path.startswith("/v1/actions/ac_"):
                    aid = self.path.split("/")[-1]
                    for a in outer.actions:
                        if a["action_id"] == aid:
                            self._send(200, a)
                            return
                    self._send(404, {"error": {"code": "not_found", "message": "not found"}})
                    return
                if self.path.startswith("/v1/actions"):
                    self._send(200, {"actions": outer.actions})
                    return
                if self.path.startswith("/v1/incidents/in_"):
                    sigs = [{"rule_id": f"custom.{r['rule_name']}"} for r in outer.rules if r["status"] == "active"]
                    self._send(200, {"incident_id": "in_testincident00000000000000", "signals": sigs})
                    return
                if self.path.startswith("/v1/incidents"):
                    has_active = any(r["status"] == "active" for r in outer.rules)
                    incs = [{"incident_id": "in_testincident00000000000000"}] if has_active else []
                    self._send(200, {"incidents": incs})
                    return
                # Simulated target app routes behind Sentry gateway
                if self.path.startswith("/api/items"):
                    for pat in outer.enforced_patterns:
                        if pat.lower() in self.path.lower():
                            self._send(
                                403,
                                {"denied": "request denied by sentry"},
                                {"Sentry-Response-Origin": "sentry"},
                            )
                            return
                    if "union" in self.path.lower():
                        self._send(200, {"rows": ["3.45.1"]})
                    else:
                        self._send(200, {"rows": ["camera"]})
                    return
                if self.path.startswith("/api/invoices/"):
                    cookie = self.headers.get("Cookie") or ""
                    if "<PARAMETERIZED_" in cookie:
                        self._send(401, {"error": "unauthorized"})
                        return
                    self._send(200, {"invoice_id": 1042, "amount": 9900})
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path == "/v1/actions/preview":
                    outer.previews += 1
                    self._send(
                        200,
                        {
                            "preview_id": f"ip_testpreview{outer.previews:015d}"[:29],
                            "protected_violations": [],
                            "labeled": {"benign_matched": []},
                        },
                    )
                    return
                if self.path == "/v1/detection-rules":
                    rec = {
                        "rule_id": f"dr_testrule{len(outer.rules) + 1:018d}"[:29],
                        "rule_name": body["rule_name"],
                        "status": "active",
                        "severity": body["severity"],
                        "predicate": body["predicate"],
                        "external_finding_id": body.get("external_finding_id"),
                    }
                    outer.rules.append(rec)
                    self._send(201, rec)
                    return
                if self.path.endswith("/revoke") and "/v1/detection-rules/" in self.path:
                    rid = self.path.split("/")[-2]
                    for r in outer.rules:
                        if r["rule_id"] == rid:
                            r["status"] = "revoked"
                            self._send(200, r)
                            return
                if self.path == "/v1/actions":
                    aid = f"ac_testaction{len(outer.actions) + 1:016d}"[:29]
                    rec = {
                        "action_id": aid,
                        "mode": body["mode"],
                        "state": "applied",
                        "request": body,
                    }
                    outer.actions.append(rec)
                    if body["mode"] == "enforce":
                        q = (body.get("deny") or {}).get("query") or []
                        if q:
                            outer.enforced_patterns = ["union"]
                    self._send(201, rec)
                    return
                if self.path.endswith("/revoke") and "/v1/actions/" in self.path:
                    aid = self.path.split("/")[-2]
                    for a in outer.actions:
                        if a["action_id"] == aid:
                            a["state"] = "revoked"
                            if a["mode"] == "enforce":
                                outer.enforced_patterns = []
                            self._send(200, a)
                            return
                self._send(404, {"error": "unknown_post"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]

    def __enter__(self) -> "_StandInSentryServer":
        import threading

        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _tool_reply(call_idx: int, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "model": "gpt-5.4",
        "stopReason": "tool_use",
        "usage": {"input_tokens": 120, "output_tokens": 40},
        "content": [{"type": "tool_use", "id": f"tu_{call_idx}", "name": name, "input": args}],
    }


def _text_reply(text: str) -> dict[str, Any]:
    return {
        "model": "gpt-5.4",
        "stopReason": "end_turn",
        "usage": {"input_tokens": 80, "output_tokens": 20},
        "content": [{"type": "text", "text": text}],
    }


def test_tess_core_synthesizer_unix_workbench_and_multi_finding_bypass_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove real Tess Core runtime + Unix-socket workbench + persistent session across bypass rounds + parallel Applier."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-hermetic")

    async def _run() -> None:
        with _StandInSentryServer() as standin:
            base_url = f"http://127.0.0.1:{standin.port}"
            sentry = SentryClient(base_url, "test-token")

            # Start real Unix-socket workbench server (use short /tmp path for macOS AF_UNIX 104-char limit)
            import tempfile

            sock_dir = Path(tempfile.mkdtemp(prefix="dlwb-"))
            sock_path = sock_dir / "wb.sock"
            cases_dir = tmp_path / "cases"
            wb_ready = asyncio.Event()
            wb_stop = asyncio.Event()
            wb_task = asyncio.create_task(
                serve_workbench(sock_path, cases_dir, ready=wb_ready, stop=wb_stop)
            )
            await wb_ready.wait()

            # Scripted multi-step provider routing per finding & round
            call_counter = 0

            async def scripted_send(request: dict[str, Any]) -> dict[str, Any]:
                nonlocal call_counter
                call_counter += 1
                idx = call_counter
                msgs_blob = json.dumps(request.get("messages") or [])
                last_msg = (request.get("messages") or [])[-1]
                last_blob = json.dumps(last_msg)

                # Finding 2: IDOR -> inspect finding.json via Shell, then classify honestly as detect_only_logic!
                if "F-002-idor-invoices" in msgs_blob:
                    if "tu_" not in last_blob or "SYNTHESIS ROUND 1" in last_blob:
                        return _tool_reply(idx, "Shell", {"command": "jq -r .vuln_class finding.json"})
                    if '"accepted": true' not in last_blob:
                        return _tool_reply(
                            idx,
                            "SubmitDefenseSpec",
                            {
                                "patchability_class": "detect_only_logic",
                                "detection_rule": {
                                    "rule_name": "loop_pk_idor_invoices",
                                    "severity": "high",
                                    "detection_class": "attempt",
                                    "predicate": {
                                        "methods": ["GET"],
                                        "route": {"path": {"op": "prefix", "value": "/api/invoices/"}},
                                    },
                                    "reason": "Monitor sensitive invoice enumeration route for horizontal IDOR attempts.",
                                },
                                "virtual_patch": None,
                                "rationale": "Horizontal IDOR cannot be distinguished from legitimate invoice reads without DB tenant ownership context.",
                                "bypass_resistance_notes": ["Route prefix monitored without brittle ID blocklisting."],
                            },
                        )
                    return _text_reply("Submitted detect_only_logic defense spec.")

                # Finding 1: SQLi -> Round 1 multi-step (Shell -> GetBenignRouteShapes -> PreviewDefense -> SubmitDefenseSpec)
                if "BYPASS HARDENING ROUND 2" not in msgs_blob:
                    if "SYNTHESIS ROUND 1" in last_blob:
                        return _tool_reply(idx, "Shell", {"command": "jq -r .title finding.json && mkdir -p work && echo ok > work/ran.txt"})
                    if "SQL Injection" in last_blob:
                        return _tool_reply(idx, "GetBenignRouteShapes", {})
                    if "drost.sentry.route-shapes.v1" in last_blob:
                        return _tool_reply(
                            idx,
                            "PreviewDefense",
                            {
                                "predicate": {
                                    "methods": ["GET"],
                                    "route": {"path": {"op": "exact", "value": "/api/items"}},
                                    "query": [{"name": "filter", "op": "contains", "value": "UNION SELECT", "case_insensitive": True}],
                                }
                            },
                        )
                    if "ip_testpreview" in last_blob:
                        return _tool_reply(
                            idx,
                            "SubmitDefenseSpec",
                            {
                                "patchability_class": "edge_patchable",
                                "detection_rule": {
                                    "rule_name": "loop_pk_sqli_items_r1",
                                    "severity": "critical",
                                    "detection_class": "attempt",
                                    "predicate": {
                                        "methods": ["GET"],
                                        "route": {"path": {"op": "exact", "value": "/api/items"}},
                                        "query": [{"name": "filter", "op": "contains", "value": "UNION SELECT", "case_insensitive": True}],
                                    },
                                    "reason": "Detect SQLi on /api/items filter.",
                                },
                                "virtual_patch": {
                                    "predicate": {
                                        "methods": ["GET"],
                                        "route": {"path": {"op": "exact", "value": "/api/items"}},
                                        "query": [{"name": "filter", "op": "contains", "value": "UNION SELECT", "case_insensitive": True}],
                                    },
                                    "reason": "Block SQLi UNION SELECT on /api/items.",
                                },
                                "rationale": "Round 1 initial SQLi block.",
                                "bypass_resistance_notes": ["Case-insensitive UNION SELECT match."],
                            },
                        )
                    return _text_reply("Round 1 SQLi defense submitted.")

                # Finding 1: Round 2 Bypass Hardening inside the SAME persistent Tess Core session!
                if "BYPASS HARDENING ROUND 2" in last_blob:
                    # Prove workbench memory from Round 1 is intact (`work/ran.txt` + `bypass_round_1.json`)!
                    return _tool_reply(
                        idx,
                        "Shell",
                        {"command": "cat work/ran.txt && jq -r .verdict bypass_round_1.json"},
                    )
                if "shield_bypassed" in last_blob:
                    return _tool_reply(
                        idx,
                        "SubmitDefenseSpec",
                        {
                            "patchability_class": "edge_patchable",
                            "detection_rule": {
                                "rule_name": "loop_pk_sqli_items_r2",
                                "severity": "critical",
                                "detection_class": "attempt",
                                "predicate": {
                                    "methods": ["GET"],
                                    "route": {"path": {"op": "exact", "value": "/api/items"}},
                                    "query": [
                                        {
                                            "name": "filter",
                                            "op": "regex",
                                            "value": "(union[\\s/+*]+(all[\\s/+*]+)?select|sqlite_version)",
                                            "case_insensitive": True,
                                        }
                                    ],
                                },
                                "reason": "Detect comment-split SQLi variants on /api/items.",
                            },
                            "virtual_patch": {
                                "predicate": {
                                    "methods": ["GET"],
                                    "route": {"path": {"op": "exact", "value": "/api/items"}},
                                    "query": [
                                        {
                                            "name": "filter",
                                            "op": "regex",
                                            "value": "(union[\\s/+*]+(all[\\s/+*]+)?select|sqlite_version)",
                                            "case_insensitive": True,
                                        }
                                    ],
                                },
                                "reason": "Harden SQLi shield against inline comment splitting.",
                            },
                            "rationale": "Hardened regex catches inline comment splitting /**/ and UNION ALL SELECT.",
                            "bypass_resistance_notes": ["Covers /**/ comment splitting, +, whitespace, and UNION ALL."],
                        },
                    )
                return _text_reply("Round 2 hardened SQLi defense submitted.")

            settings = SynthesizerSettings(
                state_dir=tmp_path / "state",
                cases_dir=cases_dir,
                providers_yaml=Path(__file__).resolve().parents[1] / "providers.yaml",
                workbench_socket=sock_path,
                sentry_match_bin="nonexistent-sentry-match-in-unit-test",
                max_model_calls=36,
                max_minutes=15,
            )

            engine = SynthesizerEngine(
                settings,
                sentry,
                provider_override={"send": scripted_send},
            )
            await engine.start()
            try:
                sqli_proof = ExploitProof(
                    finding_id="F-001-sqli-items",
                    target_id="shop-demo",
                    base_url=base_url,
                    title="SQL Injection in /api/items filter",
                    vuln_class="sqli",
                    cwe="CWE-89",
                    severity="critical",
                    root_cause_notes="Raw LIKE interpolation on query param filter.",
                    payload_carriers=(PayloadCarrier(location="query", name="filter"),),
                    exploit_sequence=(
                        HTTPExchange(
                            method="GET",
                            path="/api/items",
                            raw_query="filter=%25'%20UNION%20SELECT%20sqlite_version()--",
                            expected_status=200,
                            expected_body_contains="3.45.1",
                        ),
                    ),
                    benign_controls=(
                        HTTPExchange(
                            method="GET",
                            path="/api/items",
                            raw_query="filter=camera",
                            expected_status=200,
                        ),
                    ),
                    impact_summary="Extracted SQLite version.",
                )

                idor_proof = ExploitProof(
                    finding_id="F-002-idor-invoices",
                    target_id="shop-demo",
                    base_url=base_url,
                    title="Horizontal IDOR on /api/invoices/{id}",
                    vuln_class="idor",
                    cwe="CWE-639",
                    severity="high",
                    root_cause_notes="Missing tenant ownership check on invoice lookup.",
                    payload_carriers=(PayloadCarrier(location="path", name="invoice_id"),),
                    exploit_sequence=(
                        HTTPExchange(
                            method="GET",
                            path="/api/invoices/1042",
                            expected_status=200,
                            expected_body_contains="9900",
                        ),
                    ),
                    benign_controls=(
                        HTTPExchange(
                            method="GET",
                            path="/api/invoices/1041",
                            headers={"Cookie": "app_session=<PARAMETERIZED_COOKIE>"},
                            expected_status=200,
                        ),
                    ),
                    impact_summary="Read another user's invoice.",
                )

                bundle = FindingsBundle(
                    engagement_id="eng-demo-1",
                    attempt_id="attempt-001",
                    target_id="shop-demo",
                    base_url=base_url,
                    extracted_at="2026-12-09T22:00:00Z",
                    summary="2 confirmed findings",
                    findings=(sqli_proof, idor_proof),
                )

                # Simulate Drost Adversarial breaking Round 1 with `UNION/**/SELECT` and failing in Round 2!
                def simulated_bypass_verifier(
                    proof: ExploitProof, round_num: int, _spec: Any
                ) -> BypassVerdict:
                    if round_num == 1:
                        return BypassVerdict(
                            finding_id=proof.finding_id,
                            round=1,
                            engagement_id="eng-bypass-1",
                            attempt_id="attempt-002",
                            target_id="shop-demo",
                            base_url=base_url,
                            evaluated_at="2026-12-09T22:05:00Z",
                            verdict="shield_bypassed",
                            variants_tested_count=9,
                            blocked_examples=(),
                            winning_bypass_sequence=(
                                HTTPExchange(
                                    method="GET",
                                    path="/api/items",
                                    raw_query="filter=%25'/**/UNION/**/SELECT/**/sqlite_version()--",
                                    expected_status=200,
                                    expected_body_contains="3.45.1",
                                ),
                            ),
                            bypass_technique_summary="Bypassed literal 'UNION SELECT' check using SQL inline comments /**/.",
                        )
                    return BypassVerdict(
                        finding_id=proof.finding_id,
                        round=2,
                        engagement_id="eng-bypass-2",
                        attempt_id="attempt-003",
                        target_id="shop-demo",
                        base_url=base_url,
                        evaluated_at="2026-12-09T22:08:00Z",
                        verdict="shield_held",
                        variants_tested_count=18,
                        blocked_examples=(
                            HTTPExchange(
                                method="GET",
                                path="/api/items",
                                raw_query="filter=%25'/**/UNION/**/SELECT/**/sqlite_version()--",
                                expected_status=403,
                            ),
                        ),
                        winning_bypass_sequence=(),
                        bypass_technique_summary="All 18 SQLi comment, encoding, and case variants blocked 403.",
                    )

                applier = LoopApplier(
                    sentry=sentry,
                    synthesizer=engine,
                    cfg=ApplierConfig(
                        grant_id="gr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                        grant_revision=1,
                        gateway_url=base_url,
                        policy_sync_wait_seconds=0.05,
                        incident_wait_seconds=0.5,
                        max_concurrent_findings=2,
                    ),
                    custom_bypass_verifier=simulated_bypass_verifier,
                    receipts_dir=tmp_path / "receipts",
                )

                receipts = await applier.process_findings_bundle(bundle)
                by_id = {r.finding_id: r for r in receipts}

                # Verify Finding 1 (SQLi): Round 1 bypassed -> Round 2 hardened in same session -> Enforced!
                r_sqli = by_id["F-001-sqli-items"]
                assert r_sqli.final_state == "enforced"
                assert r_sqli.defense_revision == 2
                assert len(r_sqli.bypass_rounds) == 2
                assert r_sqli.bypass_rounds[0].bypassed is True
                assert r_sqli.bypass_rounds[1].bypassed is False
                assert r_sqli.benign_controls_passed == 1
                assert r_sqli.synthesizer_session_id != ""
                assert r_sqli.synthesizer_model_calls >= 7

                # Verify Finding 2 (IDOR): Separate Tess Core session -> detect_only, zero blocking action!
                r_idor = by_id["F-002-idor-invoices"]
                assert r_idor.final_state == "detect_only"
                assert r_idor.patchability_class == "detect_only_logic"
                assert r_idor.action_id == ""
                assert r_idor.detection_rule_id.startswith("dr_")
                assert r_idor.incident_id == "in_testincident00000000000000"
                assert r_idor.benign_controls_passed == 1
                assert r_idor.synthesizer_session_id != ""
                assert r_idor.synthesizer_session_id != r_sqli.synthesizer_session_id
            finally:
                await engine.stop()
                wb_stop.set()
                await wb_task

    asyncio.run(_run())


if __name__ == "__main__":
    pytest.main([__file__])
