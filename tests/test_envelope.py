"""The sealed envelope is the same in both languages: what Python seals Node opens, and what Node seals Python opens."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from drost_loop.adversarial_client import (
    EXTRACTION_WAIT_HEADROOM_SECONDS,
    AdversarialLoopClient,
    AdversarialLoopError,
)
from drost_loop.envelope import generate_loop_identity, open_loop_envelope, seal_loop_envelope


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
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


def test_adversarial_client_extraction_headroom_and_transient_poll_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Extraction wait budget covers the 2x1260s server retry budget and retries transient status blips."""
    assert EXTRACTION_WAIT_HEADROOM_SECONDS >= 2520.0
    _, adv_pub = generate_loop_identity("adversarial", key_id="adv-node-02")
    cust_priv, _ = generate_loop_identity("customer", key_id="cust-app-02")
    client = AdversarialLoopClient(
        "https://adversarial.example.invalid:9443",
        customer_identity=cust_priv,
        adversarial_public=adv_pub,
    )

    calls: list[str] = []

    def fake_sealed_post(path: str, payload_type: str, body: dict, expected_reply_type: str) -> dict:
        calls.append(path)
        if path == "/v1/loop/jobs":
            return {"job_id": "job_test_01", "status": "running"}
        if len(calls) <= 3:
            raise AdversarialLoopError("Transport error on /v1/loop/jobs/status: temporary reset")
        return {"job_id": "job_test_01", "status": "completed"}

    monkeypatch.setattr(client, "_sealed_post", fake_sealed_post)
    res = client._submit_and_wait({"action": "extract_existing_attempt"}, poll_interval=0.01, max_wait_seconds=5.0)
    assert res["status"] == "completed"
    assert len(calls) == 4
