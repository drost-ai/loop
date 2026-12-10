# Drost Loop

**Drost Loop** is an autonomous defense-synthesis and runtime virtual-patching plane owned by **Trinity Cloud Inc. dba Drost**. It ingests machine-readable vulnerability proofs, synthesizes bespoke application-specific detections and traffic-verified runtime shields for [Drost Sentry](https://github.com/drost-ai/sentry), and coordinates closed-loop bypass verification—without waiting on human code-review cycles or recording routine benign traffic to disk.

> **Core Loop:** Validate $\rightarrow$ Prove $\rightarrow$ Synthesize $\rightarrow$ Impact-Preview $\rightarrow$ Bypass-Verify $\rightarrow$ Enforce $\rightarrow$ Auto-Retire on Code Fix

Python 3.12+ · Linux and macOS · Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md))

---

## Why Drost Loop Exists

Application security has historically suffered from two disconnected failure modes:

1. **Discovery without immediate protection:** Even when autonomous validation discovers a real vulnerability in hours, engineering teams still need days or weeks to review, test, stage, and deploy a root-cause code change—and do not blindly merge AI-generated patches into sensitive application logic.
2. **Static signatures without application truth:** Generic WAF rule sets guess attack patterns in advance without knowing an application's specific routes, parameter carriers, or legitimate traffic shapes, forcing operators to choose between easy bypasses and production false positives.

Drost Loop inverts runtime defense by using **verified exploit proofs** as the compiler input for **route- and carrier-specific detections and virtual patches**.

---

## Architecture Highlights

- **Persistent Agentic Synthesis on [Tess Core](https://github.com/drost-ai/tess-core):** Spawns one dedicated, persistent Tess Core session per `finding_id` (`max_model_calls=36`, `max_minutes=15` per round). If a bypass verification round evades Round 1's shield, Round 2 resumes inside the exact same session with full memory of prior predicates, benign controls, and the evasion trace.
- **Two-Container Hostile-Data Isolation:** HTTP transcripts, payload strings, and target responses are treated as untrusted, prompt-injection-capable data. Commands executed by the Synthesizer model's `Shell` tool never run inside the `synthesizer` process holding model credentials or Sentry tokens—they run over a Unix domain socket inside a separate `network_mode: none`, read-only `workbench` container bundling `sentry-match`.
- **Exact Engine Parity via `sentry-match`:** Before a `DefenseSpec` can be accepted, it is mechanically compiled and tested inside the workbench against Sentry's exact `http-canon.v1` canonicalizer and RE2 complexity budgets, verifying 100% match on the exploit sequence and 0% false positives on benign controls.
- **Model-Free Mechanical Applier (`LoopApplier`):** Enforces target scoping, standing-grant bounds, protected-route carve-outs, and serialized `Preview` $\rightarrow$ `Simulate` $\rightarrow$ `Benign Control Check` $\rightarrow$ `Enforce` transitions outside the LLM, emitting an immutable SHA-256 `VerificationReceipt` per finding.
- **Honest Patchability Taxonomy:** Distinguishes `edge_patchable` (`Class A`) and `structural_guard` (`Class B`) findings from stateful business-logic flaws (`detect_only_logic` / `Class C`, such as horizontal IDOR), emitting bespoke behavioral detection rules for `Class C` without fabricating brittle stateless blocks.
- **Signed & Sealed mTLS Transport:** Cross-plane communication with an adversarial validation controller uses TLS 1.3 client-certificate mTLS wrapping `Ed25519`-signed, ephemeral-`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` sealed envelopes (`drost.loop.sealed-envelope.v1`).

---

## Quickstart

### 1. Local Installation

```bash
git clone https://github.com/drost-ai/loop.git
cd loop
uv sync
uv run pytest -v
```

### 2. Generate Cryptographic Identities (for Remote Validation Transport)

```bash
uv run drost-loop keygen --role customer --out-dir ./secrets
uv run drost-loop keygen --role adversarial --out-dir ./secrets
```

### 3. Configure Providers & Runtime

Drost Loop supports standard [Tess Core](https://github.com/drost-ai/tess-core) model providers configured in [providers.yaml](providers.yaml) (`openai`, `anthropic`, `google`, `kimi`, and `codex`) via environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `KIMI_API_KEY`), `provider_api_key_file`, or an optional `provider_auth_path`.

Copy [examples/loop-config.example.json](examples/loop-config.example.json) into your secrets directory and adjust `target_id`, `target_url`, `gateway_url`, and `sentry_url`.

### 4. Run with Docker Compose (Two-Container Isolation)

```bash
docker build -t drost-loop:0.2.0 .

# Start the networkless workbench daemon
LOOP_SECRETS_DIR=/path/to/secrets docker compose up -d workbench

# Synthesize and enforce shields from a local findings bundle
LOOP_SECRETS_DIR=/path/to/secrets \
OPENAI_API_KEY="$OPENAI_API_KEY" \
docker compose run --rm synthesizer \
  run --config /run/loop-secrets/loop-config.json \
  --findings-json /run/loop-secrets/findings.jsonl
```

When paired with a Drost Adversarial validation controller over mTLS, pass `--discover` (or `--remote-attempt-dir <dir>`) to execute closed-loop discovery, synthesis, enforcement, and multi-round bypass verification automatically.

---

## Documentation

- [VISION.md](VISION.md) — Product thesis, patchability taxonomy (`Class A` / `Class B` / `Class C`), and non-negotiable safety invariants.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Component boundaries, hostile-data isolation, wire schemas (`drost.loop.*`), and shield lifecycle state machine.
- [LICENSING.md](LICENSING.md) — Apache-2.0 license scope, trademark terms, and third-party notices.

## Related Open-Source Repositories

- [Drost Sentry (`drost-ai/sentry`)](https://github.com/drost-ai/sentry) — Wire-speed inline HTTP security gateway (`hit_only` Shield Mode, dynamic detection rules, virtual patches, and `sentry-match`).
- [Tess Core (`drost-ai/tess-core`)](https://github.com/drost-ai/tess-core) — Zero-dependency pure-Python persistent agent runtime powering Drost Synthesizer.

## License

Copyright 2026 Trinity Cloud Inc. dba Drost. Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)).
