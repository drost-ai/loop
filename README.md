# Drost Loop

**Drost Loop** is an autonomous defense-synthesis and runtime virtual-patching plane owned by **Trinity Cloud Inc. dba Drost**. It takes the machine-readable findings of a red-team engagement, has a team of agents turn them into application-specific detection rules and virtual patches for [Drost Sentry](https://github.com/drost-ai/sentry), installs what passes its own checks, and has the red team attack every finding again to say which defences held.

> **The loop:** Prove $\rightarrow$ Read $\rightarrow$ Build $\rightarrow$ Check $\rightarrow$ Install $\rightarrow$ Validate $\rightarrow$ Revise

Python 3.12+ · Linux and macOS · Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md))

---

## Why Drost Loop Exists

Application security has historically suffered from two disconnected failure modes:

1. **Discovery without immediate protection:** Even when autonomous validation discovers a real vulnerability in hours, engineering teams still need days or weeks to review, test, stage, and deploy a root-cause code change—and do not blindly merge AI-generated patches into sensitive application logic.
2. **Static signatures without application truth:** Generic WAF rule sets guess attack patterns in advance without knowing an application's specific routes, parameter carriers, or legitimate traffic shapes, forcing operators to choose between easy bypasses and production false positives.

Drost Loop uses **verified exploit proofs** as the input for **route- and carrier-specific detections and virtual patches**, and treats a defence as proven only when the red team that found the flaw could not get past it.

---

## How It Works

1. **Drost Adversarial** finishes an engagement and sends a findings bundle: for each finding, the exact requests that exploit it and legitimate requests that must keep working. A request body is carried as exact bytes where text cannot hold it.
2. **Readers** (agents on [Tess Core](https://github.com/drost-ai/tess-core)), blind to each other, each read the whole bundle and everything Sentry says of the target. Each writes one sourced row for every root cause that needs a defence, and the readers then check each other's rows against the evidence. Code lays the rows side by side as **the board**. No model merges or decides between them. The board's defence groups are the units of work: findings that share a root cause share a group.
3. **Engineers** start a few at a time, each after the one before has claimed. Each claims groups of the board on a shared **team board**, builds one detection rule and, where it is safe, one virtual patch for each root cause, and posts what the others need. As many are started as there are groups to claim, up to a limit. The last one starts when the rest have finished and tests the whole set.
4. **Loop checks the result itself**, outside the workbench, with Sentry's own compiler and matcher. It tries each defence against the exact requests of the bundle and against requests it makes from them: the attack hidden behind a large file or sent in the other form encoding, and the legitimate upload at a realistic size. A defence that does not pass is not installed.
5. **Sentry applies** what passed: a detection rule, then the patch in simulate mode, then its promotion to enforce. Loop replays the bundle's own requests through the gateway: the exploit must be denied by that patch's own policy, which the gateway names in its answer, and a legitimate request that the patch now denies takes it off. A patch that can only close the hole by denying some legitimate requests says so, stays in simulate mode, and waits for the operator to accept that.
6. **Drost Adversarial attacks every finding again** and returns a verdict for each. A verdict counts only if the patch was in force, unchanged, from before the attack to after it. Where a finding was bypassed, the team revises its defences, the revision replaces the installed patch in one step, and the findings it covers are attacked again. Defences whose findings all held are not touched.
7. Each finding gets a **receipt** that says what was observed, and what the state alone does not say: what the patch costs legitimate use, what is known to be left open, and when it expires.

---

## Architecture Highlights

- **A team, not a session per finding.** Every member sees the whole bundle. Findings that share a root cause get one defence, and two defences never collide on one route and field, because the work is divided on a shared board before anyone builds.
- **Two-container hostile-data isolation.** Findings are untrusted, prompt-injection-capable data. Every command a model chooses, and every file a model names, is run or opened in a separate `network_mode: none` `workbench` container that holds no credentials. The `synthesizer` container holds the model credentials and the Sentry token, and runs only Loop's own code there.
- **The deciding check is Loop's, not the team's.** `sentry-match` is Sentry's canonicaliser, compiler and matcher as a program. Loop runs it in its own container, over predicates read strictly from the team's files and requests built from the bundle in memory. It fails closed: a missing matcher, or one that cannot read exact request bytes, stops the run before any model is asked anything.
- **A model-free applier (`LoopApplier`).** Scoping to the target and the standing grant, Sentry's impact preview, the simulate-then-enforce sequence, the replays through the gateway and the rollback are all outside the models. Promotion and replacement use Sentry's `renews`, so there is no moment in which an old patch is gone and its replacement is not there.
- **Receipts that do not overstate.** `enforced_verified` means a patch is enforced and in force, the finding's own exploit was denied at the gateway by that patch's policy, Sentry's own probes did not contradict it, Drost Adversarial returned `shield_held` against the very actions that are in force, and no request that got past in an earlier round is left unstopped. Anything less has its own state. A patch the red team still gets past after the last round is `enforced_bypassed`: it stays in force and is said to be partial. Each receipt is written with the SHA-256 of its content.
- **The operator decides what is the operator's.** A defence declares the legitimate requests its patch denies. Loop does not enforce such a patch until the operator accepts that (`drost-loop accept`), and never installs a patch for the whole site unless the operator allows one. What the readers could not settle from the evidence is given to the operator as questions, with the result.
- **Checked against what the red team did not send.** A patch that only stops the proof as it was recorded, or only spares the red team's 200-byte test file, does not pass: Loop's check makes the large upload, the padded attack and the other encoding itself.
- **Honest patchability.** `edge_patchable` and `structural_guard` findings get a patch. Flaws that are the same on the wire as legitimate use (`detect_only_logic`, such as horizontal IDOR) get a detection rule and no block. A finding the team could give nothing is reported as `not_addressed`, with the reason.
- **Signed and sealed transport.** Communication with the adversarial controller uses TLS 1.3 mTLS wrapping `Ed25519`-signed, ephemeral-`X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` sealed envelopes (`drost.loop.sealed-envelope.v1`).

- **Predicates that name a field and hold it to a shape.** Sentry judges every occurrence of a header, a query parameter or a field of a multipart, JSON or form body against a positive shape (`not_regex`, `not_equals`) or a length (`longer_than`), and leaves undecided whatever frameworks would read differently.
- **One defence for one root cause on one route, citing every finding it covers.** A flaw that several routes reach gets a defence for each, and the patches of a finding's defences must stop its attack between them.
- **Interruptible.** Every step is checkpointed. `drost-loop run --resume <run_id>` takes a run up again from what it had decided and from what Sentry says is installed: a patch that expired meanwhile is installed again, and an action an interrupted installation left behind is taken off.

### What it does not do

- It does not make free text safe for free. Where a field legitimately holds prose, a pattern that describes attacks is a list, and a red team with several rounds writes the attack another way. What closes the class denies some legitimate text (every value with a quote in it, say). Loop puts that to the operator; it does not decide it.
- It does not search a body beyond Sentry's inspection limit (64 KiB by default, 1 MiB at most). A named field of an upload is decided whatever the upload's size; a literal or a pattern over the body's bytes, and a JSON or form body, are not, and a patch that relies on one either denies larger bodies, which the operator must accept, or is refused.
- It does not prove a patch harmless. A defence is tested against the bundle's legitimate requests, what the operator supplied, and the requests Loop makes from them. In Sentry's `hit_only` mode there is no stored traffic baseline. Every receipt says how many legitimate requests stood for legitimate use, and how large the largest was.
- It does not keep a patch alive. A patch has a lifetime (`duration_seconds`) and then expires. Loop renews it while an engagement runs; afterwards `drost-loop renew` does, when it is run. Loop does not know when the application's source code has been fixed.

---

## Quickstart

### 1. Local Installation

```bash
git clone https://github.com/drost-ai/loop.git
cd loop
uv sync
uv run pytest -v
```

The tests run the whole loop on the real Tess Core runtime with scripted models, and decide with Sentry's real matcher. They build `sentry-match` from a Sentry checkout beside this repository (Go required), or use the one named by `SENTRY_MATCH_BIN`. Without either, the tests that need it are skipped.

One test, `tests/test_real_sentry.py`, runs the whole loop against a real Sentry platform and a real `hit_only` gateway, started from that Sentry checkout (or the one at `SENTRY_REPO`). The others use a stand-in for Sentry's API; this one is what keeps the stand-in honest.

### 2. Generate Cryptographic Identities (for Remote Validation Transport)

```bash
uv run drost-loop keygen --role customer --out-dir ./secrets
uv run drost-loop keygen --role adversarial --out-dir ./secrets
```

### 3. Configure Providers & Runtime

Drost Loop supports standard [Tess Core](https://github.com/drost-ai/tess-core) model providers configured in [providers.yaml](providers.yaml) (`openai`, `anthropic`, `google`, `kimi`, and `codex`) via environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `KIMI_API_KEY`), `provider_api_key_file`, or an optional `provider_auth_path`.

Copy [examples/loop-config.example.json](examples/loop-config.example.json) into your secrets directory and adjust `target_id`, `target_url`, `gateway_url`, and `sentry_url`. The `team_*` keys size the team: readers, the most engineers that build, how many work at once, and each engineer's budget of model calls. `on_exhausted_bypass` is `keep` or `revoke`.

### 4. Run with Docker Compose (Two-Container Isolation)

```bash
docker build -t drost-loop:0.4.1 .

# Start the networkless workbench daemon
LOOP_SECRETS_DIR=/path/to/secrets docker compose up -d workbench

# Take a local findings bundle through the loop
LOOP_SECRETS_DIR=/path/to/secrets \
OPENAI_API_KEY="$OPENAI_API_KEY" \
docker compose run --rm synthesizer \
  run --config /run/loop-secrets/loop-config.json \
  --findings-json /run/loop-secrets/findings-bundle.json
```

The image builds `sentry-match` from Sentry (`SENTRY_REF`) and the build fails if it lacks what Loop relies on: exact request bytes, structured body fields, form bodies, field lengths and long uploads decided part by part. Build it from the Sentry that is deployed: a run stops if the target's Sentry decides bodies with another matcher than the image's. When paired with a Drost Adversarial validation controller over mTLS, pass `--discover` (or `--remote-attempt-dir <dir>`) to run discovery first; with a controller configured, every enforced patch is attacked again. Without one, patches are installed and reported `enforced_unverified`.

What a run leaves under `state_dir`: `receipts/` (one sealed receipt per finding and one summary of the engagement), `runs/` (the run's checkpoint), `traces/` (what every member of the team did, in order) and `boards/` (the SQLite team board).

After a run:

```bash
# Take up a run that was interrupted
drost-loop run --config loop-config.json --resume lr_0123456789abcdef

# Accept what a defence said its patch denies of legitimate use, and enforce it
drost-loop accept --config loop-config.json --run lr_0123456789abcdef --defense <name>

# Renew every patch the run left in force, before it expires (run it on a schedule)
drost-loop renew --config loop-config.json --run lr_0123456789abcdef
```

What the operator can tell Loop beforehand, in the configuration: `operator_notes_file` (what legitimate use looks like and what trade-offs are accepted, in words), `benign_samples_file` (legitimate requests, one a line, that no patch may deny), `api_schema_file` (the application's routes), `accept_availability_costs` and `allow_site_wide_patches` (both off by default). See [ARCHITECTURE.md](ARCHITECTURE.md), section 8.

---

## Documentation

- [VISION.md](VISION.md) — Product thesis, patchability taxonomy (`Class A` / `Class B` / `Class C`), and non-negotiable safety invariants.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Component boundaries, hostile-data isolation, the team, the checks, the contracts (`drost.loop.*`), and what each receipt state means.
- [LICENSING.md](LICENSING.md) — Apache-2.0 license scope, trademark terms, and third-party notices.

## Related Open-Source Repositories

- [Drost Sentry (`drost-ai/sentry`)](https://github.com/drost-ai/sentry) — Inline HTTP security gateway (`hit_only` Shield Mode, dynamic detection rules, virtual patches, and `sentry-match`).
- [Tess Core (`drost-ai/tess-core`)](https://github.com/drost-ai/tess-core) — Pure-Python persistent agent runtime that the Synthesizer team runs on.

## License

Copyright 2026 Trinity Cloud Inc. dba Drost. Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)).
