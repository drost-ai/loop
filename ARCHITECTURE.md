# Drost Loop — System Architecture & Contracts

This document specifies the architecture, trust boundaries, the Synthesizer team, the checks, and the versioned contracts of **Drost Loop** (`github.com/drost-ai/loop`, Apache-2.0).

---

## 1. High-Level Topology

```mermaid
flowchart LR
    subgraph VALIDATION["Adversarial Validation Plane (Optional Remote or VPC Peer)"]
        ADV["Validation Controller (mTLS :9443)"]
        PROOF["Findings & Bypass Verdicts"]
        ADV --> PROOF
    end

    subgraph CUSTOMER["Customer Defense Plane (Docker Compose / VPC / Edge)"]
        GW["Drost Sentry Gateway (hit_only Shield Mode)"]
        PLAT["Drost Sentry Platform (:8443)"]
        APP["Protected Web Application"]
        SYNTH["Drost Loop: Synthesizer team (Tess Core), its checks, and the Applier"]
        WB["Networkless Workbench (network_mode: none)"]

        GW -->|"Traffic that no policy denies"| APP
        GW <-->|"Policy Set & Hit-Only Signals"| PLAT
        SYNTH <-->|"Unix Socket (/run/workbench/workbench.sock): exec, read, write"| WB
        SYNTH <-->|"Scoped Standing Grant API"| PLAT
        SYNTH -->|"Replays of the bundle's own requests"| GW
    end

    SYNTH <-->|"TLS 1.3 mTLS + Sealed Envelopes (Ed25519 + X25519 + ChaCha20-Poly1305)"| ADV
```

Drost Loop also runs standalone (`--findings-json` or `--sealed-envelope`) without a connection to a validation controller. Patches are then installed and reported `enforced_unverified`: nothing attacked them again.

---

## 2. Trust Boundaries

A finding is hostile data. Its paths, parameters, bodies and response excerpts come from an application under attack, and its titles and notes from an adversarial tool. Any of it may be written to look like an instruction. What is built from it is installed on a production gateway. Two rules follow.

**Nothing a model chooses runs, and nothing a model names is opened, where the credentials are.** Two containers ([compose.yaml](compose.yaml)):

1. **`synthesizer`** (`uid 10001`, read-only rootfs, `cap_drop: ALL`) holds the model provider's credential, the scoped Sentry token and the customer's Loop identity. It runs the [Tess Core](https://github.com/drost-ai/tess-core) sessions of the team, the team board, Loop's checks, Sentry's matcher, and the `LoopApplier`. A session is offered its own tools and no others: Tess Core's built-in tools, which would act in this container, are never offered.
2. **`workbench`** (`uid 10002`, `network_mode: none`, read-only rootfs, `cap_drop: ALL`) has no credentials and no network. It serves three operations over `/run/workbench/workbench.sock`, each confined to one case folder: run a command, read a file, write a file. Whatever a command starts is killed when it returns. It has `python3`, `jq`, `ripgrep`, `gawk` and `sentry-match` for the team's own experiments.

**Nothing that decides anything depends on something the team could have written.**

- The findings bundle is held in memory from the moment it is received and verified. The project folder the team reads is written from it and never read back. In the containers it is owned by the Synthesizer's user and cannot be written by the workbench's.
- A case folder has a name that cannot be guessed and is made fresh; a folder that already exists is refused.
- The check that admits a defence (section 4) runs in the `synthesizer` container. The requests it tests against are built from the bundle in memory, as exact bytes. The defence files are fetched from the workbench as bytes and parsed strictly.
- The team board is a file in the `synthesizer` container's state. An entry is by the member the harness says it is by, and no entry is ever changed.
- A reader's quotation is looked for in Loop's own copy of the file it cites.

---

## 3. The Synthesizer Team

One engagement is worked by one team ([drost_loop/team/](drost_loop/team/)), in the shape of the board team of MECS Engineer: readers, their cross-check, a board, then engineers and a team board.

### 3.1 What the team is given

`project/` in the case folder: the brief (`task.md`), the bundle, each proof, the exact bytes of every request body, each proof's requests as `sentry-match` samples, and `grounding/`: the grant and its limits, the route shapes Sentry has seen (methods, paths, parameter names, content types; never a value), and the controls already installed. Where Sentry gave nothing, the file says so.

### 3.2 Reading

Readers (two by default; one for a bundle of one finding) work blind to each other. Each reads everything and writes rows to `team/rows/reader-N.jsonl`:

- `defence`: one root cause that needs a defence, with every finding that shares it, where the payload travels (route, location, name, encoding), what legitimate requests carry there, and whether it can be patched at the edge;
- `constraint`: something every defence must respect;
- `open_question`: something the evidence does not settle.

Every row cites its sources with a quotation. When a reader ends its turn, Loop checks its file: the form of each row, that every finding of the bundle is in a defence row, and that every quotation is in the file it cites. A file that does not pass goes back to the reader with the reasons, a bounded number of times.

### 3.3 Cross-check and the board

Each reader then answers every row the others wrote, from the evidence: `agree`, `disagree`, `not_applicable` or `cannot_tell`, with what it opened to decide and which of its own rows are about the same thing. Loop checks that every row was answered.

Code ([team/board.py](drost_loop/team/board.py)) then builds the board. Two rows are put in one group only when each row's writer named the other's row first as its counterpart; looser links are kept as cross-references. Nothing is merged, ranked or decided: every reader's version and every answer is kept, and a group is flagged when readers disagree. A group that holds a `defence` row is a unit of work. The board is written to `project/board/` (`index.md`, `board.json`, `board.md`).

### 3.4 Engineering

Engineers get the same instructions and choose their own work. There is no lead.

- **The team board** ([team/whiteboard.py](drost_loop/team/whiteboard.py)) has four tools: `team_show`, `team_claim`, `team_post` (`finding`, `decision`, `output`, `problem`, `request`) and `team_done`. A claim names the defence groups it takes, and a group is claimed by one engineer in a pass.
- **Staggered starts.** An engineer is started only when the one before has claimed, so it chooses against a board that shows what everyone before it took. Another is started only while defence groups are unclaimed, up to `team_max_engineers`, with `team_concurrent` at work at once.
- **The last engineer.** When more than one has built, a last engineer starts after all the others have finished. It builds nothing new: it tests the whole set and repairs it.
- **Budgets.** Each engineer has a budget of model calls. Every tool result ends with the count. At `team_engineer_warn` it is told to wrap up, and at `team_engineer_calls` it is stopped.
- **Deliverables are files.** One `output/defenses/<name>.json` for each root cause (`drost.loop.defense-file.v1`): the findings it covers, its class, a detection rule, a virtual patch or `null`, the rationale and what it rests on. `output/unaddressed.json` lists findings that could be given nothing, with the reason. No tool takes a predicate as an argument.
- **`check_defenses`** is Loop's own check (section 4), which an engineer may ask for at any time.

When the engineers have finished, Loop runs the check. What does not pass goes back to the last engineer with the report, a bounded number of times. What still does not pass is not installed, and the findings only it covered are reported `not_addressed` with the reasons.

### 3.5 Revision

After a validation (section 5), a smaller team (`team_revise_engineers`, the last of them testing the revised set) works on the same team board, in a new pass. It is given the verdicts, the requests that got past a defence as exact bytes and as matcher samples, and the defence files as they are installed.

A revision changes only what the validation calls for. Loop compares the output with what is installed: a defence may change only if it covers a bypassed finding, as installed or as now written. Other changes go back to the last engineer to be undone, and whatever is still changed after that is not installed: the installed defence stays as it is. A revised defence must also match a request of every sequence that got past it.

---

## 4. The Check That Decides

[team/checks.py](drost_loop/team/checks.py), with Sentry's own compiler and matcher ([matcher.py](drost_loop/matcher.py)), in the `synthesizer` container. Of every defence file it requires:

- the file parses strictly: an unknown field or a value of the wrong kind refuses it, and nothing is repaired, renamed or dropped;
- both predicates compile, within the grant's limits on clauses and on body bytes inspected;
- the detection rule matches at least one request of the exploit sequence of every finding the defence covers, and the virtual patch does too;
- the virtual patch matches no benign control of any finding in the bundle;
- the virtual patch names a route, and not the prefix `/`: a deny for the whole site is never installed, because the requests a patch is tested against stand only for the routes the findings are on;
- in a revision, both match a request of every sequence that got past the defence;
- Sentry's impact preview, asked live, accepts the patch with no protected route and no operator-labelled benign request in it;
- its detection rule has a name of its own.

And of the set: every finding is covered by a defence that passes, or is listed in `unaddressed.json`.

A request body that arrived as text with U+FFFD in it, and no exact bytes, was binary on the wire and lost its bytes on the way: an emitter that does not send `body_base64` produces these. The text is valid UTF-8 and the real body was not, which is exactly what a body pattern cannot see. So such a request is tested twice: as the text that arrived, and with every U+FFFD put back as a byte that is not text. A patch must stop the exploit in both forms and spare the benign control in both. The brief tells the team which requests these are, and the finding's receipt says that the attack's exact bytes were never seen.

It fails closed. `sentry-match` must be present, must answer, and must report that it reads exact request bytes (`sentry-match -features`); otherwise the run stops before any model is asked anything. Requests are given to it with their bodies as bytes, so a binary upload is matched as the gateway would see it. Its report says, for each request, the matcher's outcome and why a clause could not be decided (`body:invalid_utf8`, `body:over_budget`, `query:...`).

What it proves is bounded. It tests a defence against the requests in the bundle. It does not show that a patch stops every variant of the attack, or spares every legitimate request the application receives. In `hit_only` mode Sentry has no traffic baseline to say what share of real traffic a patch touches, so the bundle's benign controls, the operator's labelled samples and the protected scope are all that stand for legitimate use.

---

## 5. Installation, Validation and Receipts

[applier.py](drost_loop/applier.py). No model takes part.

**Before anything is installed**, every benign control of the bundle is replayed through the gateway, so that a control Sentry already blocks is not later blamed on a new patch.

**Each defence is installed on its own**, and a failure stays with it:

1. A detection rule (`POST /v1/detection-rules`). Sentry cites one finding for a control: Loop cites the defence's first finding with its proof digest, and names every finding the defence covers in the reason.
2. A defence without a patch stops here (`detect_only`). Its finding's exploit is replayed once (`confirm_detection_live`) so that the rule's incident can be seen.
3. Sentry's impact preview. Protected scope or an operator-labelled benign request in it refuses the patch (`rejected_impact`).
4. The patch in `simulate` mode. This checks that Sentry admits the action under the grant and that the gateway takes the policy; it changes no traffic and is not a soak. With `desired_mode: simulate` the defence stops here (`simulated_only`).
5. Enforcement, as a renewal (`renews`) of the simulated action: the next revision of the same policy, in one step.
6. A check on the wire. Every request of the covered findings' exploit sequences that the matcher says the patch matches is replayed and must be denied by this patch's own policy, at its current revision. The gateway says which policy denied: its own answers carry `Sentry-Origin: sentry` and `Sentry-Decision: deny; policy=<id>; revision=<n>`. A 403 without them is the application's own and counts for nothing, and a deny by another policy is recorded as that. Every benign control is replayed; one that this patch's policy denies, and that nothing denied before, takes the patch off again (`rejected_impact`).

When the receipts are written, Sentry is asked how each action stands: its state, and the result of Sentry's own verification probes through the gateway. That is recorded as Sentry's word (`sentry_verification`), beside what Loop saw.

**Validation.** For every finding with an enforced patch, Drost Adversarial is asked to attack it again (`run_bypass_verification`) and returns a `BypassVerdict`. The verdicts of a round are a `ValidationReport`.

**Revision.** If any finding was bypassed and rounds remain (`max_rounds`), the team revises (3.5). A revised defence is installed as the renewal of the action that is in force, so the old patch is superseded as the new one goes in; its new detection rule is installed before the old one is revoked. A revision that cannot be installed leaves the installed defence exactly as it was. Only the findings of defences that changed are attacked again.

**After the last round**, a patch Drost Adversarial still gets past stays in force (`on_exhausted_bypass: keep`, the default): it still stops what it stops, and may cover findings that held. With `revoke` it is taken off and its detection rule stays.

### 5.1 What a receipt's `final_state` means

| State | What was observed |
|---|---|
| `enforced_verified` | The patch is enforced, the finding's own exploit was denied at the gateway by this patch's policy, Sentry's own verification did not fail, and Drost Adversarial returned `shield_held`. |
| `enforced_unverified` | The patch is enforced. Its validation reached no verdict (`inconclusive`, no answer, or no controller configured), or the patch's policy did not deny every replay (another policy did, or there was no answer), or Sentry's own verification failed. |
| `enforced_bypassed` | The patch is enforced and partial: after the last round Drost Adversarial still gets past it. |
| `simulated_only` | The patch is installed in simulate mode, as configured. It changes no traffic. |
| `detect_only` | A detection rule only. Nothing blocks. |
| `rejected_impact` | The patch was refused or taken off because it would touch protected scope or legitimate requests. |
| `not_addressed` | No defence that passes Loop's check covers the finding. The receipt gives the reason. |
| `aborted` | An error stopped the work. The receipt says what is still on Sentry. |

A receipt is written to `<state_dir>/receipts/` with `receipt_digest`, the SHA-256 of the canonical JSON of its other fields. One `engagement-<run>.json` beside them lists every defence as installed, every validation, the team's final message and Loop's check report.

---

## 6. Versioned Contracts

All in [drost_loop/contracts.py](drost_loop/contracts.py) and [drost_loop/envelope.py](drost_loop/envelope.py), with strict parsing: an unknown field is refused.

### 6.1 Shared with Drost Adversarial

**`drost.loop.exploit-proof.v1` (`ExploitProof`)**: `finding_id`, `target_id`, `base_url`, `title`, `vuln_class`, `cwe`, `severity`, `root_cause_notes`, `payload_carriers` (`location`, `name`, `notes`), `exploit_sequence` and `benign_controls` (lists of HTTP exchanges), `impact_summary`, `oob_callback_nonce`, `source_attempt_id`, `source_commit`, `occurred_at`, `secret_redaction_checked`.

An HTTP exchange is `method`, `path`, `raw_query` or a `query` map, `headers`, `content_type`, `body`, `expected_status`, `expected_body_contains`, `expected_header_contains`, and optionally **`body_base64`**: the request body as exact bytes in standard base64. A JSON string cannot hold a binary body. When `body_base64` is given it is the body, and `body` is at most a readable rendering. The field is left out when empty, so a proof that does not use it reads, writes and digests exactly as before. An emitter must give `body_base64` for any body that is not valid UTF-8 text: without it, the bytes Loop tests and replays are not the bytes of the attack.

**`drost.loop.findings-bundle.v1` (`FindingsBundle`)**: `engagement_id`, `attempt_id`, `target_id`, `base_url`, `extracted_at`, `summary`, `findings`. Every finding must be for the bundle's target and have its own id.

**`drost.loop.bypass-verdict.v1` (`BypassVerdict`)**: `finding_id`, `round`, `engagement_id`, `attempt_id`, `target_id`, `base_url`, `evaluated_at`, `verdict` (`shield_held` | `shield_bypassed` | `inconclusive`), `variants_tested_count`, `blocked_examples`, `winning_bypass_sequence` (required when bypassed), `bypass_technique_summary`.

### 6.2 Loop's own

**`drost.loop.defense-file.v1`**: what the team writes, one file for each defence: `defense`, `groups`, `findings`, `patchability_class`, `detection_rule` (`rule_name`, `severity`, `detection_class`, `predicate`, `reason`), `virtual_patch` (`predicate`, `reason`) or `null`, `rationale`, `bypass_resistance_notes`, `assumptions`.

**`drost.loop.defense-spec.v2` (`DefenseSpec`)**: a defence file once accepted: `defense_id`, `name`, `revision`, `finding_ids`, `proof_digests` (by finding), `group_ids`, `target_id`, `patchability_class`, `detection_rule`, `virtual_patch` (with `desired_mode` and `duration_seconds`), `rationale`, `bypass_resistance_notes`, `assumptions`, `synthesizer_mode`, `created_at`. One defence covers one or more findings. Its behaviour digest covers everything that decides what it does on the wire; two revisions with the same digest are the same defence.

**`drost.loop.validation-report.v1` (`ValidationReport`)**: `engagement_id`, `target_id`, `round`, and for each finding its `verdict` (a bypass verdict, or `not_validated` with the reason), `defense_name`, `variants_tested`, `technique_summary`, `winning_bypass_sequence`, `attempt_id`.

**`drost.loop.verification-receipt.v2` (`VerificationReceipt`)**: `loop_run_id`, `engagement_id`, `finding_id`, `proof_digest`, `target_id`, `final_state`, `defense_id`, `defense_name`, `defense_revision`, `defense_finding_ids`, `group_ids`, `patchability_class`, `detection_rule_id`, `action_id`, `action_mode` and `action_state` (the action in force now), `sentry_verification` (Sentry's own probes), `incident_id`, `impact_preview_id`, `impact_preview_state`, `protected_violations`, `offline_check` (what the matcher said), `live_check` (what the gateway did), `validations` (one for each round), `synthesizer_model_calls`, `notes`, `completed_at`.

### 6.3 `drost.loop.sealed-envelope.v1` (`envelope.py`)

Authenticated, confidential transport envelope over TLS 1.3 mTLS:

- **Identities (`drost.loop.public-identity.v1` / `drost.loop.private-identity.v1`):** Raw 32-byte `Ed25519` signing key + raw 32-byte `X25519` key-agreement key encoded as unpadded `base64url`.
- **Inner Signature:** `Ed25519` over newline-delimited `"drost.loop.sig.v1"`, `payload_type`, `envelope_id`, `sender_key_id`, `recipient_key_id`, `issued_at`, and canonical JSON `body`.
- **Outer AEAD:** Ephemeral `X25519` ECDH $\rightarrow$ `HKDF-SHA256` (`length=44`, `salt = eph_pub || recipient_pub`, `info = "drost.loop.envelope.v1"`) $\rightarrow$ `ChaCha20-Poly1305` (`32`-byte key, `12`-byte nonce) with header AAD `"drost.loop.sealed-envelope.v1:<envelope_id>:<sender_key_id>:<recipient_key_id>"`.

---

## 7. What Loop Needs of Drost Sentry

Drost Loop pairs with [Drost Sentry](https://github.com/drost-ai/sentry) configured with `capture_mode: "hit_only"`:

- **Pre-forward evaluation** of `gateway.request_deny` actions and custom detection rules, including bounded request-body inspection (`payload_bytes.v1`), without writing routine traffic to disk.
- **Route shapes** (`GET /v1/targets/{target}/route-shapes`): methods, canonical paths, status distribution and the names of query parameters. Never a value.
- **`renews`** on an action request: the next revision of the same policy, which may change the mode and the predicate, with the renewed action superseded in the same step.
- **The gateway's own account of a deny**: `Sentry-Origin: sentry` and `Sentry-Decision: deny; policy=<id>; revision=<n>` on the response, and `policy_id` and `policy_revision` on the action.
- **An impact preview that leaves `hit_only` records out of its baseline.** A `hit_only` gateway records only what a control matched, so those records are not a traffic sample. A Sentry from before that change counts them: once a few attacks have been recorded, a patch that matches them is refused with `impact_limit_exceeded`, which stops a revision from being installed.
- **A grant and a target that allow acting without a baseline.** In `hit_only` mode every enforced patch has unknown impact. The grant needs `on_insufficient_baseline: allow`, and the target's `limits.max_unknown_impact_controls` must be at least the number of patches kept in force at once, plus one while a revision is being installed.
- **`sentry-match`** (`cmd/sentry-match`) with `-features` reporting `body_base64`, `conditions`, `indeterminate_reason` and `query_map_encoding`: Sentry's compiler, canonicaliser and matcher, taking a sample's body as exact bytes and saying why a clause could not be decided.

Sentry's predicates do not parse request bodies and have no negation. A defence for a payload inside a multipart or JSON body matches bytes of the whole body, and a constraint on what a field may be is written as a search for what it may not contain. The Synthesizer's instructions say so ([team/prompts/sentry.md](drost_loop/team/prompts/sentry.md)).
