# Drost Loop — System Architecture & Wire Contracts

This document specifies the architecture, trust boundaries, state transitions, and versioned wire schemas of **Drost Loop** (`github.com/drost-ai/loop`, Apache-2.0).

---

## 1. High-Level Topology

```mermaid
flowchart LR
    subgraph VALIDATION["Adversarial Validation Plane (Optional Remote or VPC Peer)"]
        ADV["Validation Controller (mTLS :9443)"]
        PROOF["Stage 3 Proof & Bypass Extractor"]
        ADV --> PROOF
    end

    subgraph CUSTOMER["Customer Defense Plane (Docker Compose / VPC / Edge)"]
        GW["Drost Sentry Gateway (hit_only Shield Mode)"]
        PLAT["Drost Sentry Platform (:8443)"]
        APP["Protected Web Application"]
        SYNTH["Drost Loop Synthesizer + Applier (Tess Core)"]
        WB["Networkless Workbench (network_mode: none + sentry-match)"]

        GW -->|"Allowlisted / Clean Traffic"| APP
        GW <-->|"Policy Set & Hit-Only Signals"| PLAT
        SYNTH <-->|"Unix Socket (/run/workbench/workbench.sock)"| WB
        SYNTH <-->|"Scoped Standing Grant API"| PLAT
        SYNTH -->|"Benign Control & Shield Probes"| GW
    end

    SYNTH <-->|"TLS 1.3 mTLS + Sealed Envelopes (Ed25519 + X25519 + ChaCha20-Poly1305)"| ADV
```

Drost Loop also operates completely standalone (`--findings-json` or `--sealed-envelope`) without a live network connection to an upstream validation controller.

---

## 2. Two-Container Hostile-Data Isolation

Exploit transcripts, query strings, headers, and HTTP response excerpts originate from untrusted network surfaces and must be treated as hostile prompt-injection vectors.

Drost Loop enforces a strict two-container privilege separation ([compose.yaml](compose.yaml)):

1. **`synthesizer` Container (`uid 10001`, read-only rootfs, `cap_drop: ALL`):**
   - Runs the [Tess Core](https://github.com/drost-ai/tess-core) runtime (`SynthesizerEngine`) and the deterministic model-free `LoopApplier`.
   - Holds the model provider credential (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, or `provider_auth_path`), the scoped Sentry bearer token, and the customer Loop cryptographic identity.
   - Never executes model-authored shell commands locally in production.
2. **`workbench` Container (`uid 10002`, `network_mode: none`, read-only rootfs, `cap_drop: ALL`):**
   - Exposes a bounded JSON-over-Unix-socket RPC server (`/run/workbench/workbench.sock`) confined strictly to `/cases/<sanitized_finding_id>/`.
   - Contains **zero** API keys, **zero** Sentry tokens, **zero** cryptographic identities, and **zero** network interfaces.
   - Bundles `/usr/local/bin/sentry-match` (compiled from [Drost Sentry](https://github.com/drost-ai/sentry)) plus `python3`, `jq`, `ripgrep`, and `gawk` so the Synthesizer agent can write 30–50 evasion variants and benign regression suites and test them offline against Sentry's exact `http-canon.v1` canonicalization and RE2 budgets.

---

## 3. Synthesis & Enforcement Lifecycle

For each `ExploitProof` in a `FindingsBundle`, `LoopApplier` runs an isolated workflow:

1. **Case Staging & Route Context:**
   - Queries sanitized in-memory route metadata (`GET /v1/targets/{target}/route-shapes`) from Drost Sentry.
   - Writes `finding.json` and `route_shapes.json` into `/cases/<finding_id>/`.
2. **Multi-Step Agentic Synthesis (`SynthesizerEngine`):**
   - Opens (or resumes) a dedicated persistent Tess Core session for `finding_id`.
   - The agent analyzes the root cause and payload carriers, classifies patchability (`edge_patchable`, `structural_guard`, or `detect_only_logic`), tests candidate `RequestPredicate` JSON specs with `sentry-match` inside `workbench`, and invokes `PreviewDefense` and `SubmitDefenseSpec`.
   - **Mechanical Gate 1 (`sentry-match`):** `SubmitDefenseSpec` rejects any submission unless `detection_rule.predicate` compiles cleanly and matches the exploit sequence, and (when `virtual_patch` is present) `virtual_patch.predicate` matches the exploit sequence while matching **zero** `benign_controls`.
   - **Mechanical Gate 2 (Sentry Impact Preview):** `SubmitDefenseSpec` calls `POST /v1/actions/preview` on Sentry Platform and rejects any predicate with `protected_violations` or `benign_matched` hits.
3. **Serialized Sentry Rollout (`LoopApplier`):**
   - Registers the finding-linked custom detection rule (`POST /v1/detection-rules`).
   - If `patchability_class == "detect_only_logic"`, replays the benign controls and exploit probe (when enabled) to verify live incident generation without blocking traffic, then seals a `detect_only` `VerificationReceipt`.
   - If a `virtual_patch` is present:
     1. Applies the rule in `simulate` mode (`POST /v1/actions` with `mode: "simulate"`).
     2. Replays all `benign_controls` through the live Sentry gateway and aborts immediately if any benign control is blocked.
     3. Promotes to `enforce` (`mode: "enforce"`, revoking the temporary `simulate` action) and verifies that the live exploit sequence is denied (`403` with `Sentry-Response-Origin: sentry`) while benign controls continue passing.
4. **Closed-Loop Bypass Hardening (Rounds `1..max_rounds`):**
   - When an `AdversarialLoopClient` (or custom bypass verifier) is configured, `LoopApplier` dispatches a bounded bypass re-attack against the enforced gateway.
   - If the verdict is `shield_held`, the loop terminates and seals an `enforced` `VerificationReceipt`.
   - If the verdict is `shield_bypassed`, `LoopApplier` stages `bypass_round_<k>.json` into `/cases/<finding_id>/` and runs the next synthesis turn inside the **same persistent Tess Core session**, replacing the superseded detection rule and virtual patch atomically once the hardened spec passes all mechanical gates.

---

## 4. Versioned Wire Contracts

All schemas are implemented with strict deterministic validation and canonical SHA-256 digests in [drost_loop/contracts.py](drost_loop/contracts.py) and [drost_loop/envelope.py](drost_loop/envelope.py).

### 4.1 `drost.loop.exploit-proof.v1` (`ExploitProof`)

Machine-readable proof of a reproducible vulnerability:

- `finding_id`, `target_id`, `base_url`, `title`, `vuln_class`, `cwe`, `severity` (`critical` | `high` | `medium` | `low`), `root_cause_notes`
- `payload_carriers`: ordered list of `{ location: "path" | "query" | "header" | "cookie" | "body", name, encoding }`
- `exploit_sequence`: ordered `HTTPExchange` steps (`method`, `path`, `raw_query`, parameterized `headers`, `content_type`, `body`, `expected_status`, `expected_body_contains`)
- `benign_controls`: legitimate working requests to the same route used as zero-false-positive regression gates
- `impact_summary`, `oob_callback_proofs`, `extracted_at`

Multiple findings from an assessment are packaged in `drost.loop.findings-bundle.v1` (`FindingsBundle`).

### 4.2 `drost.loop.defense-spec.v1` (`DefenseSpec`)

Adapter-neutral synthesized defense output validated before Sentry application:

- `defense_id`, `revision`, `finding_id`, `proof_digest`, `target_id`
- `patchability_class`: `"edge_patchable"` | `"structural_guard"` | `"detect_only_logic"`
- `detection_rule`: `{ rule_name, severity, detection_class, predicate, reason }`
- `virtual_patch`: `{ predicate, desired_mode, duration_seconds, reason }` (must be `null` when `patchability_class == "detect_only_logic"`)
- `rationale`, `bypass_resistance_notes`, `synthesizer_mode`, `created_at`

### 4.3 `drost.loop.bypass-verdict.v1` (`BypassVerdict`)

Structured outcome of a bypass verification round against an active shield:

- `finding_id`, `round`, `engagement_id`, `attempt_id`, `target_id`, `base_url`, `evaluated_at`
- `verdict`: `"shield_held"` | `"shield_bypassed"` | `"inconclusive"`
- `variants_tested_count`, `blocked_examples`, `winning_bypass_sequence` (required when `verdict == "shield_bypassed"`), `bypass_technique_summary`

### 4.4 `drost.loop.verification-receipt.v1` (`VerificationReceipt`)

Immutable SHA-256-digested audit record written to `<state_dir>/receipts/`:

- `receipt_id`, `finding_id`, `target_id`, `defense_id`, `defense_revision`, `patchability_class`
- `detection_rule_id`, `action_id`, `preview_id`, `incident_id`
- `final_state`: `"enforced"` | `"simulated"` | `"detect_only"` | `"aborted"`
- `exploit_blocked_after_patch`, `benign_controls_total`, `benign_controls_passed`
- `bypass_rounds`, `synthesizer_session_id`, `synthesizer_model_calls`, `receipt_digest`

### 4.5 `drost.loop.sealed-envelope.v1` (`envelope.py`)

Authenticated, confidential transport envelope over TLS 1.3 mTLS:

- **Identities (`drost.loop.public-identity.v1` / `drost.loop.private-identity.v1`):** Raw 32-byte `Ed25519` signing key + raw 32-byte `X25519` key-agreement key encoded as unpadded `base64url`.
- **Inner Signature:** `Ed25519` over newline-delimited `"drost.loop.sig.v1"`, `payload_type`, `envelope_id`, `sender_key_id`, `recipient_key_id`, `issued_at`, and canonical JSON `body`.
- **Outer AEAD:** Ephemeral `X25519` ECDH $\rightarrow$ `HKDF-SHA256` (`length=44`, `salt = eph_pub || recipient_pub`, `info = "drost.loop.envelope.v1"`) $\rightarrow$ `ChaCha20-Poly1305` (`32`-byte key, `12`-byte nonce) with header AAD `"drost.loop.sealed-envelope.v1:<envelope_id>:<sender_key_id>:<recipient_key_id>"`.

---

## 5. Drost Sentry Shield Mode Requirements

Drost Loop pairs with [Drost Sentry](https://github.com/drost-ai/sentry) (`>= 0.6.0`) configured with `capture_mode: "hit_only"`:

- **In-Memory Pre-Forward Evaluation:** Evaluates active `gateway.request_deny` virtual patches and dynamic custom detection rules (`POST /v1/detection-rules`) on live HTTP requests—including bounded request-body inspection (`payload_bytes.v1`)—while writing zero routine benign traffic records to disk.
- **Sanitized Route Shapes (`GET /v1/targets/{target}/route-shapes`):** Supplies rolling in-memory method, canonical path, status distribution, and query-parameter names (never parameter values, headers, cookies, or bodies) so the Synthesizer avoids false positives without requiring full traffic capture.
- **Offline Matcher (`cmd/sentry-match`):** Standalone CLI binary sharing Sentry's exact `internal/action` compiler and `http-canon.v1` canonicalizer for deterministic offline verification inside the `workbench` container.
