# Drost Loop — Product Vision

- **Owner:** Trinity Cloud Inc. dba Drost
- **License:** Apache License, Version 2.0 ([LICENSE](LICENSE))

---

## 1. Executive Thesis

Modern application security is caught in a structural latency trap.

Traditional penetration tests take weeks to deliver a static report, leaving engineering teams with months of manual remediation work. Autonomous AI red-teaming compressed vulnerability discovery from weeks to hours, and automated code-patching agents attempted to close the gap by opening pull requests against application repositories.

Yet even AI-generated code patches move at **human review speed**:

- Engineering teams do not blindly merge automated pull requests into authentication, authorization, billing, or core data-access paths.
- Understanding, testing, staging, and deploying a source-code change still takes days to weeks.
- Many exposed flaws live in third-party dependencies, legacy services, or upstream components where an immediate source patch is unavailable.

Meanwhile, traditional runtime defenses suffer from the mirror-image limitation: **they attempt to guess attack signatures in advance.** Static WAF rule sets have no knowledge of an arbitrary application's specific routes, query parameters, body encodings, or business workflows—either missing real application-specific exploits or breaking legitimate customer traffic when tuned aggressively.

### The Inversion: Adversarially-Synthesized Runtime Defense

**Drost Loop inverts runtime security.**

Instead of writing generic rules in advance and hoping they catch real exploits:

1. **Autonomous Validation** continuously tests the application and produces concrete, reproducible machine-readable vulnerability proofs (`drost.loop.exploit-proof.v1`).
2. **Drost Synthesizer** (a team of isolated agents built on [Tess Core](https://github.com/drost-ai/tess-core)) reads the whole findings bundle together with sanitized route-shape telemetry from [Drost Sentry](https://github.com/drost-ai/sentry). Readers establish the root causes among the findings; engineers build one **route- and carrier-specific detection rule** for each.
3. For edge-enforceable root causes, the team also engineers a **targeted virtual patch**. Drost Loop checks it itself against the bundle's exploit requests and benign controls with Sentry's own matcher, and against Sentry's Impact Preview, and **revises it when closed-loop bypass verification gets past it**.
4. The application receives an **adversarially-verified runtime shield in minutes**, removing the operational emergency while engineers remediate the underlying code safely on their normal release schedule.

```text
Traditional Pentest:   Validate (weeks) -> Report -> Triage -> Code Fix -> Deploy (months)
AI Red-Teaming Only:   Validate (hours) -> Report -> Triage -> Code Fix -> Deploy (weeks)
Automated PR Agents:   Validate (hours) -> Draft PR -> Human Review & Release Gate (days/weeks)

Drost Loop:            Validate (hours) -> Synthesize Detection + Virtual Patch
                                        -> Impact Preview + Closed-Loop Bypass Verification
                                        -> Immediate Verified Shield (minutes)
                                        -> Safe Root-Cause Code Fix -> Retire Temporary Shield
```

---

## 2. Category Comparison

| Approach | Strength | Structural Limitation | How Drost Loop Addresses It |
|---|---|---|---|
| **Manual Penetration Testing** | Deep human creativity | Point-in-time, slow turnaround, leaves runtime exposed until patches ship | Converts machine-verified findings immediately into runtime detections and shields |
| **Standalone AI Red-Teaming** | Fast exploit discovery with concrete proof | Stops at a report or ticket; live traffic remains exposed during remediation | Compiles each confirmed finding directly into a live Sentry detection and virtual patch |
| **Automated Code-Patching Bots** | Drafts source-level fixes | Bottlenecked on human trust, code review, and CI/release cycles; cannot patch unowned services | Protects live HTTP traffic at the edge in minutes without mutating application code |
| **Static Signature WAFs** | Inline low-latency enforcement | Generic rules miss app-specific vectors and trigger false positives; never bypass-tested per route | Synthesizes route- and parameter-scoped rules from real exploit proofs and tests evasion variants |
| **Passive Runtime Monitoring** | Broad observability | Alert fatigue; generic detectors lack route-level exploit context | Emits high-signal, finding-linked custom detections with near-zero benign noise |

### Why Naive Rule Generation Fails Without a Closed Loop

Generating a single naive regex from one proof-of-concept string fails in production for two reasons: it is easily evaded (encoding variations, whitespace/comment splitting, case permutations, alternate verbs or content types) **or** it inadvertently blocks legitimate user input.

Drost Loop addresses both failure modes mechanically:

1. **Zero-Disk Shield Mode & Blast-Radius Gates (Drost Sentry):** Sentry evaluates rules at wire speed in `hit_only` Shield Mode without writing routine benign traffic to disk. Before enforcement, every virtual patch must pass Drost Loop's own check with `sentry-match` over the exact bytes of the findings, protected-route carve-outs, Sentry Impact Preview and installation in `simulate` mode; after it, the benign controls are replayed through the gateway, and a patch that blocks one is taken off.
2. **Iterative Bypass Hardening:** Once a shield is active, bounded bypass verification attempts to evade the newly enforced rule through the protected gateway. If a bypass succeeds, the winning evasion sequence goes back to the Synthesizer team, which revises that defence and no other; the revision replaces the installed patch in one step and is attacked again.

---

## 3. Honest Technical Boundaries: The Three Patchability Classes

Runtime HTTP shielding cannot solve every vulnerability class, and pretending otherwise erodes operator trust. Every finding processed by Drost Loop is explicitly classified into one of three patchability classes:

| Class | Identifier | Representative Vulnerability Types | Synthesized Output | Auto-Enforce Eligible? |
|---|---|---|---|---|
| **Class A** | `edge_patchable` | SQL/NoSQL injection, command injection, SSTI, XXE, SSRF parameter patterns, path traversal, deserialization gadgets, exposed debug/admin endpoints, verb/header tampering | **1. Custom Detection Rule**<br>**2. Bypass-Tested Virtual Patch (`403`)** | **Yes** — within standing grant bounds after passing Preview, `simulate`, and benign controls |
| **Class B** | `structural_guard` | Content-type/method/size violations, unauthenticated probing of restricted route prefixes, malformed protocol carriers | **1. Custom Detection Rule**<br>**2. Scoped Structural Guard** | **Conditional** — strict route/method scope and zero benign impact |
| **Class C** | `detect_only_logic` | Horizontal/vertical IDOR (`User A` with a valid session reading `User B`'s `/api/invoices/1042`), multi-step stateful workflow abuse where individual HTTP requests are syntactically indistinguishable from normal traffic | **1. Bespoke Finding-Linked Detection Rule**<br>**2. Structured Remediation Context** | **No** — Drost Loop refuses to emit brittle stateless blocks that break legitimate users |

---

## 4. Non-Negotiable Safety & Security Invariants

1. **Mechanical authority over model confidence:** The LLM cannot choose its own target, expand its standing grant, override protected routes (`/healthz`, `/readyz`), skip `sentry-match` validation, or bypass Sentry Impact Preview.
2. **Hostile-data isolation:** Untrusted HTTP payloads and target responses are analyzed inside a separate `network_mode: none`, read-only `workbench` container with zero model API keys and zero Sentry credentials.
3. **Cryptographic provenance across planes:** Remote validation jobs, findings bundles, and bypass verdicts traverse TLS 1.3 mTLS inside `Ed25519`-signed, `X25519` + `ChaCha20-Poly1305` sealed envelopes (`drost.loop.sealed-envelope.v1`), preventing unauthenticated finding injection.
4. **Bounded, auditable enforcement:** Every virtual patch carries an explicit TTL (`duration_seconds`), a standing-grant reference, and a SHA-256 `VerificationReceipt`, and can be revoked instantaneously via Sentry's API or operator emergency restoration.
