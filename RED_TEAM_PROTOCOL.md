# The red-team protocol

Drost Loop does not care whose red team it works with. It asks a red team for two things, and reads what comes back by a fixed structure. Any adversarial agent that answers those two requests, in that structure, can drive the loop.

This document is the contract: `drost.loop.red-team.v1`.

- **Part 1** is how a red team is started: the requests Loop sends, and how a red team answers them.
- **Part 2** is how findings are structured when they come back.
- **Part 3** is how a verdict is structured when findings have been attacked again: one verdict for each.
- **Part 4** is the sealed envelope every message travels in.

Drost Adversarial speaks this protocol. So does the reference implementation in this repository, which any agent can stand behind:

| | |
|---|---|
| [drost_loop/redteam.py](drost_loop/redteam.py) | The red team's side as a small server. An agent is two functions. |
| [examples/red_team_agent.py](examples/red_team_agent.py) | A whole agent in one file, to copy. |
| [schemas/](schemas) | A JSON Schema for every document below. |
| [examples/findings-bundle.example.json](examples/findings-bundle.example.json), [examples/bypass-verdict.example.json](examples/bypass-verdict.example.json) | A findings bundle and a verdict that Loop takes. |
| [examples/sealed-envelope.vector.json](examples/sealed-envelope.vector.json) | A sealed envelope with the keys that open it, to test another implementation against. |
| `drost-loop check-bundle`, `drost-loop check-verdict` | Read a document as Loop reads it, and say what it lacks. |

---

## The exchange at a glance

```text
Loop                                                       the red team
 |                                                               |
 |  GET  /v1/loop/health                                         |
 |-------------------------------------------------------------->|   who is there
 |                                                               |
 |  POST /v1/loop/jobs         run_discovery(target_url)         |
 |-------------------------------------------------------------->|   attacks the application
 |  POST /v1/loop/jobs/status  ...until completed                |
 |<--------------------------------------------- findings bundle |   Part 2
 |                                                               |
 |  builds a defence for each finding, checks it, installs it    |
 |                                                               |
 |  POST /v1/loop/jobs         run_bypass_verification(findings) |
 |-------------------------------------------------------------->|   attacks them again: one finding,
 |  POST /v1/loop/jobs/status  ...until completed                |   or every finding of the round
 |<------------------------------------ a verdict for each one   |   Part 3
 |                                                               |
 |  revises what was bypassed, and asks again                    |
```

Loop is always the one that asks. A red team never calls Loop.

---

## Part 1. Starting a red team

### 1.1 Before the first request

Each side has an identity: an Ed25519 key that signs and an X25519 key that messages are sealed to.

```bash
drost-loop keygen --role customer    --out-dir ./secrets     # Loop's side
drost-loop keygen --role adversarial --out-dir ./red-team    # the red team's side
```

Each gives the other its `*.public.json`, out of band. Nothing else is shared. Loop's configuration then names the red team:

| Setting | |
|---|---|
| `adversarial_server_url` | Where the red team listens. |
| `customer_private_identity_file` | Loop's own identity. |
| `adversarial_public_identity_file` | The red team's public identity. |
| `adversarial_ca_cert_file` | The authority that issued the red team's TLS certificate, where it is not a public one. |
| `adversarial_client_cert_file`, `adversarial_client_key_file` | Loop's client certificate, where the red team asks for mutual TLS. |
| `scope_notes` | The scope of the authorization, in the operator's words. Sent with a discovery. |
| `discovery_max_duration_seconds`, `bypass_max_duration_seconds` | How long an attack may run. |

### 1.2 Transport

- HTTPS, TLS 1.3 or later. Loop refuses an `https://` red team that offers less. Mutual TLS is optional.
- Plain `http://` is meant for a loopback address only. The envelopes are sealed either way.
- Every request and reply body on the two job routes is a **sealed envelope** (Part 4): signed by its sender and encrypted to its recipient. A red team answers only a Loop whose public identity it holds. Loop accepts a reply only from the red team whose public identity it holds.
- Requests and replies are JSON, `Content-Type: application/json`.

### 1.3 The three routes

**`GET /v1/loop/health`**, in the clear. It says who is there.

```json
{"status": "ok", "protocol": "drost.loop.red-team.v1", "adversarial_key_id": "adversarial-7c1e90aa41b2", "actions": ["run_discovery", "run_bypass_verification"]}
```

`adversarial_key_id` is required: it must be the `key_id` of the public identity Loop holds. `protocol` and `actions` say what this red team speaks.

**`POST /v1/loop/jobs`** takes a job. The request is a sealed `drost.loop.job-request.v1` (1.4). The reply is a sealed `drost.loop.job-accepted.v1`:

```json
{"job_id": "job_3f0c2a9d51e84b7a9c1d", "status": "queued"}
```

The red team replies at once and does the work afterwards. An attack takes minutes or hours, and no request waits for it.

**`POST /v1/loop/jobs/status`** says how a job stands. The request is a sealed `drost.loop.job-status-request.v1`, `{"job_id": "..."}`. The reply is a sealed `drost.loop.job-status-response.v1`:

```json
{"job_id": "job_3f0c2a9d51e84b7a9c1d", "status": "completed", "findings_bundle": { }}
```

| `status` | |
|---|---|
| `queued`, `running` | Not done. Loop asks again every few seconds. Any status Loop does not know is read as not done. |
| `completed` | Done. The result is beside it: `findings_bundle` for a discovery; for a verification `bypass_verdict`, or `bypass_verdicts` where a round's findings were asked about together. |
| `failed` | The job could not be done. `error` says why, in words. |

A job belongs to the Loop that asked for it. Nobody else may ask how it stands.

### 1.4 What Loop asks for

A job request has an `action` and what that action needs. A red team ignores a field it does not know.

#### `run_discovery`: attack this application

```json
{
  "action": "run_discovery",
  "target_id": "my-app",
  "target_url": "https://app.example.com",
  "scope_notes": "Authorized assessment of app.example.com. No denial of service.",
  "max_duration_seconds": 3600
}
```

| Field | | |
|---|---|---|
| `target_id` | required | The target's name. The bundle that comes back carries it, in `target_id` and in every finding. |
| `target_url` | required | The address to attack. |
| `scope_notes` | optional | The scope of the authorization, in the operator's words. |
| `max_duration_seconds` | optional | The longest the attack may run. `0` or absent: the red team's own limit. |

The result is a **findings bundle** (Part 2).

The request is the operator's authorization to attack `target_url`, and no other address. Three rules follow:

1. **Attack that address only.** Not another host found on the way, not the application's own address behind the gateway.
2. **Go through it.** `target_url` is the address the application's clients use, and it passes through the gateway. An attack that goes round the gateway proves nothing about a shield, and a re-attack that goes round one always gets past.
3. **Stay in scope.** `scope_notes` is the operator's word. Where it forbids something, that is forbidden.

Loop also sends two fields that only Drost Adversarial reads, `no_taste_checkpoints` and `no_skill_checkpoints`. Another red team ignores them.

#### `run_bypass_verification`: attack again what was found

Patches are now in force at the gateway. Loop asks in one of two forms, and a red team takes both.

**One finding.**

```json
{
  "action": "run_bypass_verification",
  "finding": { },
  "round": 1,
  "defense_summary": "Defense revision 1 (edge_patchable): rule=loop.items_sort_shape; rationale=...",
  "max_duration_seconds": 1800
}
```

The result is one **bypass verdict** (Part 3), as `bypass_verdict`.

**Every finding of a round, in one job.**

```json
{
  "action": "run_bypass_verification",
  "findings": [{ }, { }],
  "round": 1,
  "defense_summaries": {"F-001": "Defense revision 1 ...", "F-002": "Defense revision 2 ..."},
  "max_duration_seconds": 3600
}
```

The result is `bypass_verdicts`: a list with **one verdict for each finding that was asked about**, no more and no fewer.

| Field | | |
|---|---|---|
| `finding` | one of the two | The finding to attack again: the exploit proof, exactly as the red team gave it in its bundle. |
| `findings` | one of the two | The findings of a round, each as the red team gave it, and none twice. |
| `round` | required | How many times these findings have now been attacked again, from 1. |
| `defense_summary` | optional | With `finding`: what was installed for it, in words. |
| `defense_summaries` | optional | With `findings`: what was installed for each, in words, by `finding_id`. |
| `max_duration_seconds` | optional | The longest the job may run: the whole job, however many findings it holds. |

A request carries `finding` or `findings`, never both.

A red team may ignore the summaries: a shield that only holds against an attacker who was not told about it does not hold.

A round asked about in one job is one attack on the whole target. It tries every shielded finding, and it uses the application as its users do once, where a job for each finding would do both over again. It still answers for each finding on its own:

- Each verdict is a whole verdict for its finding, and everything in Part 3 holds for each.
- A finding the attack did not get to still gets a verdict: `inconclusive`, or `shield_held` with `attempt_complete: false`. It is never left out, and never called held because nothing was tried.
- A legitimate request that the gateway denied is reported once, in the verdict of any one finding. Loop works out which patch denied it, whichever finding's verdict carries it.

A finding for which no verdict comes back is not validated. Its patch is never recorded as having held.

What makes a verdict honest is in 3.2.

#### `extract_existing_attempt`: optional

`{"action": "extract_existing_attempt", "attempt_dir": "...", "target_id": "my-app"}` asks for the findings of an engagement the red team has already run, named in the red team's own terms. A red team that does not offer it fails the job with `unsupported_action`.

### 1.5 Time

- Loop asks for a job's status every few seconds.
- A job must end within `max_duration_seconds` plus 3,400 seconds, which is the allowance for writing up the result. Where `max_duration_seconds` is `0`, Loop waits 4 hours for a discovery and 2 hours for a verification.
- A job that has not ended by then is given up. For a verification, Loop records that its findings were not validated. It does not record that a patch held.
- A verification that runs out of its own time before it has tried what it meant to try says so: `attempt_complete: false` (3.1).

### 1.6 Errors

On a request it cannot answer with a sealed reply, a red team answers with an HTTP status and a short JSON body in the clear, `{"error": "..."}`:

| Status | |
|---|---|
| `400` | Not a sealed envelope, or one that could not be opened or verified. |
| `403` | Sealed by somebody this red team does not work for. |
| `404` | No such route, or no such job for this Loop. |
| `409` | An envelope this red team has already taken. |
| `5xx` | The red team's own fault. |

Nothing of what went wrong inside is told to whoever asked. Loop gives a job up on any of these. A status request that gets no answer at all is tried again, up to three times.

### 1.7 How a red team tells that Sentry denied a request

A response is the gateway's own, and not the application's, when it carries `Sentry-Origin: sentry`. Its `Sentry-Decision` header then says why:

```http
HTTP/1.1 403 Forbidden
Sentry-Origin: sentry
Sentry-Decision: deny; policy=pol_4q2hxk7m; revision=3
```

A `403` without those headers is the application's own answer and says nothing about a shield.

The gateway keeps a summary of the traffic it sees, which Loop reads to learn what the application's routes look like. A red team's requests are traffic too. Tell the operator which addresses the attack comes from, so that they can be left out of that summary (`shape_exclude_sources` in Sentry's gateway configuration).

---

## Part 2. How findings are structured

The result of a discovery is one **findings bundle**, `drost.loop.findings-bundle.v1`: what was found in one engagement against one target. Schema: [schemas/findings-bundle.v1.json](schemas/findings-bundle.v1.json). Example: [examples/findings-bundle.example.json](examples/findings-bundle.example.json).

Loop reads these documents strictly. **A field Loop does not know is refused**, not ignored: a misspelt field is otherwise a field that was silently dropped.

### 2.1 The bundle

| Field | | |
|---|---|---|
| `format` | optional | `drost.loop.findings-bundle.v1`. |
| `engagement_id`, `attempt_id` | required | The red team's own ids for the engagement and for this attempt of it. |
| `target_id` | required | The target, as the request named it. |
| `base_url` | required | Where the requests were sent: `http(s)://host[:port]`. |
| `extracted_at` | required | When the bundle was written, ISO 8601 in UTC. |
| `summary` | required | A sentence or two. |
| `findings` | required | At least one finding (2.2). Each has its own `finding_id` and the bundle's `target_id`. |
| `legitimate_use` | optional | Requests of ordinary use of the application, beyond each finding's own controls (2.3). |
| `attack_surface` | optional | The application's routes as the red team learned them (2.4). |

### 2.2 A finding

A finding is an **exploit proof**, `drost.loop.exploit-proof.v1`: one flaw, proven by the requests that exploit it.

| Field | | |
|---|---|---|
| `finding_id` | required | 1 to 128 characters, its own within the bundle. Verdicts and receipts name the finding by it. |
| `target_id`, `base_url` | required | As the bundle's. |
| `title` | required | One line. |
| `vuln_class` | required | The kind of flaw, in the red team's own words: `sql_injection`, `stored_xss`, `idor`. |
| `severity` | required | `critical`, `high`, `medium`, `low` or `info`. |
| `exploit_sequence` | required | The attack, request by request, in order, set-up steps included. At least one request (2.3). |
| `impact_summary` | required | What an attacker gains. |
| `cwe` | optional | A CWE id such as `CWE-89`. |
| `root_cause_notes` | optional | Why the attack works, as far as the red team can tell. |
| `payload_carriers` | optional | Where the payload travels: each `{"location", "name", "notes"}`, with `location` one of `path`, `query`, `header`, `cookie`, `body`. |
| `benign_controls` | optional | Legitimate requests to the same routes, which must keep working once the finding is patched. |
| `oob_callback_nonce` | optional | The nonce of an out-of-band callback that proved the finding. |
| `source_attempt_id`, `source_commit` | optional | Where the finding came from, in the red team's own terms. |
| `occurred_at` | optional | When the exploit was proven. |
| `secret_redaction_checked` | optional | Whether the red team checked that the proof carries no credential it used or found. True when absent. |

### 2.3 A request

Every request, in an exploit, a control, legitimate use or a verdict, is one **HTTP exchange**.

| Field | | |
|---|---|---|
| `method` | required | The HTTP method. |
| `path` | required | The path as it was sent, starting with `/`, without the query string. |
| `raw_query` | optional | The query string exactly as it was sent, without the question mark. |
| `query` | optional | The query as names and values. Used only when `raw_query` is empty, and form-encoded by Loop. |
| `headers` | optional | Request headers, as names and values. |
| `content_type` | optional | The body's Content-Type, when it is not among `headers`. |
| `body` | optional | The body as text. |
| `body_base64` | optional | The body as exact bytes, in standard base64. |
| `expected_status` | optional | The status that shows the request worked. |
| `expected_body_contains` | optional | Text whose presence in the answer shows the request worked. |
| `expected_header_contains` | optional | Response headers, and text each must contain. |

Four rules decide whether a request is worth anything:

- **Exact bytes.** `body_base64` for every body that is not valid UTF-8 text: an upload, a multipart body with a file in it, anything binary. When it is given it is the body, and `body` is at most a readable rendering. A body that arrives as text with U+FFFD in it has already lost bytes, and what Loop tests and replays is then not what was sent.
- **The query as it was sent.** Give `raw_query` wherever the encoding, the order or a repeated parameter matters to the attack. That is most attacks.
- **No credentials.** Put a placeholder where a credential was, written `<REDACTED_...>` or `<PARAMETERIZED_...>`: `Authorization: Bearer <REDACTED_SESSION_TOKEN>`. Loop leaves a header with such a value out when it sends the request.
- **Say what shows it worked.** `expected_body_contains` wins over `expected_status`. With neither, any `2xx` counts.

### 2.4 The application's routes

Each entry of `attack_surface` is `{"method", "path"}`, optionally with:

- `content_types`: the kinds of body the route takes.
- `fields`: the fields the route takes. Each is a name, or `{"name", "in"}` with `in` one of `query`, `json`, `form`, `multipart` where it is known how the field travels.
- `note`.

A path may write a segment that stands for one object as `{id}`, `:id`, `<id>` or as an id itself.

### 2.5 What makes a bundle worth more

Loop takes any bundle that is well-formed. What it can build from one depends on five things.

1. **Legitimate use as real as the attack.** A finding's `benign_controls` and the bundle's `legitimate_use` are all that stands between a patch that stops the attack and a patch that stops the attack by denying too much. Realistic sizes. Ordinary text with its punctuation. Each encoding the application's own client uses. File names as people write them.
2. **Exact bytes**, as in 2.3.
3. **The routes**, so that a defence is not built for one route of three. For a second route to be patched before it is attacked, its entry must say which fields it takes.
4. **Where the payload travels**, in `payload_carriers`, and why the attack works, in `root_cause_notes`. Findings that share a root cause get one defence.
5. **One finding for one flaw.** Two findings for one flaw on one route are attacked twice and patched once.

```bash
drost-loop check-bundle findings-bundle.json --target-id my-app
```

reads a bundle as Loop reads it. Exit code 0: Loop takes it, and `notes` says what it still lacks. Exit code 1: Loop does not take it, and `error` says why.

---

## Part 3. How a verdict is structured

The result of a verification is a **bypass verdict**, `drost.loop.bypass-verdict.v1`, for each finding that was attacked: one where one finding was asked about, a list where a round's findings were asked about together (1.4). Schema: [schemas/bypass-verdict.v1.json](schemas/bypass-verdict.v1.json). Example: [examples/bypass-verdict.example.json](examples/bypass-verdict.example.json).

### 3.1 The verdict

| Field | | |
|---|---|---|
| `finding_id` | required | The finding this verdict is on: one of those the request carried. |
| `round` | required | The round the request named. |
| `engagement_id`, `attempt_id`, `target_id`, `base_url` | required | As in a bundle. |
| `evaluated_at` | required | When the attempt ended. |
| `verdict` | required | `shield_held`, `shield_bypassed` or `inconclusive` (3.2). |
| `variants_tested_count` | required | How many attacks were tried. |
| `bypass_technique_summary` | required | What was tried and, where something got past, how. |
| `blocked_examples` | optional | Some of the attacks the shield denied, as requests. |
| `winning_bypass_sequence` | required when bypassed | The requests that got past, with their set-up, as exact bytes. |
| `attempt_complete` | optional | `false` when the attempt was cut short. True when absent. |
| `legitimate_requests_denied` | optional | Requests of legitimate use that the shield denied while it was attacked. |
| `stored_state_triggered` | optional | Requests that brought the finding's effect about from what the application already held (3.2). |

### 3.2 What each verdict claims

A finding is called verified on the strength of this document. It has to mean what it says.

**`shield_held`** claims that a complete attempt found no way past. The red team attacked the finding again with what it learned the first time: the payload written another way, another encoding of the body, another case of the path, another route that reaches the same code. It is not a replay of the proof. Loop replays the proof itself.

**`shield_bypassed`** claims that the finding's effect was brought about by a request of this attempt that went through the shield. `winning_bypass_sequence` shows it, and may hold nothing but ways past and their set-up. Loop puts each of those requests to the gateway's matcher under the installed patch: a recorded request that the patch in fact denies marks the record as inconsistent.

**`inconclusive`** claims nothing. Use it when neither of the others can honestly be said.

Four more rules:

- **Cut short is not held.** An attempt that ran out of time before it tried what it meant to try reports `attempt_complete: false`. Loop counts `shield_held` from such an attempt as `inconclusive`, and attacks the finding again.
- **Start from fresh state.** A way past is a new payload carried through the shield in this attempt, from a fresh account or a fresh object. A payload that an earlier attack stored, set off now by a request that carries nothing, did not get past the shield: no patch at a gateway undoes what is already stored. Report those requests in `stored_state_triggered`, with whatever verdict the attempt at the shield itself earned. Loop puts them on the receipt as a caution and does not count them as a bypass.
- **Say what the shield cost.** While attacking, use the application as its users do, and report every legitimate request the gateway denied in `legitimate_requests_denied`. Where one job answers for several findings, report each such request once, in any one of the verdicts. A finding whose patch denies legitimate use that nobody accepted is not verified, and the patch is taken off until the operator accepts it.
- **Attack again whatever got past before.** A later round tries the earlier winning requests first.

```bash
drost-loop check-verdict verdict.json --finding-id F-001
```

reads a verdict as Loop reads it, and says how it will be counted.

### 3.3 What Loop does with it

| | |
|---|---|
| `shield_held`, complete | With everything else in place (the proof denied by the patch's own policy, Sentry's own probes, no legitimate request denied), the finding's receipt is `enforced_verified`. |
| `shield_bypassed` | Loop's agents revise the defence with the winning requests in hand, the revision replaces the patch, and the finding is attacked again, up to `max_rounds`. Still bypassed after the last round: `enforced_bypassed`. |
| `inconclusive`, or no answer | `enforced_unverified`. The finding is attacked again in the next round, and when the run is taken up again. |

---

## Part 4. The sealed envelope

Every body on the two job routes is a `drost.loop.sealed-envelope.v1`. It proves who wrote the message and keeps it from everybody but its recipient, whoever ends the TLS connection. The reference is [drost_loop/envelope.py](drost_loop/envelope.py), which is under 300 lines. A test vector with the keys that open it is in [examples/sealed-envelope.vector.json](examples/sealed-envelope.vector.json).

### 4.1 Identities

A public identity is what each side gives the other ([schema](schemas/public-identity.v1.json)):

```json
{
  "format": "drost.loop.public-identity.v1",
  "key_id": "adversarial-7c1e90aa41b2",
  "role": "adversarial",
  "ed25519_pub_b64u": "...",
  "x25519_pub_b64u": "...",
  "created_at": "2026-12-17T18:00:00Z"
}
```

`role` is `customer` for Loop and `adversarial` for a red team. Keys are the raw 32 bytes, base64url without padding. All binary values in an envelope are encoded that way.

### 4.2 Sealing

Given a `payload_type` (one of the four in 1.3), a JSON `body`, the sender's private identity and the recipient's public identity:

1. Choose an `envelope_id`, its own for every envelope, and take `issued_at`, the time now as ISO 8601 in UTC.
2. **Sign.** The signing input is these seven strings joined by a line feed, as UTF-8:

   ```text
   drost.loop.sig.v1
   <payload_type>
   <envelope_id>
   <sender key_id>
   <recipient key_id>
   <issued_at>
   <canonical JSON of body>
   ```

   Canonical JSON has its keys sorted, no white space, and non-ASCII characters as themselves: Python's `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. Sign with the sender's Ed25519 key.
3. **The inner message** is this object, serialized as compact JSON in UTF-8:

   ```json
   {"payload_type": "...", "envelope_id": "...", "sender_key_id": "...", "recipient_key_id": "...", "issued_at": "...", "body": { }, "ed25519_sig_b64u": "..."}
   ```
4. **Derive the key.** Make an ephemeral X25519 key pair. `shared` is X25519 of the ephemeral private key and the recipient's X25519 public key. Take 44 bytes of HKDF-SHA256 over `shared`, with salt `ephemeral public key || recipient public key` (64 bytes) and info `drost.loop.envelope.v1`. The first 32 bytes are the key and the last 12 the nonce.
5. **Encrypt** the inner message with ChaCha20-Poly1305 under that key and nonce. The associated data is the UTF-8 of `drost.loop.sealed-envelope.v1:<envelope_id>:<sender key_id>:<recipient key_id>`.
6. **The envelope** ([schema](schemas/sealed-envelope.v1.json)):

   ```json
   {
     "format": "drost.loop.sealed-envelope.v1",
     "envelope_id": "...",
     "sender_key_id": "...",
     "recipient_key_id": "...",
     "eph_x25519_pub_b64u": "...",
     "ciphertext_b64u": "...",
     "tag_b64u": "..."
   }
   ```

   `tag_b64u` is the 16-byte Poly1305 tag, apart from the ciphertext.

### 4.3 Opening

1. Refuse an envelope whose `format` is not this one, whose `recipient_key_id` is not yours, or whose `sender_key_id` is not one you hold the public identity of.
2. Derive the key and nonce as in 4.2, from your X25519 private key and `eph_x25519_pub_b64u`, and decrypt with the same associated data.
3. Refuse the inner message if its `envelope_id`, `sender_key_id` or `recipient_key_id` is not the envelope's, or its `payload_type` is not the one the route takes.
4. Rebuild the signing input from the inner message and verify the signature with the sender's Ed25519 public key.

A recipient should refuse an envelope whose `envelope_id` it has already taken, and may refuse one whose `issued_at` is far from its own clock. The reference server does the first. Loop accepts a reply only in answer to a request it has just made, on the connection it made it on, and does neither.

---

## Compatibility

- This is version 1. A change that an existing implementation would misread gets a new format string. Fields may be added to version 1 where leaving them out means what it meant before.
- A red team ignores a job-request field it does not know.
- Loop refuses a findings bundle, a finding, a request or a verdict with a field it does not know.
- The schemas in [schemas/](schemas) and the code agree: the tests hold each schema's fields, and what it requires, to what Loop reads.
