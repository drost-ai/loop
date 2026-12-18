<p align="center">
  <a href="https://drost.ai/loop"><img src="docs/assets/drost-loop-banner.png" alt="Drost Loop: turn a proven exploit into a proven shield. Prove, build, check, enforce, attack again." width="100%"></a>
</p>

<p align="center">
  <a href="https://drost.ai/loop"><b>Website</b></a> &nbsp;·&nbsp;
  <a href="https://drost.ai/docs"><b>Documentation</b></a> &nbsp;·&nbsp;
  <a href="#quickstart"><b>Quickstart</b></a> &nbsp;·&nbsp;
  <a href="RED_TEAM_PROTOCOL.md"><b>Red-team protocol</b></a> &nbsp;·&nbsp;
  <a href="https://drost.ai/#film"><b>Watch the film</b></a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-00c6cd?style=flat-square&labelColor=0d1013" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-00c6cd?style=flat-square&labelColor=0d1013" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/status-before%201.0-f2643a?style=flat-square&labelColor=0d1013" alt="Status: before 1.0">
  <a href="https://github.com/drost-ai/sentry"><img src="https://img.shields.io/badge/enforced%20by-Drost%20Sentry-00c6cd?style=flat-square&labelColor=0d1013" alt="Enforced by Drost Sentry"></a>
</p>

# Drost Loop

**Turn a proven exploit into a proven shield, in the same run.**

Drost Loop takes what a red team has proven against your application and closes it at your gateway. A team of agents builds a detection rule and a virtual patch for each flaw, from the exact requests that exploited it. Loop installs what passes its own checks. Then the red team that found the flaw attacks it again, and a finding is called **verified** only when that second attack fails.

- **No waiting on a release.** The flaw is shielded while the fix ships on your schedule.
- **No generic rule set guessing at your application.** Each patch names one route and one field.
- **No patch you have to take on trust.** The attacker decides whether it holds, and every finding ends with a receipt.

<p align="center">
  <img src="docs/assets/drost-loop-figure.png" alt="One run of the loop: the red team attacks, Drost Loop builds a shield from its findings and checks it, Drost Sentry enforces it, the red team attacks again and is denied while legitimate requests still pass, and the finding gets a receipt: enforced_verified." width="100%">
</p>

---

## The gap it closes

Finding a vulnerability now takes hours. Fixing it still takes a release: review, test, stage, deploy. Nobody merges an automated change into authentication or billing code on sight, and many flaws sit in code you cannot change this week at all. Until the fix ships, the flaw is open and you know it.

Runtime rules were meant to cover that gap, and generic ones cannot. They are written before anyone has seen your routes, your fields or your traffic, so they either miss the attack that was built for your application or deny the customers who use it.

Drost Loop starts from the other end: a real exploit, proven against your application, and the legitimate requests that must keep working.

| | Protects before the code fix | Built for your routes and fields | Tested against your legitimate traffic | Proven by re-attack |
|---|:---:|:---:|:---:|:---:|
| A pentest report | no | n/a | n/a | no |
| A generic rule set | sometimes | no | no | no |
| An automated code fix | after review and release | yes | in your test suite | after release |
| **Drost Loop** | **yes, at the gateway** | **yes, from the exploit's own requests** | **yes, before it is enforced** | **yes, by the red team that found it** |

---

## What you get

- **A patch made from the attack itself.** Each defence names one route and one field, and holds that field to a shape. It is built from the exact bytes of the request that got through, not from a catalogue of signatures.
- **Proof instead of a promise.** After a patch goes in, the red team attacks the finding again. If it gets past, the team revises the patch and the attack is repeated. A verdict counts only if the patch was in force, unchanged, from before the attack to after it.
- **A receipt for every finding.** One sealed record, written with the SHA-256 of its content, that says what was observed: which request was denied by which policy, what the red team tried, what the patch costs legitimate use, what is known to be left open, and when it expires.
- **No outage you did not agree to.** A patch is tested against your legitimate requests before it is enforced. One that can only close the hole by denying some of them says so, denies nothing, and waits for you.
- **Protection that stays up while the work goes on.** Patches are replaced in one step, renewed while a run is in progress, and never taken off because an agent gave up on improving them.
- **Hostile input handled as hostile.** Findings are attacker-influenced data. Anything a model decides to run or open happens in a container with no network and no credentials.

---

## How it works

```mermaid
flowchart LR
    P["<b>Prove</b><br/>the red team exploits a flaw"] --> R["<b>Read</b><br/>agents find the root causes"]
    R --> B["<b>Build</b><br/>a rule and a patch for each"]
    B --> C{"<b>Check</b><br/>Sentry's own matcher"}
    C -- passes --> I["<b>Install</b><br/>simulate, then enforce"]
    C -- fails --> B
    I --> V{"<b>Validate</b><br/>the red team attacks again"}
    V -- held --> D["<b>Receipt</b><br/>enforced_verified"]
    V -- got past --> X["<b>Revise</b>"]
    X --> C
```

1. **Prove.** A red team finishes an engagement and sends a findings bundle: for each finding, the exact requests that exploit it and legitimate requests that must keep working. Bodies travel as exact bytes.
2. **Read.** Reader agents, blind to each other, each read the whole bundle and what the gateway knows of the target. Each writes one sourced row for every root cause, then they check each other's rows against the evidence. Code lays the rows side by side as a board. No model merges them.
3. **Build.** Engineer agents claim the board's groups on a shared team board and build one detection rule and, where it is safe, one virtual patch for each root cause on each route it reaches. The last engineer tests the whole set.
4. **Check.** Loop judges the result itself, outside the agents' workbench, with [Drost Sentry](https://github.com/drost-ai/sentry)'s own compiler and matcher. It tries each defence against the bundle's requests and against requests it derives from them: the attack hidden behind a large file or sent in another encoding, and the legitimate upload at a realistic size. A defence that does not pass is not installed.
5. **Install.** Sentry applies the rule, then the patch in simulate mode, then promotes it to enforce. Loop replays the exploit through the gateway and requires the denial to come from that patch's own policy, which the gateway names in its answer.
6. **Validate.** The red team attacks the application again, with every patch in force, and returns a verdict for each finding. Where it gets past, the team revises, the revision replaces the patch in one step, and the attack is repeated, for as many rounds as you allow.
7. **Report.** Each finding gets its receipt.

---

## What a receipt says

A state says only what was observed. Anything less than the full chain of evidence has a state of its own.

![A receipt and its states: enforced_verified, enforced_unverified, enforced_bypassed, awaiting_operator, detect_only, not_addressed. Beside them an illustrated receipt for one finding.](docs/assets/drost-loop-receipt.png)

| State | What it means |
|---|---|
| `enforced_verified` | The patch is in force. The finding's own exploit was denied at the gateway by that patch's policy. Sentry's own probes agree. The red team attacked the very actions that are in force and could not get past. Nothing that got past in an earlier round is left unstopped, and the patch denies no request reported as legitimate. |
| `enforced_unverified` | The patch is in force and one link of that chain is missing. The notes say which. |
| `enforced_bypassed` | The patch is in force and partial: the red team still gets past it. It stays, because it still stops what it stops. |
| `awaiting_operator` | The patch denies nothing: it is in simulate mode, or it was taken off when it was found to deny legitimate requests. Enforcing it would deny them, the receipt names them, and that is your decision. |
| `detect_only` | A detection rule and no block: the flaw looks the same on the wire as legitimate use. |
| `not_addressed` | No defence passed the check. The receipt gives the reason. |

Three more states cover a patch kept in simulate mode on purpose, a patch refused for what it would touch, and a run that an error stopped.

Beside the state, a receipt carries what the state does not say: every defence that covers the finding, what the team assumed, how many legitimate requests stood for legitimate use and how large the largest was, and anything the red team could still bring about from data the application already held.

---

## Built to be trusted

**The deciding check is not the agents'.** `sentry-match` is Sentry's canonicaliser, compiler and matcher as a program. Loop runs it in its own container over predicates read strictly from the team's files. A run stops before any model is asked anything if the matcher is missing, or is not the one the gateway decides with.

**The applier has no model in it.** Scoping to the target and the standing grant, Sentry's impact preview, the simulate-then-enforce sequence, the replays through the gateway and the rollback are all plain code.

**Checked against what the red team did not send.** A patch that only stops the proof as it was recorded does not pass, and neither does one fitted to the one tidy file a red team uploaded. Loop makes the padded attack, the other encoding and the realistic upload itself: larger, with a file name as people write them, and as other kinds of file. Given your API description, a second route that takes the same field is patched before anyone attacks it.

**A patch may not buy its result with your traffic.**

- A declared cost must name a real request that shows it. A cost in words alone is refused.
- A patch that closes a whole route is held to what the gateway has seen answered on that route.
- A patch found to deny legitimate use after it went in is taken off until you accept it, in the last round as in any other, and by nothing more than revoking it. Accepting is of what you were shown: a cost found later is asked about again.
- A request the red team reports as legitimate use that was denied is traced to the patch that denies it.

**Nothing is left half done.** A revision replaces the installed patch as the next revision of one policy, so there is no moment without a patch. Patches are renewed while a run validates, revises or installs. Every step is checkpointed, and `drost-loop run --resume` takes a run up from what it had decided and from what the gateway says is installed.

**Two containers, one of them with nothing to steal.** Every command a model chooses and every file a model names runs in a `network_mode: none` workbench that holds no credentials. The synthesizer container holds the model credentials and the gateway token, and runs only Loop's own code.

**Sealed transport.** Loop talks to the red team over TLS 1.3, with mutual authentication where the red team asks for it, in `Ed25519`-signed envelopes sealed with ephemeral `X25519`, `HKDF-SHA256` and `ChaCha20-Poly1305`.

**Honest about what an edge patch can do.** Flaws that can be told apart on the wire get a patch. Flaws that cannot, such as reading another user's record with a valid session, get a detection rule and no block. A finding the team could do nothing for is reported as such, with the reason.

---

## What it does not do

Security tooling earns trust by saying where it stops.

- **It does not make free text safe for free.** Where a field legitimately holds prose, what closes the class of attack denies some legitimate text. Loop puts that to you; it does not decide it.
- **It does not search a body beyond Sentry's inspection limit** (64 KiB by default, 1 MiB at most). A named field of an upload is decided whatever the upload's size. A pattern over the whole body is not.
- **It does not prove a patch harmless.** A defence is tested against the legitimate requests it was given and the ones Loop derives from them. Every receipt says how many there were. The more of your real traffic you give it, the more that number means.
- **It does not undo what is already stored.** A payload that reached your database before the patch existed is still there. The receipt says so when the red team can still set it off.
- **It does not replace the code fix.** A patch has a lifetime and expires. Loop renews it while a run is in progress, and `drost-loop renew` does afterwards. The fix in your source code is still yours to ship, on your own schedule.

---

## Quickstart

### Before you start

A run needs four things. Loop checks for them and says in plain words what is missing before it starts.

| What | Why | Where |
|---|---|---|
| A Drost Sentry in front of the application | Sentry enforces what Loop builds. The application is a target on it, and Loop acts as a principal that holds a standing grant on that target. | [Drost Sentry](https://github.com/drost-ai/sentry), and [what Loop needs of it](ARCHITECTURE.md#7-what-loop-needs-of-drost-sentry) |
| That principal's token, in a file | Loop asks Sentry for everything under it. | `sentry_token_file`, readable by its owner only |
| A findings bundle | The exploits to shield, and the legitimate requests that must keep working. Any red team can write one: the structure is an open contract, and `drost-loop check-bundle` reads one as Loop does. | [RED_TEAM_PROTOCOL.md](RED_TEAM_PROTOCOL.md#part-2-how-findings-are-structured) |
| A key for a model provider | The team of agents runs on it. | An environment variable, or `provider_api_key_file` |

Docker with Compose runs the two containers.

### 1. Install and test

```bash
git clone https://github.com/drost-ai/loop.git
cd loop
uv sync
uv run pytest -v
```

The tests run the whole loop on the real [Tess Core](https://github.com/drost-ai/tess-core) runtime with scripted models, and decide with Sentry's real matcher. They build `sentry-match` from a Sentry checkout beside this repository (Go required), or use the one named by `SENTRY_MATCH_BIN`. With neither, the tests that need the matcher are skipped, which is most of them. `tests/test_real_sentry.py` goes further and runs the loop against a real Sentry platform and gateway started from that checkout (or the one at `SENTRY_REPO`).

### 2. Generate identities for the transport

Only for a run that talks to a red team over the [red-team protocol](RED_TEAM_PROTOCOL.md). A run from a bundle in a file needs none.

```bash
uv run drost-loop keygen --role customer --out-dir ./secrets
uv run drost-loop keygen --role adversarial --out-dir ./secrets
```

### 3. Configure

Loop runs on the model providers Tess Core supports, set in [providers.yaml](providers.yaml): `openai`, `anthropic`, `google`, `kimi` and `codex`, through `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `KIMI_API_KEY`, a `provider_api_key_file` or a `provider_auth_path`.

Everything a run reads goes in one secrets directory, which the container mounts read-only at `/run/loop-secrets`: the configuration, Sentry's token, and the findings bundle.

Copy [examples/loop-config.example.json](examples/loop-config.example.json) into it as `loop-config.json`, and set:

- `target_id`, `target_url`, `gateway_url` and `sentry_url`: the target as Sentry names it, the application's address, the gateway's address, and Sentry's API.
- `sentry_token_file`: the token of Loop's principal on Sentry, as a path in the container (the example has `/run/loop-secrets/synthesizer.token`). The file must be readable by its owner only (`chmod 600`). `grant_id` may stay empty: Loop finds the target's active grant itself.
- `adversarial_server_url`: set it to `""` for a run without a red team. The example names one, and the certificates it needs with it.

In the container Loop runs as uid 10001. On Linux the files of the secrets directory must be readable by that user: `sudo chown -R 10001:10001 /path/to/secrets`.

The `team_*` keys size the team, and `on_exhausted_bypass` is `keep` or `revoke`.

Three optional files give Loop more to work with:

| Setting | What you give it | What it buys |
|---|---|---|
| `benign_samples_file` | Legitimate requests, one a line | No patch may deny them without saying so. Include what your own pages load, not only API calls. |
| `api_schema_file` | Your OpenAPI document | A second route that takes the same field is patched before it is attacked. |
| `operator_notes_file` | What legitimate use looks like, in words | The team knows what you will and will not trade. |

`accept_availability_costs` and `allow_site_wide_patches` are both off by default. See [ARCHITECTURE.md](ARCHITECTURE.md), section 8.

### 4. Run

```bash
docker build -t drost-loop:0.5.2 .

# The workbench: no network, no credentials
LOOP_SECRETS_DIR=/path/to/secrets docker compose up -d workbench

# Take a findings bundle through the loop
LOOP_SECRETS_DIR=/path/to/secrets \
OPENAI_API_KEY="$OPENAI_API_KEY" \
docker compose run --rm synthesizer \
  run --config /run/loop-secrets/loop-config.json \
  --findings-json /run/loop-secrets/findings-bundle.json
```

The image builds `sentry-match` from Sentry's repository (`--build-arg SENTRY_REF=<branch or tag>`, `main` by default), and the build fails if it lacks what Loop relies on. Build it from the Sentry you have deployed: a run stops if the target's Sentry decides bodies with another matcher than the image's.

The synthesizer joins an existing Docker network, on which it reaches Sentry's API: the one named by `LOOP_SENTRY_NETWORK`, or `drost-sentry-api`. Where Sentry runs under Compose on the same host, name its network. Where Sentry's API is reached another way, an empty network will do: `docker network create drost-sentry-api`. Paired with a red team (`adversarial_server_url`), pass `--discover` to have it attack the application first, or `--remote-attempt-dir <dir>` for the findings of an engagement it has already run; every enforced patch is then attacked again. Without a red team, patches are installed and reported `enforced_unverified`.

### 5. Afterwards

```bash
# Take up a run that was interrupted
drost-loop run --config loop-config.json --resume lr_0123456789abcdef

# Accept what a defence said its patch denies, and enforce it
drost-loop accept --config loop-config.json --run lr_0123456789abcdef --defense <name>

# Renew every patch the run left in force (run it on a schedule)
drost-loop renew --config loop-config.json --run lr_0123456789abcdef
```

A run leaves under `state_dir`: `receipts/` (one sealed receipt per finding and a summary of the engagement), `runs/` (the checkpoint), `traces/` (what every agent did, in order) and `boards/` (the team board).

---

## Bring your own red team

Loop does not care whose red team it works with. It asks for two things, and reads what comes back by a fixed structure: attack this application and say what you found, then attack what you found again, one finding or a whole round of them in one go, and say of each whether its patch held. Any adversarial agent that answers those two requests can drive the loop.

[RED_TEAM_PROTOCOL.md](RED_TEAM_PROTOCOL.md) is the contract: the three routes a red team serves, how findings and verdicts are structured, and the sealed envelope they travel in. With it come a JSON Schema for every document ([schemas/](schemas)), examples, and the red team's side as a small server that an agent stands behind as two functions ([drost_loop/redteam.py](drost_loop/redteam.py), [examples/red_team_agent.py](examples/red_team_agent.py)).

```bash
# Is this a bundle Loop takes, and what would make it worth more?
drost-loop check-bundle findings-bundle.json --target-id my-app

# How will Loop count this verdict?
drost-loop check-verdict verdict.json
```

A verdict is only as good as the attack behind it. `shield_held` means a red team attacked the finding again in earnest and found no way past. A red team that only replays the proof says `inconclusive`, and the finding stays `enforced_unverified`.

## The Drost system

Three parts close the loop together. Two of them are open source.

<table>
  <tr>
    <td width="33%" valign="top">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/drost-adversarial-logo-dark.svg"><img src="docs/assets/drost-adversarial-logo-light.svg" alt="Drost Adversarial" height="30"></picture><br><br>
      <b>The attacker.</b> Drost's red team: finds and proves flaws, and attacks every patch. Another red team takes its place by speaking the <a href="RED_TEAM_PROTOCOL.md">same protocol</a>.
    </td>
    <td width="33%" valign="top">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/drost-loop-logo-dark.svg"><img src="docs/assets/drost-loop-logo-light.svg" alt="Drost Loop" height="30"></picture><br><br>
      <b>The engineering team.</b> This repository: turns proofs into defences, and decides what may be installed.
    </td>
    <td width="33%" valign="top">
      <a href="https://github.com/drost-ai/sentry"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/drost-sentry-logo-dark.svg"><img src="docs/assets/drost-sentry-logo-light.svg" alt="Drost Sentry" height="30"></picture></a><br><br>
      <b>The gateway.</b> <a href="https://github.com/drost-ai/sentry">Drost Sentry</a> enforces patches under limits no agent can argue with, and verifies them with its own probes.
    </td>
  </tr>
</table>

Loop's team runs on [Tess Core](https://github.com/drost-ai/tess-core), an open-source agent runtime. The whole system is at [drost.ai](https://drost.ai).

## Documentation

The documentation of Loop and Sentry is at **[drost.ai/docs](https://drost.ai/docs)**: [how the pieces connect](https://drost.ai/docs/how-it-connects), the [quickstart](https://drost.ai/docs/quickstart), [receipts](https://drost.ai/docs/loop/receipts), [the check that decides](https://drost.ai/docs/loop/check) and the [terms](https://drost.ai/docs/terms). It is published from the files of this repository:

- [VISION.md](VISION.md): the product thesis, the taxonomy of what can and cannot be patched at the edge, and the safety invariants.
- [RED_TEAM_PROTOCOL.md](RED_TEAM_PROTOCOL.md): how any red team is started, and how findings and verdicts are structured.
- [ARCHITECTURE.md](ARCHITECTURE.md): component boundaries, the team, the check that decides, installation and validation, every receipt state, the contracts (`drost.loop.*`), and what Loop needs of Sentry, of the operator and of the red team.
- [LICENSING.md](LICENSING.md): licence scope, trademark terms and third-party notices.

## Status

Version 0.5.2, pre-1.0. The contracts are versioned, and the behaviour described here is covered by the test suite, including runs against a real Sentry platform and gateway. Interfaces may still change before 1.0.

## License

Copyright 2026 Trinity Cloud Inc. dba Drost. Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE), [LICENSING.md](LICENSING.md)).
