# Drost Loop — System Architecture & Contracts

This document specifies the architecture, trust boundaries, the Synthesizer team, the checks, and the versioned contracts of **Drost Loop** (`github.com/drost-ai/loop`, Apache-2.0).

---

## 1. High-Level Topology

```mermaid
flowchart LR
    subgraph VALIDATION["Red Team (Optional; Remote or VPC Peer)"]
        ADV["Red-Team Server (any that speaks the red-team protocol)"]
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

    SYNTH <-->|"TLS 1.3 + Sealed Envelopes (Ed25519 + X25519 + ChaCha20-Poly1305)"| ADV
```

The red team is Drost Adversarial, or any other that speaks the [red-team protocol](RED_TEAM_PROTOCOL.md). Drost Loop also runs standalone (`--findings-json` or `--sealed-envelope`) without a red team. Patches are then installed and reported `enforced_unverified`: nothing attacked them again.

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

One engagement is worked by one team ([drost_loop/team/](drost_loop/team/)): readers, their cross-check, a board, then engineers and a team board.

### 3.1 What the team is given

`project/` in the case folder ([team/project.py](drost_loop/team/project.py)):

- the brief (`task.md`), the bundle, each proof, and the exact bytes of every request body;
- for each finding, `requests.jsonl`: every request Loop's check will try a defence against, as `sentry-match` samples under the check's own labels (section 4.1). What passes the team's own run of the matcher over them passes Loop's;
- `grounding/`: the grant and its limits, the controls already installed, and the route shapes Sentry has seen. Route shapes are traffic, not legitimate traffic: the red team's requests are in them. Where Sentry gave nothing, the file says so. `attack_surface.json` and `api_schema.json`, where given, are the application's routes as the red team or the operator supplied them;
- `operator/notes.md` and `legitimate/requests.jsonl`, where the operator supplied them (section 8).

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
- **Deliverables are files.** One `output/defenses/<name>.json` for each root cause on each route it reaches (`drost.loop.defense-file.v1`): the findings it covers, its class, a detection rule, a virtual patch or `null`, the rationale, what it rests on, and the legitimate requests its patch denies, if any (`availability_costs`). `output/unaddressed.json` lists findings that could be given nothing, with the reason. No tool takes a predicate as an argument.
- **`check_defenses`** is Loop's own check (section 4), which an engineer may ask for at any time.

When the engineers have finished, Loop runs the check. What does not pass goes back to the last engineer with the report, a bounded number of times. What still does not pass is not installed, and the findings only it covered are reported `not_addressed` with the reasons.

### 3.5 Revision

After a validation (section 5), a smaller team works on the same team board, in a new pass: a builder for every defence that is to be revised (at least `team_revise_engineers` less one), and a last engineer who tests the revised set and builds none of it. It is given the verdicts, the requests that got past as exact bytes and as matcher samples in every form the check tries them in, and the defence files as they are installed.

A validation calls for two things to be revised. A finding that was bypassed. And a defence whose patch denies a request that the red team reports as legitimate use (section 5): the finding held, but the request now stands for legitimate use and the check refuses the patch as it is, so it must be narrowed, or say what it costs. The team is told which defence denies what, and the requests are in `legitimate/requests.jsonl`.

A revision changes only what the validation calls for. Loop compares the output with what is installed: a defence may change, or be added, only if it covers a finding that is to be revised. Other changes go back to the last engineer to be undone, and whatever is still changed after that is not installed: the installed defence stays as it is.

**A patch is not given up.** A revision may leave a defence with no patch (it only detects), or leave the defence out. Loop takes the installed patch off for that only where the patch is known to deny legitimate use. Otherwise the patch stays as it is, enforced or waiting for the operator, and the receipt says that the team gave it up: a patch that is got past still stops what it stops, and taking it off for what it does not stop is the operator's decision (`on_exhausted_bypass`). A team under pressure once took the patch out of every defence that Sentry would not preview that hour.

---

## 4. The Check That Decides

The check is [team/checks.py](drost_loop/team/checks.py), run with Sentry's own compiler and matcher ([matcher.py](drost_loop/matcher.py)) in the `synthesizer` container.

### 4.1 What a defence is tried against

More than the bundle's requests ([team/trial.py](drost_loop/team/trial.py), [variants.py](drost_loop/variants.py)). A red team sends a small file where a real upload is megabytes, and one encoding of a form where the application may read two. A patch tested only on what was sent can pass every test and deny every real upload, or be walked around by sending the same field another way. So Loop makes, from each request, the requests that differ from it in one respect:

| Label | What it is | What is asked |
|---|---|---|
| `exploit:…`, `bypass<k>:…` | The proof, and the kth sequence that got past the finding's defences | Stopped |
| `…-padded:…` | The attack with its fields behind a file larger than the gateway's inspection limit | Stopped |
| `…-as-form:…`, `…-as-multipart:…` | The attack with its fields in the other form encoding | Stopped where something shows the route reads that encoding; reported otherwise |
| `…-multipart-bytes:…`, `…-bytes:…` | The attack with a binary file beside its fields; or with the bytes a text body had lost (U+FFFD, from an emitter without `body_base64`) put back as non-text bytes | Stopped |
| `benign:…`, `operator:<n>` | The findings' own controls; legitimate requests the red team or the operator supplied | Not denied |
| `benign-large:…`, `operator-large:<n>` | A legitimate upload with its file grown to twice the inspection limit | Not denied |
| `traffic:<METHOD> <route>` | A plain request to a route on which Sentry has seen requests answered 2xx, where no legitimate request above is on that route: by the path it saw answered most, with how many were answered. It says that the route is used, and nothing of what its requests carry | Not denied by a patch that has no condition but the route. Not put to any other |
| `benign-multipart-bytes:…`, `benign-bytes:…` | As for the attack | Not denied |
| `benign-as-form:…`, `benign-as-multipart:…`, `operator-as-form:<n>`, … | A legitimate form in the other form encoding, where the route is known to take it | Not denied |

### 4.2 What it asks of one defence

- The file parses strictly: an unknown field or a value of the wrong kind refuses it, and nothing is repaired, renamed or dropped.
- Both predicates compile, within the grant's limit on clauses.
- A body clause inspects all the grant allows of what the target inspects, no less. The inspection limit is Loop's to set: a smaller one is not a bound on a field, and denies every longer legitimate body. (`longer_than` bounds a field.)
- Its patch acts on every finding it lists: it matches a request of that finding's proof or of a sequence that got past. One exception, decided with the set: a patch for a route that the proof and the bypass sequences do not touch. A flaw is often reached by more than one route, and the proof shows one: without this the second route waits until the red team gets past there. No attack was ever sent to that route, so nothing the check does to a proven patch is done to this one (its exploit is not padded past the inspection limit or sent in another encoding, and no legitimate request of the route may be known). What those trials would have forced is asked of it outright, and it stands only if all of this holds:
  - It is one rule on fields, and the same rule as another passing patch of the finding that does stop the proof: the same conditions (name, operator, value, case) in every place it looks, and nothing else judged (no header, source, literal, pattern, file name or type).
  - Its body clause fails closed (`on_indeterminate: deny`). A clause that lets what it cannot decide pass is got past by a body beyond the inspection limit, in another encoding, or malformed.
  - It names its methods, and every route its clause covers with those methods is known to take the fields, from the operator's API description or the red team's `attack_surface`. Its route clause is the narrowest the language has for the route: the exact path, or for a route with an id in it the prefix up to the id. A wider clause, failing closed, would deny what it cannot decide on routes nobody looked at.
  - Where it is known how a route takes a field (the query, or a JSON, form or multipart body), the patch has its condition there; and it has a group for every kind of body the route is known to take, since a body in an encoding it has no group for is denied.

  Such a patch has not been tested against an attack on its own route. The check's report, the installation and the receipt say so, also when the defence is read back from a checkpoint (`drost-loop accept`, `--resume`): the set is judged as a set again.
- Its patch denies no legitimate request, except those the file declares under `availability_costs`, each by the label of the request. The legitimate requests are the bundle's and the operator's, and what Loop makes from them of what real use sends and they did not: an upload grown past the inspection limit, a request that names a file with the name written as people write them (longer, with spaces, an accent, brackets and an emoji), and an upload as other kinds of file (a video, a sound file, a PDF, another kind of image; where the API description says which media types a route takes as a body, those and no other). A rule fitted to the one tidy file a red team sent passes every request anybody sent, and denies the first user whose file is called something else or is a video: two patches went in so, and it was the red team that found out. A patch that denies the request such a sample was made from is not asked about the sample again. A declared cost is not an accepted one (section 8). A cost the patch does not have is refused: it would keep the patch waiting for the operator for nothing. So is a cost that names no request: the operator can weigh only what is shown, and a cost in words alone once put a patch in force that denied every read of a route the whole site used.
- A patch with no condition but the route (it denies every request of its methods to that path, whatever the request carries) is held to what Sentry has seen answered there. That is the patch for a route that should not answer at all, and the wrong one for a route others use. The bundle may hold no legitimate request of that route, so the check would see nothing that the patch denies; Sentry's route shapes say whether the route is used. Such a patch must declare the route's traffic as its cost, and waits for the operator. The check says of every such patch what it denies, and so does the receipt.
- Its patch names a route, and not the prefix `/`, unless the operator has allowed patches for the whole site (`allow_site_wide_patches`). Which header or parameter a predicate names does not make a site-wide deny safe.
- Sentry's impact preview, asked live, accepts the patch, with no protected route and no operator-labelled benign request in it.
- Its detection rule has a name of its own.

### 4.3 What it asks of the set

- Every finding is covered by a defence that passes, or is listed in `unaddressed.json`.
- For every finding, the patches of the defences that list it stop, between them, its proof and every sequence that got past, in each required form; and their detection rules match the proof and those sequences as they were sent. A finding whose attack reaches several routes is covered by several defences, one for each route: a predicate names one route.

### 4.4 What it reports without refusing

- **Not stopped by any patch.** A request of a sequence that got past which no patch matches, and which could be the way past: it is not on a route the bundle's legitimate requests use, not a step of the proof that no patch was meant to stop, and not a plain read. A plain read is a GET or HEAD with no body and no query, or with a query that is the signature of a URL a store signed and nothing else (S3 and what speaks its protocol, Google Cloud Storage, Azure): where the red team looked for the effect, not how it caused it. Two paths are the same route where they differ in a segment that names one object: an id, or an id and a file name (`<uuid>_photo.jpg`). A red team records several ways past in one sequence, beside the steps that set them up. A patch that stops one of them satisfies 4.3; the others are named here, to the team while it works and on the finding's receipt, and a finding with one is not called verified.
- **Not tested against a patch that stops it.** The attack in a form encoding that nothing shows the route reads, where a patch lets it through. Sentry leaves a body undecided when it is in an encoding the patch's clause has no group for, so a patch that fails closed stops the attack re-sent that way. It then also denies the application's own client if that client sends the other encoding, which is why a legitimate request in the other encoding stands against the patch where the route is known to take it (4.1), and why the check notes a patch that has no group for an encoding its route takes.

### 4.5 What it rests on, and what it proves

It fails closed. `sentry-match` must be present, must answer, and must report the features Loop relies on (`sentry-match -features`); otherwise the run stops before any model is asked anything. It must also be the matcher the target's Sentry decides with: Loop asks the platform which body matcher it compiles clauses for (`GET /v1/capabilities`) and stops if that is not the one its own `sentry-match` implements. A check made with another version says what some other gateway would do. Requests are given to it with their bodies as bytes. Its report says, for each request, the matcher's outcome and why a clause could not be decided (`body:invalid_utf8`, `body:over_budget`, `body:malformed_multipart`, `query:...`).

What it proves is bounded. It tests a defence against the requests above. It does not show that a patch stops every variant of the attack, or spares every legitimate request the application receives. In `hit_only` mode Sentry has no traffic baseline to say what share of real traffic a patch touches, so the bundle's controls, what the operator and the red team supplied, the requests Loop makes from them, the operator's labelled samples and the protected scope are all that stand for legitimate use. Every receipt says how many such requests there were, and how large the largest was.

---

## 5. Installation, Validation and Receipts

All of this is [applier.py](drost_loop/applier.py). No model takes part.

**Before anything is installed**, every benign control of the bundle is replayed through the gateway, so that a control Sentry already blocks is not later blamed on a new patch.

**Each defence is installed on its own**, and a failure stays with it:

1. A detection rule (`POST /v1/detection-rules`), citing every finding the defence covers with its proof digest (`external_findings`).
2. A defence without a patch stops here (`detect_only`). Its finding's exploit is replayed once (`confirm_detection_live`) so that the rule's incident can be seen.
3. Sentry's impact preview. Protected scope or an operator-labelled benign request in it refuses the patch (`rejected_impact`).
4. The patch in `simulate` mode. This checks that Sentry admits the action under the grant and that the gateway takes the policy; it changes no traffic and is not a soak. With `desired_mode: simulate` the defence stops here (`simulated_only`). **A defence that declares legitimate requests its patch denies also stops here** (`awaiting_operator`) until the operator accepts that cost (section 8). A revision with such a cost is not installed at all until then: the patch in force stays in force.
5. Enforcement, as a renewal (`renews`) of the simulated action: the next revision of the same policy, in one step.
6. A check on the wire. Every request of the covered findings' exploit sequences that the matcher says the patch matches is replayed and must be denied by this patch's own policy, at its current revision, or by the policy of another enforced defence of the same finding: a finding may need two patches that match the same request (a predicate has no OR between its clauses), and the gateway answers with the first policy that matches. The receipt then says which part of the finding's defence was not itself seen to deny. So is every request that got past in an earlier round and that the patch now matches. (A request no patch matches is not sent again: it would reach the application as an attack.) The gateway says which policy denied: its own answers carry `Sentry-Origin: sentry` and `Sentry-Decision: deny; policy=<id>; revision=<n>`. A 403 without them is the application's own and counts for nothing, and a deny by another policy is recorded as that. Every benign control is replayed; one that this patch's policy denies, that nothing denied before, and that is not an accepted cost, takes the patch off again (`rejected_impact`).

**Validation.** The red team is asked to attack again every finding that has an enforced patch (`run_bypass_verification`, [RED_TEAM_PROTOCOL.md](RED_TEAM_PROTOCOL.md)). A round is one job. The findings that are ready are sent together, the red team attacks the whole target once with every patch in force, and a `BypassVerdict` comes back for each finding. `bypass_max_duration_seconds` is the limit of that one attack, however many findings it covers. A finding for which no verdict comes back is `not_validated`: never held. Two things decide whether a finding is attacked now:

- A finding is not attacked while a patch that waits for the operator is the only one of its patches that stops some request of its proof that may cause its effect. The red team attacks a finding, not a patch: it would get past where that patch is not yet in force, which is known without asking, and the verdict would send the team to revise defences that have no fault. It is attacked when the operator has accepted the patch. Which requests may cause the effect: in a sequence that holds a request that is more than a plain read (4.4), the plain reads are where the red team looked for the effect, as when it reads back what it stored, and the others cause it; in a sequence of plain reads only, the flaw is that the route answers, and each is the attack. A patch that would stop only such a look, and is not in force, neither keeps its finding from being attacked nor from being verified: the attack is stopped where it goes in, by what is enforced, or not at all. The receipt says that the patch is not in force and why the finding is judged without it.
- An attack that comes back with no answer at all (an error or a timeout on the red team's side), or without a verdict for some finding, is asked for again for the findings left without one, `validation_retries` times in the round. A finding that a round leaves without a verdict is attacked again in the next round, with what the revision changed.

Around each attack Loop asks Sentry for the actions that cover each finding in it:

- A patch that runs short while it is attacked is renewed under the attack (5.2). Before an attack a patch is renewed only if it would not last until the run next looks at it. Where nothing keeps patches alive (`keep_alive_seconds: 0`), a patch is renewed before an attack unless it would last the longest Loop waits for a verdict: the attack's own limit and the time the red team may take to write up its verdicts.
- A verdict counts only if the same patches were in force from before the attack to after it: the same defence revisions, on the action the attack began with or on one that renewed it. Otherwise it is `not_validated`: a bypass found while there was no patch is not a bypass of the patch, and a hold is not a hold.
- A verdict reached against an action stands for the actions that renew it: a renewal is the same patch, with no moment between the two. It does not stand for a patch that was installed again after it had lapsed.
- A verdict may list requests of legitimate use that the shield denied while the red team attacked (`legitimate_requests_denied`). Every patch of the run is in force at that moment, so Loop puts each request to the matcher under every enforced patch: the patch that denies it is the one the denial is about, whichever finding's verdict reported it, and the findings of that patch are not verified. A request that no patch of the run denies stays with the finding whose verdict reported it. Two kinds of request are set aside, and said to be. One that cannot have been on the wire as it is recorded (a description where a multipart body should be, JSON that does not parse). And a request of a finding's own proof that an enforced patch was accepted as stopping: where the flaw is that a route answers at all, the attack is a plain request to it, and to deny it is what the patch is for. A request denied for the reason of a cost that a defence declared, and the operator accepted, is recorded as accepted and not held against the defence again. The same reason, and not the same bytes: a live request never has the multipart boundary, the wording or the object id of the sample the cost was declared with. The reason is how the patch comes to deny the request. Where it could not decide the request, the causes the matcher gives (too long to search, an encoding the clause has no rule for). Where it matches outright, the way its body clause matched: a clause matches when one of its literals occurs, or its pattern matches, or its conditions on fields hold, and each of those is put to the matcher alone. A request denied in a way that no declared request was denied is another cost, which nobody accepted, and is held against the defence. What was on the wire and is neither of these stands for legitimate use from then on: a later revision that denies it must say so, and the defence that denies it is revised (3.5).
- `shield_held` from an attempt that says it was cut short (`attempt_complete: false`) is `inconclusive`. That is no verdict, as much as an attack that was never made (`not_validated`): the finding is attacked again in the next round, and when the run is taken up again (`--resume`) or sent on by `accept`.
- A verdict may say that the finding's effect was brought about from what was stored in the application before the patch was in force (`stored_state_triggered`). That is not a way past the patch and does not change how the finding stands. It goes on the receipt as a caution, with the requests that did it: the application still holds what an earlier attack left, and removing it is the application's to do.
- The requests of a winning sequence are put to the matcher under the installed patch. One the patch denies, as it was recorded, is not the request that got through: the verdict stands, the record is marked (`inconsistent_requests`), and a revision is not told it already stops it.
- Each verdict is recorded with the actions it was reached against, and written to the checkpoint as it is recorded.

**Revision.** If any finding was bypassed, or an enforced patch denies a request reported as legitimate use that nobody accepted, and rounds remain (`max_rounds`), the team revises (3.5). A revised defence is installed as the renewal of the action that is in force, so the old patch is superseded as the new one goes in; its new detection rule is installed before the old one is revoked. A revision that declares a cost waits for the operator, and the patch in force stands meanwhile: unless that patch is itself the one that denies the legitimate requests (it went in before anyone knew, and the red team then saw it deny them). Then it is taken off, and the finding waits with its revision. A patch that denies legitimate use is enforced when the operator has accepted that, whenever it was found out. A revision that changes nothing but what the defence says it costs is a revision. A revision that cannot be installed leaves the installed defence exactly as it was. Only the findings of defences that changed are attacked again, and with them those an earlier round left without a verdict.

**After the last round**, a patch the red team still gets past stays in force (`on_exhausted_bypass: keep`, the default): it still stops what it stops, and may cover findings that held. With `revoke` it is taken off and its detection rule stays.

**A patch that denies legitimate use is not left in force when the rounds end.** Where there is a round left, such a patch is revised (above). Where there is none, or the revision changed nothing, each enforced patch that denies a request reported as legitimate use, which nobody accepted, is taken off: its action is revoked, and nothing else is asked of Sentry, so that neither a preview that cannot be had nor a second installation stands between the finding-out and the taking-off. Its detection rule stays. What it was found to deny is written to the checkpoint first, so that a run cut short at that moment, or a revocation Sentry did not take, is made good when the run is next taken up; a patch that could not be taken off is reported as in force, with its action. The defence then waits for the operator (`awaiting_operator`) with what it was found to deny as its cost (`availability_costs`, marked `found`). `drost-loop accept` accepts that as it accepts a declared cost, the patch is installed again, and a denial for that reason is not held against it afterwards. What is accepted is what was found by then, for that revision of the defence: a request found later is asked about again, whatever was accepted before, and `accept_availability_costs` does not cover what was found out. A run that is taken up installs again a patch that is no longer on Sentry, and not this kind: where its own record says that a patch it wants denies legitimate use nobody accepted, and the patch is not in force (it expired, or the operator revoked it by hand), it is installed in simulate mode and waits, with those requests as its cost. That holds for a run recorded before Loop took such patches off.

**When the receipts are written**, Sentry is asked how each action stands: its state, when it expires, and the result of Sentry's own verification probes. The enforced defences are judged once more against every sequence that ever got past, the last round's included, for what they leave open (4.4).

### 5.1 What a receipt's `final_state` means

| State | What was observed |
|---|---|
| `enforced_verified` | A patch for the finding is enforced and in force; the finding's own exploit was denied at the gateway by that patch's policy; Sentry's own verification did not fail; the red team returned `shield_held` against the actions that are in force now, in a complete attempt; no patch of the finding denies a request reported as legitimate use; no request that got past in an earlier round is left unstopped; and every defence that lists the finding blocks what it was written to block. |
| `enforced_unverified` | A patch is enforced, and one of those does not hold. The notes say which. |
| `enforced_bypassed` | A patch is enforced and partial: after the last round the red team still gets past it. |
| `awaiting_operator` | The patch denies nothing: it is installed in simulate mode, or it was taken off because it was found to deny legitimate requests. Enforcing it denies legitimate requests, which the defence declares or the red team found, and the operator has not accepted that. |
| `simulated_only` | The patch is installed in simulate mode, as configured. It changes no traffic. |
| `detect_only` | A detection rule only: nothing blocks. Also when a patch that was enforced has expired or been taken off: the notes say so. |
| `rejected_impact` | The patch was refused or taken off because it would touch protected scope or legitimate requests. |
| `not_addressed` | No defence that passes Loop's check covers the finding. The receipt gives the reason. |
| `aborted` | An error stopped the work. The receipt says what is still on Sentry. |

A finding's defence is every defence that lists it: one for each route its attack reaches, or one enforced now beside one that closes more at a cost. The red team attacks what is enforced. So a finding with an enforced patch that held is still `enforced_unverified` while another of its defences blocks nothing: a patch that awaits the operator, one that was refused or could not be installed, a revision held back for its cost, or a defence that only detects on a route no enforced patch of the finding is on. The notes name it and say why.

Beside the state, a receipt carries what the state does not say: every defence that lists the finding (`defenses`), what the team assumed (`assumptions`), which legitimate requests the patch denies and whether that was accepted (`availability_costs`, `costs_accepted`), what is known to be left open (`residuals`, `cautions`), how much legitimate use the patch was tested against (`legitimate_requests_tested`, `largest_legitimate_body_bytes`), and when the patch expires (`expires_at`).

A receipt is written to `<state_dir>/receipts/` with `receipt_digest`, the SHA-256 of the canonical JSON of its other fields. One `engagement-<run>.json` beside them lists every defence as installed, every validation, what awaits the operator with the command that accepts it, the questions the readers could not settle (`open_questions`), what is left open, the team's final message and Loop's check report.

### 5.2 Patch lifetime

A patch lasts `duration_seconds` (at most what the grant allows; Sentry's ceiling is 24 hours) and then expires. A round of validation attacks every finding that is ready in one job, and a revision takes the team as long as it takes: either can outlast a patch. So while a run validates, revises or installs, it looks at what it has enforced every `keep_alive_seconds` and renews a patch that is about to expire. An installation counts because it may wait for a preview (5.3) longer than a patch has left; a patch that is being revised is kept in force like any other until the moment its revision takes its place, and that moment is ordered against renewals, so that the revision replaces the action that is in force and no renewed action is left behind. A patch under attack is renewed too: Loop waits for a verdict longer than a patch may last (`bypass_max_duration_seconds` and the time the red team takes to write up its verdicts, against `duration_seconds`), and a patch that ran out in the middle of an attack would leave the finding open and the verdict void. A patch that is bypassed is kept in force too: it still stops what it stops, until its revision takes its place. Loop does not keep patches alive after a run: `drost-loop renew --run <id>` renews every patch a run left in force, and is meant to be run on a schedule for as long as the patches are wanted. Every receipt gives `expires_at`. Loop does not know when the application's own code has been fixed.

### 5.3 Sentry's previews

An action is created under an impact preview, which Sentry holds valid for five minutes, and Sentry gives a target a limited number of previews of a body clause an hour, to every client together (`body_inspection.max_body_previews_per_hour`): a preview says how many recorded bodies a clause matches, and without a limit it would be an oracle for what the bodies hold. A preview that Sentry refuses counts as one it gave. A run needs previews for the team's check, for installing, and for every renewal, so they are spent with care ([previews.py](drost_loop/previews.py)):

- The check is told of a predicate once for the run, however often an engineer asks how the output stands, and what Sentry refuses of a predicate is remembered too.
- The check asks for at most `check_previews_per_hour` previews of a body clause an hour (24). The rest are for installing and renewing, where no preview means no patch.
- An installation uses the preview the check had, while it is still valid, for the simulated action and for the enforced one.
- When the limit is reached all the same, that is nothing about a defence. The check says it could not ask and refuses nothing. An installation asks again for `preview_wait_seconds` (900), and if no preview comes it stops as an installation that failed, which a resumed run takes up again. A renewal is tried again the next time the run looks at its patches.
- A patch is not renewed before every attack, only when it runs short (5.2): a renewal is a preview.

A run with many patches on bodies, or with a short `duration_seconds` (every renewal is a preview), can still need more than a target gives. Then the target's limit is the operator's to raise, or the patches' lifetime.

### 5.4 Interruption and resuming

Every step writes a checkpoint (`<state_dir>/runs/<run>.json`, [checkpoint.py](drost_loop/checkpoint.py)). `drost-loop run --resume <run>` takes the run up again. The checkpoint is trusted for what the run had decided: the defences it accepted, the verdicts it was given, which findings were still to be attacked. It is not trusted for what is installed:

- each action the checkpoint names is looked up on Sentry. One that expired, was revoked or is gone has its defence installed again, in whatever round the run was;
- Sentry is asked for every action of this run (`loop_run_id`). One that no restored defence owns was left by an installation that was interrupted before it was recorded: it is taken off;
- a hold reached against an action that has since been replaced is not carried over: the finding is attacked again.

A run that was interrupted is recorded as `interrupted`, never as completed.

---

## 6. Versioned Contracts

All are in [drost_loop/contracts.py](drost_loop/contracts.py) and [drost_loop/envelope.py](drost_loop/envelope.py), with strict parsing: an unknown field is refused.

### 6.1 Shared with the red team

These are the documents of the [red-team protocol](RED_TEAM_PROTOCOL.md), which any red team may speak: the requests that start one, and the structure of what comes back. That document is the contract for an implementer, with a schema for each ([schemas/](schemas)). What follows is the same, in short.

**`drost.loop.exploit-proof.v1` (`ExploitProof`)**: `finding_id`, `target_id`, `base_url`, `title`, `vuln_class`, `cwe`, `severity`, `root_cause_notes`, `payload_carriers` (`location`, `name`, `notes`), `exploit_sequence` and `benign_controls` (lists of HTTP exchanges), `impact_summary`, `oob_callback_nonce`, `source_attempt_id`, `source_commit`, `occurred_at`, `secret_redaction_checked`.

An HTTP exchange is `method`, `path`, `raw_query` or a `query` map, `headers`, `content_type`, `body`, `expected_status`, `expected_body_contains`, `expected_header_contains`, and optionally **`body_base64`**: the request body as exact bytes in standard base64. A JSON string cannot hold a binary body. When `body_base64` is given it is the body, and `body` is at most a readable rendering. The field is left out when empty, so a proof that does not use it reads, writes and digests exactly as before. An emitter must give `body_base64` for any body that is not valid UTF-8 text: without it, the bytes Loop tests and replays are not the bytes of the attack.

**`drost.loop.findings-bundle.v1` (`FindingsBundle`)**: `engagement_id`, `attempt_id`, `target_id`, `base_url`, `extracted_at`, `summary`, `findings`. Every finding must be for the bundle's target and have its own id. Two optional fields, left out when empty so that a bundle without them digests as before: `legitimate_use`, a list of HTTP exchanges of ordinary use of the application beyond each finding's own controls; and `attack_surface`, the application's routes as the red team learned them, each `{"method", "path"}` with optional `content_types`, `fields` and `note`.

**`drost.loop.bypass-verdict.v1` (`BypassVerdict`)**: `finding_id`, `round`, `engagement_id`, `attempt_id`, `target_id`, `base_url`, `evaluated_at`, `verdict` (`shield_held` | `shield_bypassed` | `inconclusive`), `variants_tested_count`, `blocked_examples`, `winning_bypass_sequence` (required when bypassed), `bypass_technique_summary`. Three optional fields: `attempt_complete` (false when the attempt was cut short), `legitimate_requests_denied` (requests of legitimate use the shield denied while it was attacked) and `stored_state_triggered` (requests that brought the finding's effect about from what the application already held before the shield was in force: not a way past it, section 9).

### 6.2 Loop's own

**`drost.loop.defense-file.v1`**: what the team writes, one file for each defence: `defense`, `groups`, `findings`, `patchability_class`, `detection_rule` (`rule_name`, `severity`, `detection_class`, `predicate`, `reason`), `virtual_patch` (`predicate`, `reason`) or `null`, `rationale`, `bypass_resistance_notes`, `assumptions`, and optionally `availability_costs`: a list of `{"denies", "reason", "samples"}`, the legitimate requests the patch denies, in words and by the labels of the check's requests.

**`drost.loop.defense-spec.v2` (`DefenseSpec`)**: a defence file once accepted: `defense_id`, `name`, `revision`, `finding_ids`, `proof_digests` (by finding), `group_ids`, `target_id`, `patchability_class`, `detection_rule`, `virtual_patch` (with `desired_mode` and `duration_seconds`), `rationale`, `bypass_resistance_notes`, `assumptions`, `availability_costs`, `synthesizer_mode`, `created_at`. One defence covers one or more findings, and a finding may be covered by several. Its behaviour digest covers everything that decides what it does on the wire; two revisions with the same digest are the same defence.

**`drost.loop.validation-report.v1` (`ValidationReport`)**: `engagement_id`, `target_id`, `round`, and for each finding its `verdict` (a bypass verdict, or `not_validated` with the reason), `defense_name`, `variants_tested`, `technique_summary`, `winning_bypass_sequence`, `attempt_id`, `note`, `action_ids` (the actions the verdict was reached against), `inconsistent_requests`, `legitimate_requests_denied` (how many the red team reported) and `legitimate_denials` (for each, the `request`, the defences of the run whose patch denies it as `name@revision` in `denied_by`, `unusable` with the reason when it cannot have been on the wire, and otherwise the request itself as `exchange`, so that a run that is resumed still holds it against every later revision).

**`drost.loop.verification-receipt.v3` (`VerificationReceipt`)**: `loop_run_id`, `engagement_id`, `finding_id`, `proof_digest`, `target_id`, `final_state`, `defense_id`, `defense_name`, `defense_revision`, `defense_finding_ids`, `group_ids`, `patchability_class`, `detection_rule_id`, `action_id`, `action_mode` and `action_state` (the action in force now), `sentry_verification` (Sentry's own probes), `incident_id`, `impact_preview_id`, `impact_preview_state`, `protected_violations`, `offline_check` (what the matcher said), `live_check` (what the gateway did), `validations` (one for each round), `synthesizer_model_calls`, `notes`, `defenses`, `assumptions`, `availability_costs`, `costs_accepted`, `residuals`, `cautions`, `legitimate_requests_tested`, `largest_legitimate_body_bytes`, `expires_at`, `completed_at`.

**`drost.loop.run-checkpoint.v1`** ([checkpoint.py](drost_loop/checkpoint.py)): what a run had decided when it last wrote it (section 5.3).

### 6.3 `drost.loop.sealed-envelope.v1` (`envelope.py`)

Authenticated, confidential transport envelope over TLS 1.3 mTLS:

- **Identities (`drost.loop.public-identity.v1` / `drost.loop.private-identity.v1`):** Raw 32-byte `Ed25519` signing key + raw 32-byte `X25519` key-agreement key encoded as unpadded `base64url`.
- **Inner Signature:** `Ed25519` over newline-delimited `"drost.loop.sig.v1"`, `payload_type`, `envelope_id`, `sender_key_id`, `recipient_key_id`, `issued_at`, and canonical JSON `body`.
- **Outer AEAD:** Ephemeral `X25519` ECDH $\rightarrow$ `HKDF-SHA256` (`length=44`, `salt = eph_pub || recipient_pub`, `info = "drost.loop.envelope.v1"`) $\rightarrow$ `ChaCha20-Poly1305` (`32`-byte key, `12`-byte nonce) with header AAD `"drost.loop.sealed-envelope.v1:<envelope_id>:<sender_key_id>:<recipient_key_id>"`.

---

## 7. What Loop Needs of Drost Sentry

Drost Loop pairs with [Drost Sentry](https://github.com/drost-ai/sentry) configured with `capture_mode: "hit_only"`:

- **Pre-forward evaluation** of `gateway.request_deny` actions and custom detection rules, including bounded request-body inspection (`payload_bytes.v1`), without writing routine traffic to disk.
- **A predicate language that names a field and holds it to a shape**: `not_regex`, `not_equals`, `absent` and `longer_than` on headers and query parameters, and on the fields of a multipart, JSON or form-encoded body (`body.multipart`, `body.json`, `body.form`), with every occurrence of a field judged and anything frameworks read differently left undecided. One group reads a body, the one for its encoding, and a body in an encoding the clause has no group for is undecided.
- **A path compared in whatever case** (`route.path.ascii_case_insensitive`). An application, or a proxy in front of it, may take `/API/items` for `/api/items`; a patch for the path as the proof wrote it is then got past in capitals, and a patch for each way of writing a path is no answer. Where a request gets past that way, the check tells the engineer so. Sentry carves its protected scope out of such a policy in every case.
- **Several findings on one control** (`external_findings`), so that one defence for one root cause cites every finding it covers.
- **Route shapes** (`GET /v1/targets/{target}/route-shapes`): methods, canonical paths, status distribution, the names of query parameters, and per-field counts of length and character kind. Never a value.
- **`renews`** on an action request: the next revision of the same policy, which may change the mode and the predicate, with the renewed action superseded in the same step.
- **The gateway's own account of a deny**: `Sentry-Origin: sentry` and `Sentry-Decision: deny; policy=<id>; revision=<n>` on the response, and `policy_id`, `policy_revision`, `expires_at` and `loop_run_id` on the action.
- **An impact preview that leaves `hit_only` records out of its baseline.** A `hit_only` gateway records only what a control matched, so those records are not a traffic sample.
- **Previews enough for the run** (5.3). `body_inspection.max_body_previews_per_hour` on the target counts every preview of a body clause by any client. A run needs one for each such patch it installs, one for each renewal, and up to `check_previews_per_hour` for the team's check.
- **A grant and a target that allow acting without a baseline.** In `hit_only` mode every enforced patch has unknown impact. The grant needs `on_insufficient_baseline: allow`, and the target's `limits.max_unknown_impact_controls` must be at least the number of patches kept in force at once, plus one while a revision is being installed.
- **`sentry-match`** (`cmd/sentry-match`) with `-features` reporting `body_base64`, `body_encoding_dispatch`, `body_form`, `body_json`, `body_multipart`, `body_stream`, `conditions`, `field_length`, `field_negation`, `indeterminate_reason`, `json_lone_surrogate`, `path_case_insensitive` and `query_map_encoding`, and naming its body matcher: Sentry's compiler, canonicaliser and matcher, taking a sample's body as exact bytes, deciding a body longer than the inspection limit as a gateway does, and saying why a clause could not be decided.
- **A named part of an upload decided whatever the upload's size.** A body clause made of conditions on the parts of a multipart body is decided as the body arrives: the gateway holds a named part until it is judged and lets the file beside it go by. A patch on a text field of an upload route therefore costs legitimate use nothing, and is not passed by putting the field behind a large file.
- **A multipart body read as every framework would read it, or left undecided.** A boundary that is a delimiter to one framework and content to another hides a field from a reader that follows either. Sentry leaves such a body undecided, which a clause that fails closed denies.

**What Sentry cannot do, and what follows.** A literal or a pattern is searched for in the inspected bytes only (64 KiB by default, 1 MiB at most), and a JSON or form body is read whole or not at all. On these a body longer than the limit is undecided: denying it denies every large legitimate body, and passing it lets a payload through behind padding. Loop's check tries both (section 4.1), so such a patch on a route that takes large bodies either declares what it denies, and waits for the operator, or is refused. The Synthesizer's instructions say which clauses are decided on a body of any size and which are not ([team/prompts/sentry.md](drost_loop/team/prompts/sentry.md)).

---

## 8. The Operator

Some of what a defence depends on is not in the evidence, and is not the team's to decide. Loop takes it from the operator beforehand where it can, and puts it to them afterwards where it could not.

**Beforehand**, in the configuration:

- `operator_notes_file`: what the operator says of the application and of what they accept, in their words (how large uploads are, what a field legitimately holds, which routes are meant to be public). The team reads it as the operator's word.
- `benign_samples_file`: legitimate requests, one HTTP exchange a line. No patch may deny them, and uploads among them are also tried grown past the inspection limit.
- `api_schema_file`: the application's API description, so that the team can look for every route that takes a field, not only the one a finding was proven on.
- `accept_availability_costs`: accept in advance whatever legitimate requests a defence declares its patch denies. Off by default.
- `allow_site_wide_patches`: allow a patch that names no route. Off by default.

**Afterwards**, in the engagement summary and on the receipts:

- `awaiting_operator`: each patch that is installed in simulate mode or was taken off, or each revision that was held back, because enforcing it denies legitimate requests: what it denies, why, and the command that accepts it. It is a list of defences, and what `drost-loop run` prints is the same list: a finding whose other patch is enforced is not in the state `awaiting_operator`, and its defence that waits is still asked about. `drost-loop accept --run <id> [--defense <name>]` takes the run up again with that decision made: the patch is enforced, checked on the wire and attacked.
- `open_questions`: what the readers could not settle from the evidence, worded as questions. Answered in the operator's notes, they are settled for the next engagement.

---

## 9. What Loop Needs of a Red Team

Loop reads what the contracts in 6.1 carry. Five things in them decide how much a run is worth:

- **Exact bytes.** `body_base64` for every request body that is not plain text, in proofs and in winning sequences, taken from what was sent and never typed out again. Loop puts each recorded winning request to the matcher under the installed patch, and marks one the patch denies: it cannot repair it.
- **Legitimate use as real as the attack.** A finding's `benign_controls` and the bundle's `legitimate_use` are what stands between a team under pressure to stop a bypass and a patch that holds by denying too much. Realistic sizes, ordinary text with its punctuation, each encoding the application's own client uses. And in a re-attack, `legitimate_requests_denied`: what of legitimate use the shield denied.
- **The application's routes** (`attack_surface`), so that a defence is not built for one route of three. For a second route to be patched before it is attacked, an entry must say which fields the route takes (`fields`: each a name, or `{"name", "in"}` with `in` one of `query`, `json`, `form`, `multipart` where it is known how the field travels) and which kinds of body (`content_types`). A path may write a segment that stands for one object as `{id}`, `:id`, `<id>` or an id itself.
- **Verdicts that say what they cover.** One winning request per way past, or at least nothing but ways past and their set-up in a winning sequence; `attempt_complete: false` when an attempt was cut short; and a re-attack that tries again whatever got past before.
- **A way past the shield told from what the application already holds.** A finding whose payload is stored was proven by storing one, before any patch was there. A re-attack that sets the old payload off with a request that carries nothing has not got past the patch: no patch at a gateway undoes what is stored. A way past is a new payload carried through the shield in this attempt, from a fresh account. What is brought about from stored state is reported apart, in `stored_state_triggered` (the requests that did it), with whatever verdict the attempt at the shield itself earned. Loop puts it on the receipt as a caution (`cautions`), and does not count it as a bypass: clearing stored data is the application's to do.
