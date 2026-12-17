# Security policy

Drost Loop builds and installs runtime defences, so a flaw in it matters. Reports are welcome.

## Reporting a vulnerability

Please report privately, and not in a public issue.

- Use **Report a vulnerability** on this repository's Security tab, where it is offered.
- Or write to **hello@drost.ai** with "Security" in the subject.

Say what you found, how to reproduce it, and what an attacker could do with it. Please do not include real credentials, or data that is not yours.

We will acknowledge a report, tell you what we make of it, and say when a fix is out. Please give us the chance to fix a flaw before it is made public.

## What is in scope

- Drost Loop itself: the code in this repository, its container image, and the contracts it speaks.
- In particular: anything that lets the content of a findings bundle (which is attacker-influenced data) reach the model credentials or the gateway token; anything that makes Loop install a defence its check did not pass, or report a finding as `enforced_verified` that was not; and anything that lets a party without the right identity start a job, or pass off findings or a verdict as a red team's ([RED_TEAM_PROTOCOL.md](RED_TEAM_PROTOCOL.md)).

Flaws in Drost Sentry are reported to [its own repository](https://github.com/drost-ai/sentry).

## Supported versions

Drost Loop is before version 1.0. Fixes go into the latest release.
