"""Sentry's impact previews, asked for sparingly.

Sentry limits previews of a body clause per target and hour, across all clients
(`body_inspection.max_body_previews_per_hour`): a preview says how many recorded bodies a
clause matches, and without a limit it would be an oracle for what the bodies hold. A preview
that Sentry refuses counts as one that it gave.

A run needs previews for three things, and only the first is the team's to spend:

- the team's check of a defence, every time an engineer asks how the output stands;
- installing a patch: an action is created under a preview, which Sentry holds valid for a
  few minutes;
- renewing a patch, for as long as the run lasts.

So the check is told of a predicate once for the run, whatever the number of times it asks, and
it stops asking when it has had its share of the hour. What is left is for installing and
renewing, where no preview means no patch. When Sentry's limit is reached all the same, that is
not something wrong with a defence: the check says that it could not ask, and an installation
waits for the hour to move on.
"""
from __future__ import annotations

import asyncio
import datetime
import re
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from .contracts import canonical_json, sha256_hex
from .sentry_client import SentryClient, SentryError

RATE_EXCEEDED = "action_rate_exceeded"
HOUR = 3600.0
# How long before Sentry's own `valid_until` a preview is no longer used to create an action.
VALIDITY_MARGIN_SECONDS = 45.0
# How long a preview is taken to be valid where Sentry does not say: less than Sentry's five minutes.
ASSUMED_VALIDITY_SECONDS = 180.0


class PreviewLimited(Exception):
    """No preview can be had now, and it is nothing about the predicate: Sentry's hourly limit is
    reached, or the check has had its share of it."""


def rate_limited(err: BaseException) -> bool:
    return isinstance(err, SentryError) and (err.code == RATE_EXCEEDED or err.status == 429)


class Previews:
    """The previews of one run on one target."""

    def __init__(self, sentry: SentryClient, target_id: str, *, check_per_hour: int = 24,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.sentry, self.target_id, self.check_per_hour, self._clock = sentry, target_id, max(0, check_per_hour), clock
        self._answers: dict[str, tuple[dict[str, Any], float]] = {}  # what Sentry said of a predicate, and when
        self._refusals: dict[str, SentryError] = {}  # the predicates Sentry refuses, as it refused them
        self._for_checks: deque[float] = deque()  # when the check's own previews of a body clause were asked for
        self.asked = 0  # every preview this run asked Sentry for

    @staticmethod
    def key(predicate: dict[str, Any]) -> str:
        return sha256_hex(canonical_json(predicate))

    async def _ask(self, predicate: dict[str, Any]) -> dict[str, Any]:
        self.asked += 1
        answer = await asyncio.to_thread(self.sentry.preview_action, {"type": "gateway.request_deny", "target": self.target_id, "deny": predicate})
        self._answers[self.key(predicate)] = (answer, self._clock())
        return answer

    def _checks_this_hour(self) -> int:
        now = self._clock()
        while self._for_checks and now - self._for_checks[0] >= HOUR:
            self._for_checks.popleft()
        return len(self._for_checks)

    async def for_check(self, predicate: dict[str, Any]) -> dict[str, Any]:
        """What Sentry says of a predicate, for the team's check: asked once for the run. Raises
        `SentryError` where Sentry refuses the predicate, and `PreviewLimited` where it cannot be
        asked now."""
        key = self.key(predicate)
        if key in self._answers:
            return self._answers[key][0]
        if key in self._refusals:
            raise self._refusals[key]
        counted = isinstance(predicate.get("body"), dict)  # only a body clause counts against Sentry's limit
        if counted and self._checks_this_hour() >= self.check_per_hour:
            raise PreviewLimited(f"the check has asked for {self.check_per_hour} previews of a body clause this hour, and Sentry gives a target "
                                 "a limited number: the rest are kept for installing and renewing patches")
        if counted:
            self._for_checks.append(self._clock())
        try:
            return await self._ask(predicate)
        except SentryError as err:
            if rate_limited(err):
                raise PreviewLimited(f"Sentry gives no more previews of a body clause this hour ({err.message})") from err
            if 400 <= err.status < 500:
                self._refusals[key] = err  # it is the predicate that is refused: asking again would say the same, and count
            raise

    def _usable(self, predicate: dict[str, Any]) -> dict[str, Any] | None:
        """A preview already had that an action can still be created under."""
        held = self._answers.get(self.key(predicate))
        if held is None or not held[0].get("preview_id"):
            return None
        answer, at = held
        until = _when(answer.get("valid_until"))
        if until is not None:
            left = (until - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            return answer if left > VALIDITY_MARGIN_SECONDS else None
        return answer if self._clock() - at < ASSUMED_VALIDITY_SECONDS else None

    async def fresh(self, predicate: dict[str, Any], *, wait_seconds: float = 0.0, every: float = 20.0) -> dict[str, Any]:
        """A preview that an action can be created under now. One that was had a moment ago serves;
        otherwise Sentry is asked. Where its hourly limit is reached, it is asked again for up to
        `wait_seconds`: the limit is over a moving hour, and clears by itself. Raises `SentryError`."""
        if (held := self._usable(predicate)) is not None:
            return held
        deadline = self._clock() + max(0.0, wait_seconds)
        while True:
            try:
                return await self._ask(predicate)
            except SentryError as err:
                left = deadline - self._clock()
                if not rate_limited(err) or left <= 0:
                    raise
            await asyncio.sleep(max(0.01, min(every, left)))


def _when(value: Any) -> datetime.datetime | None:
    try:  # Sentry writes a time to the nanosecond, which is more than this reads: the fraction is cut to microseconds
        parsed = datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(value)).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)
