"""Sentry's previews, asked for sparingly: what the team's check may spend, and what installing waits for."""
from __future__ import annotations

import asyncio
import datetime

import pytest

from drost_loop.previews import PreviewLimited, Previews
from drost_loop.sentry_client import SentryError

BODY = {"methods": ["POST"], "route": {"path": {"op": "exact", "value": "/api/upload"}},
        "body": {"representation": "payload_bytes.v1", "max_inspect_bytes": 65536, "form": [{"name": "note", "op": "contains", "value": "x"}]}}
QUERY = {"methods": ["GET"], "route": {"path": {"op": "exact", "value": "/api/items"}}, "query": [{"name": "sort", "op": "contains", "value": "'"}]}


def other(value: str) -> dict:
    return {**BODY, "body": {**BODY["body"], "form": [{"name": "note", "op": "contains", "value": value}]}}


class Sentry:
    """Sentry's preview endpoint: it counts what it is asked, refuses the next `limited` requests for
    its hourly limit, and refuses a predicate named in `invalid` as its compiler would."""

    def __init__(self, valid_for: float = 300.0) -> None:
        self.asked: list[dict] = []
        self.limited, self.invalid, self.valid_for = 0, "", valid_for

    def preview_action(self, body: dict) -> dict:
        self.asked.append(body["deny"])
        if self.limited > 0:
            self.limited -= 1
            raise SentryError(429, "action_rate_exceeded", "target allows 60 body-clause previews per hour across all clients")
        if self.invalid and self.invalid in str(body["deny"]):
            raise SentryError(400, "predicate_invalid", "the pattern does not compile")
        until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.valid_for)
        return {"preview_id": f"ip_{len(self.asked)}", "state": "sufficient", "valid_until": until.strftime("%Y-%m-%dT%H:%M:%SZ")}


def test_the_check_is_told_of_a_predicate_once_however_often_it_asks() -> None:
    """An engineer asks how the output stands many times in a pass, and every time the check went to
    Sentry for every patch: six such calls over ten patches spent the hour's sixty previews."""
    sentry = Sentry()
    previews = Previews(sentry, "shop")

    async def go() -> None:
        first = await previews.for_check(BODY)
        for _ in range(5):
            assert await previews.for_check(BODY) is first and await previews.for_check(dict(reversed(BODY.items()))) is first
        assert len(sentry.asked) == 1
        # What Sentry refuses of a predicate it would refuse again, and the asking would count: it is not asked again.
        sentry.invalid = "broken"
        for _ in range(3):
            with pytest.raises(SentryError, match="predicate_invalid"):
                await previews.for_check(other("broken"))
        assert len(sentry.asked) == 2 and previews.asked == 2

    asyncio.run(go())


def test_the_check_leaves_installing_and_renewing_their_share_of_the_hour() -> None:
    now = [0.0]
    sentry = Sentry()
    previews = Previews(sentry, "shop", check_per_hour=2, clock=lambda: now[0])

    async def go() -> None:
        await previews.for_check(other("a"))
        await previews.for_check(other("b"))
        with pytest.raises(PreviewLimited, match="the rest are kept for installing and renewing patches"):
            await previews.for_check(other("c"))
        assert len(sentry.asked) == 2  # it did not ask
        await previews.for_check(QUERY)  # a predicate with no body clause is not what Sentry limits
        assert (await previews.fresh(other("c")))["preview_id"] == "ip_4"  # installing is not held to the check's share
        assert await previews.for_check(other("c"))  # and what installing learned, the check knows
        now[0] = 3601.0  # the hour moves on
        await previews.for_check(other("d"))
        assert len(sentry.asked) == 5

    asyncio.run(go())


def test_sentrys_limit_is_nothing_about_a_predicate_and_an_installation_waits_for_it_to_clear() -> None:
    sentry = Sentry()
    previews = Previews(sentry, "shop")

    async def go() -> None:
        sentry.limited = 1
        with pytest.raises(PreviewLimited, match="Sentry gives no more previews of a body clause this hour"):
            await previews.for_check(BODY)
        assert (await previews.for_check(BODY))["preview_id"] == "ip_2"  # not remembered as a refusal: asked again, it answers
        # An installation asks until the limit clears, for as long as it is given.
        sentry.limited = 3
        fresh = await previews.fresh(other("install"), wait_seconds=5.0, every=0.01)
        assert fresh["preview_id"] == "ip_6" and len(sentry.asked) == 6
        sentry.limited = 10**6
        with pytest.raises(SentryError, match="action_rate_exceeded"):
            await previews.fresh(other("never"), wait_seconds=0.05, every=0.01)
        with pytest.raises(SentryError, match="action_rate_exceeded"):
            await previews.fresh(other("at once"))

    asyncio.run(go())


def test_an_action_is_created_under_a_preview_that_is_still_valid() -> None:
    """Installing asks before the simulated action and again before the enforced one. A preview had
    a moment ago serves both, and so does the one the check had: Sentry holds a preview valid for
    five minutes, and looks at the impact again itself when the action is created."""
    sentry = Sentry()
    previews = Previews(sentry, "shop")

    async def go() -> None:
        checked = await previews.for_check(BODY)
        assert await previews.fresh(BODY) is checked and await previews.fresh(BODY) is checked and len(sentry.asked) == 1
        sentry.valid_for = 30.0  # nearly over: an action created under it could be refused as expired
        stale = await previews.fresh(other("soon"))
        assert await previews.fresh(other("soon")) is not stale and len(sentry.asked) == 3
        assert await previews.for_check(other("soon"))  # the check does not create actions: what was said stands
        assert len(sentry.asked) == 3

    asyncio.run(go())
