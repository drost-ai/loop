"""Sentry's own matcher, run by Loop on Loop's side.

`sentry-match` is Sentry's canonicaliser, compiler and matcher as a program. Loop runs it in
its own container, never in the workbench: the predicate is one a model wrote, the requests
are taken from the findings bundle Loop holds in memory, and neither the program nor its
answer passes through anything a model can write to.

It fails closed. A build that cannot be run, that does not answer, or that does not understand
exact request bytes (`body_base64`) is refused: an older build drops that field without a word
and matches an empty body, which is how a patch for a binary upload once passed its check and
missed the upload.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

REQUIRED_FEATURES = (
    "body_base64",
    "body_encoding_dispatch",
    "body_form",
    "body_json",
    "body_multipart",
    "body_stream",
    "conditions",
    "field_length",
    "field_negation",
    "indeterminate_reason",
    "json_lone_surrogate",
    "multipart_strict_boundary",
    "path_case_insensitive",
    "query_map_encoding",
)
DEFAULT_MAX_INSPECT_BYTES = 65536  # Sentry's default for a target's body inspection


class MatcherUnavailable(Exception):
    """The matcher could not be run or did not give an answer. Nothing may be decided without it."""


@dataclass(frozen=True)
class SampleResult:
    index: int
    label: str
    outcome: str  # match | no_match | indeterminate: the matcher's own answer
    matched: bool  # what the gateway does with it
    reasons: tuple[str, ...] = ()
    body_passed: bool = False  # an indeterminate body was let pass by on_indeterminate
    canonical_path: str = ""
    canonical_query: str = ""

    def said(self) -> str:
        """The result in words, for a report a model or a person reads."""
        why = f" ({', '.join(self.reasons)})" if self.reasons else ""
        passed = "; the body could not be decided and on_indeterminate let the request pass" if self.body_passed else ""
        return f"{self.label}: {self.outcome}{why}{passed}"


@dataclass(frozen=True)
class MatchReport:
    valid: bool  # Sentry's compiler accepts the predicate
    error: str = ""  # why it does not, in the compiler's words
    conditions: int = 0  # clauses, as a grant's max_predicate_conditions counts them
    results: tuple[SampleResult, ...] = field(default_factory=tuple)

    def by_label(self) -> dict[str, SampleResult]:
        return {result.label: result for result in self.results}


class Matcher(Protocol):
    """What Loop needs of a matcher. `SentryMatcher` is the one that is used."""

    def check_available(self) -> None: ...

    async def evaluate(self, predicate: dict[str, Any], samples: list[dict[str, Any]], *, target: str) -> MatchReport: ...


class SentryMatcher:
    def __init__(self, binary: str = "sentry-match", *, max_inspect_bytes: int = DEFAULT_MAX_INSPECT_BYTES,
                 timeout: float = 60.0) -> None:
        self.binary, self.max_inspect_bytes, self.timeout = binary, int(max_inspect_bytes), timeout
        self._checked = False
        self.version = ""  # the body matcher this build implements, once checked

    def _run(self, args: list[str]) -> tuple[int, dict[str, Any]]:
        try:
            done = subprocess.run([self.binary, *args], capture_output=True, timeout=self.timeout, check=False)  # noqa: S603
        except FileNotFoundError:
            raise MatcherUnavailable(f"sentry-match was not found at {self.binary!r}") from None
        except (OSError, subprocess.TimeoutExpired) as err:
            raise MatcherUnavailable(f"sentry-match could not be run: {type(err).__name__}: {err}") from None
        try:
            report = json.loads(done.stdout.decode("utf-8", errors="replace"))
        except ValueError:
            said = (done.stderr or done.stdout).decode("utf-8", errors="replace").strip()[:400]
            raise MatcherUnavailable(f"sentry-match gave no report (exit {done.returncode}): {said}") from None
        if not isinstance(report, dict):
            raise MatcherUnavailable("sentry-match gave a report that is not an object")
        return done.returncode, report

    def check_available(self) -> None:
        """Refuse a matcher that is missing or too old, before anything is decided with it."""
        if self._checked:
            return
        code, report = self._run(["-features"])
        features = report.get("features")
        if code != 0 or not isinstance(features, list):
            raise MatcherUnavailable(
                f"sentry-match at {self.binary!r} does not say what it understands: it is an older build. "
                "Build it from a Sentry that has `sentry-match -features`.")
        if missing := [feature for feature in REQUIRED_FEATURES if feature not in features]:
            raise MatcherUnavailable(f"sentry-match at {self.binary!r} lacks {missing}: build it from a newer Sentry")
        if not isinstance(report.get("matcher"), str) or not report["matcher"]:
            raise MatcherUnavailable(f"sentry-match at {self.binary!r} does not say which body matcher it implements: build it from a newer Sentry")
        self.version = report["matcher"]
        self._checked = True

    def evaluate_sync(self, predicate: dict[str, Any], samples: list[dict[str, Any]], *, target: str) -> MatchReport:
        self.check_available()
        with tempfile.TemporaryDirectory(prefix="loop-match-") as folder:
            predicate_path, requests_path = Path(folder) / "predicate.json", Path(folder) / "requests.jsonl"
            predicate_path.write_text(json.dumps(predicate), encoding="utf-8")
            args = ["-target", target, "-predicate", str(predicate_path), "-max-inspect-bytes", str(self.max_inspect_bytes)]
            if samples:
                requests_path.write_text("".join(json.dumps(sample) + "\n" for sample in samples), encoding="utf-8")
                args += ["-requests", str(requests_path)]
            code, report = self._run(args)
        if code not in (0, 1, 3):
            raise MatcherUnavailable(f"sentry-match exited {code}: {str(report.get('error') or '')[:400]}")
        if not report.get("valid"):
            return MatchReport(valid=False, error=str(report.get("error") or "the predicate was refused"))
        results = report.get("results") or []
        if len(results) != len(samples):
            raise MatcherUnavailable(f"sentry-match judged {len(results)} of {len(samples)} requests")
        return MatchReport(
            valid=True,
            conditions=int(report.get("conditions") or 0),
            results=tuple(
                SampleResult(
                    index=int(result["index"]),
                    label=str(result.get("label") or ""),
                    outcome=str(result["outcome"]),
                    matched=bool(result["matched"]),
                    reasons=tuple(str(reason) for reason in (result.get("reasons") or [])),
                    body_passed=bool(result.get("body_passed")),
                    canonical_path=str(result.get("canonical_path") or ""),
                    canonical_query=str(result.get("canonical_query") or ""),
                )
                for result in results
            ),
        )

    async def evaluate(self, predicate: dict[str, Any], samples: list[dict[str, Any]], *, target: str) -> MatchReport:
        return await asyncio.to_thread(self.evaluate_sync, predicate, samples, target=target)


def platform_matcher(capabilities: Any) -> str:
    """The body matcher a Sentry platform says it compiles clauses for: "" if it does not say."""
    for action in (capabilities.get("actions") or []) if isinstance(capabilities, dict) else []:
        body = action.get("body") if isinstance(action, dict) else None
        if isinstance(body, dict) and isinstance(body.get("matcher"), str) and body["matcher"]:
            return body["matcher"]
    return ""


def same_matcher(mine: str, capabilities: Any) -> None:
    """Refuse to decide with a matcher that is not the one the target's Sentry decides with.

    Loop's check is Sentry's own matcher, built into Loop's image. It says what the gateway will do
    only if the two are the same version: a gateway that decides an upload longer than the
    inspection limit part by part, and a matcher that calls every such upload undecided, disagree
    about whether a patch denies legitimate use."""
    theirs = platform_matcher(capabilities)
    if not theirs:
        raise MatcherUnavailable("the target's Sentry does not say which body matcher it implements (GET /v1/capabilities): it is older than "
                                 "this Loop's sentry-match, and Loop's check would not say what its gateway does")
    if mine and theirs != mine:
        raise MatcherUnavailable(f"the target's Sentry decides request bodies with {theirs}, and this Loop's sentry-match implements {mine}: "
                                 "Loop's check would not say what the gateway does. Build Loop's sentry-match from the Sentry that is deployed.")
