"""What a defence is tried against: the requests of a bundle, and the requests made from them.

A bundle carries the requests a red team happened to send. Each attack is also tried with its
payload behind a file larger than the gateway's inspection limit and with its fields in the
other form encoding, and each legitimate upload with a file larger than that limit
(`variants.py`). The same requests, under the same labels, are what Loop's check judges a
defence by (`checks.py`) and what the team is given to test with (`project.py`): a defence that
passes the team's own run of Sentry's matcher over them passes Loop's.

Labels are `<kind>:<finding>:<place in its sequence>`. The kinds:

- `exploit`, and `bypass<k>` for the kth sequence that got past the finding's defences;
- either of those with `-bytes` (the bytes a text body had lost put back), `-multipart-bytes` (a
  binary file part beside its fields), `-padded` (its fields behind a file larger than the
  inspection limit), `-as-form` or `-as-multipart` (its fields in the other form encoding);
- `benign`, with `-bytes`, `-multipart-bytes` and `-large` (its file grown past the inspection
  limit), `-name` (its file names as people write them) and `-type-<kind>` (its file as another
  kind of file); and `operator:<n>`, with `-large`, `-name` and `-type-<kind>` likewise, for the
  legitimate requests the operator or the red team supplied beyond the findings' own controls.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import variants
from ..contracts import FindingsBundle, HTTPExchange
from ..matcher import Matcher


def sample_label(kind: str, finding_id: str, index: int) -> str:
    return f"{kind}:{finding_id}:{index}"


_REAL_USE = re.compile(r"^(benign|operator)-(?:name|type-[a-z0-9-]+):(.+)$")


def real_use_of(label: str) -> str:
    """For a legitimate sample made from another by writing its file names as people do, or by making its file
    another kind of file: the label of the sample it was made from. "" for any other sample."""
    found = _REAL_USE.match(label)
    return f"{found.group(1)}:{found.group(2)}" if found else ""


def brief(exchange: HTTPExchange) -> str:
    return f"{exchange.method} {exchange.path.split('?', 1)[0][:120]}"


@dataclass(frozen=True)
class Sequence:
    """A run of requests the defences of a finding must stop: its proof, a sequence that got past
    before, or either of them changed in one respect (`variants.py`)."""

    finding: str
    what: str  # in words, for a report
    prefix: str  # of its samples' labels
    exchanges: tuple[HTTPExchange, ...]
    scored: tuple[int, ...]  # the requests of it that count: all of them, or the ones the change touched
    round: int = 0  # 0: the proof; k: the kth sequence that got past
    derived: bool = False
    required: bool = True  # False: tried and reported, not demanded

    def label(self, at: int) -> str:
        return sample_label(self.prefix, self.finding, at)

    def samples(self) -> list[dict[str, Any]]:
        return [exchange.sample(self.label(at)) for at, exchange in enumerate(self.exchanges)]


@dataclass
class Context:
    """What every defence of one output folder is judged against."""

    bundle: FindingsBundle
    matcher: Matcher | None
    inspect_limit: int | None  # the bytes a body clause inspects: all the grant allows of what the target inspects; 0: none
    max_conditions: int | None  # the clauses the grant allows in one predicate
    sequences: dict[str, list[Sequence]]  # by finding
    benign: list[tuple[str, HTTPExchange]]  # every legitimate request, with its label
    benign_routes: set[tuple[str, str]]  # the routes the bundle's legitimate requests use
    allow_site_wide: bool = False
    # The encodings each route is known to take: from every request of the bundle, what the
    # gateway has seen, and what the red team says of the application's routes.
    reads: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    # What is known of the application's routes, by method and path (`variants.template`): the fields
    # each takes and where, and the kinds of body it takes. From the operator's API description and
    # the red team's account of the routes.
    operations: dict[tuple[str, str], variants.Operation] = field(default_factory=dict)
    # A plain request for each route on which Sentry has seen requests answered 2xx and that no
    # legitimate request above stands for: its label, the request, and how many were answered. They
    # say that the route is used, and nothing of what its requests carry. So they are held against a
    # patch that has no condition but the route, which denies every one of them, and against no other.
    traffic: list[tuple[str, HTTPExchange, int]] = field(default_factory=list)

    def traffic_samples(self) -> list[dict[str, Any]]:
        return [exchange.sample(label, expect_match=False) for label, exchange, _answered in self.traffic]

    def benign_samples(self) -> list[dict[str, Any]]:
        return [exchange.sample(label, expect_match=False) for label, exchange in self.benign]

    def of(self, finding: str) -> list[dict[str, Any]]:
        """Every sample that concerns one finding: its sequences in every form, and its own legitimate requests."""
        mine = [sample for sequence in self.sequences.get(finding, []) for sample in sequence.samples()]
        return mine + [exchange.sample(label, expect_match=False) for label, exchange in self.benign if label.split(":", 1)[1].rsplit(":", 1)[0] == finding]

    def operator_samples(self) -> list[dict[str, Any]]:
        return [exchange.sample(label, expect_match=False) for label, exchange in self.benign if label.startswith("operator")]


def _changed(exchanges: tuple[HTTPExchange, ...], change: Callable[[HTTPExchange], HTTPExchange | None]) -> tuple[tuple[HTTPExchange, ...], tuple[int, ...]]:
    """A sequence with `change` applied to every request it applies to, and which those are."""
    out, touched = [], []
    for at, exchange in enumerate(exchanges):
        other = change(exchange)
        if other is not None:
            touched.append(at)
        out.append(other if other is not None else exchange)
    return tuple(out), tuple(touched)


def whole(exchange: HTTPExchange) -> HTTPExchange:
    """A request with a body that can be taken apart: one whose text body had lost bytes is given
    non-text bytes in their place, which is what it had on the wire."""
    return exchange.with_lost_bytes_restored() if exchange.body_is_lossy() else exchange


MAX_TRAFFIC_ROUTES = 64


def route_block(predicate: dict[str, Any]) -> str:
    """What a predicate denies when it has no condition but the route: every request of its
    methods to that path, whatever the request carries. In words; "" when it asks more of a
    request than where it goes."""
    path = (predicate.get("route") or {}).get("path") or {}
    if predicate.get("query") or predicate.get("headers") or predicate.get("source") or predicate.get("body") or not path.get("value"):
        return ""
    methods = " and ".join(str(method).upper() for method in predicate.get("methods") or []) or "any"
    return f"every {methods} request {'under' if path.get('op') == 'prefix' else 'to'} {path['value']}"


def context(bundle: FindingsBundle, matcher: Matcher | None, *, inspect_limit: int | None, max_conditions: int | None = None,
            bypasses: dict[str, list[tuple[HTTPExchange, ...]]] | None = None, operator_benign: list[HTTPExchange] | None = None,
            route_content_types: dict[tuple[str, str], set[str]] | None = None, allow_site_wide: bool = False,
            operations: dict[tuple[str, str], variants.Operation] | None = None,
            route_traffic: list[tuple[str, str, int]] | None = None) -> Context:
    """Build what a set of defences is judged against, from the bundle Loop holds."""
    bypasses = bypasses or {}
    ctx = Context(bundle=bundle, matcher=matcher, inspect_limit=inspect_limit, max_conditions=max_conditions, sequences={}, benign=[],
                  benign_routes=set(), allow_site_wide=allow_site_wide, operations=dict(operations or {}))
    limit = inspect_limit

    # Which encodings each route is known to read: every request of the bundle, and what the gateway has seen.
    reads: dict[tuple[str, str], set[str]] = {key: set(kinds) for key, kinds in (route_content_types or {}).items()}
    every = [exchange for proof in bundle.findings for exchange in (*proof.exploit_sequence, *proof.benign_controls)]
    every += [exchange for sequences in bypasses.values() for sequence in sequences for exchange in sequence] + list(operator_benign or [])
    for exchange in every:
        if kind := variants.media_type(exchange)[0]:
            reads.setdefault(variants.route_key(exchange), set()).add(kind)

    ctx.reads = reads

    def known_to_read(exchanges: tuple[HTTPExchange, ...], touched: tuple[int, ...], kind: str) -> bool:
        return any(kind in reads.get(variants.route_key(exchanges[at]), ()) for at in touched)

    def other_encodings(prefix: str, rest: str, request: HTTPExchange) -> None:
        """A legitimate form in the other encoding of a form, where the route is known to take it. A body
        clause denies a body in an encoding it has no group for, so a patch that names a field in one
        encoding only would deny the application's own client when it sends the other."""
        for tag, change, kind in (("as-form", variants.as_form, variants.FORM), ("as-multipart", variants.as_multipart, "multipart/form-data")):
            if kind in reads.get(variants.route_key(request), ()) and (other := change(whole(request))) is not None:
                ctx.benign.append((f"{prefix}-{tag}:{rest}", other))

    def real_use(prefix: str, rest: str, request: HTTPExchange) -> None:
        """What real use sends that the samples did not: the file names of a legitimate request as people write
        them, and its file as other kinds of file. A rule fitted to the few tidy requests of a bundle holds a name
        to the longest one seen and a media type to the ones seen, and denies the first user whose file is called
        something else or is another kind of file. Where an API description says which media types the route
        takes as a whole body, those are the kinds and no other."""
        if request.body_is_lossy():
            return  # its bytes are not known: what is made of it is the same body with them put back, and no more
        if (named := variants.longer_name(request)) is not None:
            ctx.benign.append((f"{prefix}-name:{rest}", named))
        described = ctx.operations.get(variants.route_key(request))
        for tag, other in variants.other_media(request, described.bodies if described is not None else None):
            ctx.benign.append((f"{prefix}-type-{tag}:{rest}", other))

    def forms_of(finding: str, what: str, prefix: str, exchanges: tuple[HTTPExchange, ...], round_: int) -> list[Sequence]:
        out = [Sequence(finding, what, prefix, exchanges, tuple(range(len(exchanges))), round_)]
        derived: list[tuple[str, str, Callable[[HTTPExchange], HTTPExchange | None], str | None]] = [
            ("bytes", "with the bytes its text body had lost put back as non-text bytes",
             lambda x: x.with_lost_bytes_restored() if x.body_is_lossy() else None, None),
            ("multipart-bytes", "with a binary file part beside its fields", lambda x: x.with_binary_multipart_sibling(), None),
        ]
        if limit:
            derived.append(("padded", f"with its fields behind a file larger than the {limit}-byte inspection limit",
                            lambda x: variants.payload_behind_file(whole(x), limit), None))
        derived += [("as-form", "with its fields form-encoded", lambda x: variants.as_form(whole(x)), variants.FORM),
                    ("as-multipart", "with its fields as multipart parts", lambda x: variants.as_multipart(whole(x)), "multipart/form-data")]
        for tag, how, change, other_encoding in derived:
            changed, touched = _changed(exchanges, change)
            if touched:
                required = other_encoding is None or known_to_read(exchanges, touched, other_encoding)
                out.append(Sequence(finding, f"{what} {how}", f"{prefix}-{tag}", changed, touched, round_, derived=True, required=required))
        return out

    for proof in bundle.findings:
        finding = proof.finding_id
        ctx.sequences[finding] = forms_of(finding, "exploit sequence", "exploit", proof.exploit_sequence, 0)
        for at, sequence in enumerate(bypasses.get(finding, []), 1):
            ctx.sequences[finding] += forms_of(finding, f"bypass sequence {at}", f"bypass{at}", sequence, at)
        for at, control in enumerate(proof.benign_controls):
            ctx.benign.append((sample_label("benign", finding, at), control))
            ctx.benign_routes.add(variants.route_key(control))
            # A control whose body had lost its bytes is also tried as it was on the wire: not valid UTF-8.
            if control.body_is_lossy():
                ctx.benign.append((sample_label("benign-bytes", finding, at), control.with_lost_bytes_restored()))
            if (sibling := control.with_binary_multipart_sibling()) is not None:
                ctx.benign.append((sample_label("benign-multipart-bytes", finding, at), sibling))
            # A real upload is larger than the red team's: the same upload, past the inspection limit.
            if limit and (large := variants.large_upload(whole(control), limit)) is not None:
                ctx.benign.append((sample_label("benign-large", finding, at), large))
            other_encodings("benign", f"{finding}:{at}", control)
            real_use("benign", f"{finding}:{at}", control)
    for at, sample in enumerate(operator_benign or []):
        ctx.benign.append((f"operator:{at}", sample))
        ctx.benign_routes.add(variants.route_key(sample))
        if limit and (large := variants.large_upload(whole(sample), limit)) is not None:
            ctx.benign.append((f"operator-large:{at}", large))
        other_encodings("operator", str(at), sample)
        real_use("operator", str(at), sample)
    # The routes Sentry saw answered, each by the path it saw answered most, the most used first.
    answered: dict[tuple[str, str], tuple[int, int, str]] = {}
    for method, path, count in route_traffic or []:
        key = variants.route_key(HTTPExchange(method=str(method).upper(), path=path))
        if count > 0 and key not in ctx.benign_routes:
            total, most, best = answered.get(key, (0, 0, path))
            answered[key] = (total + count, max(most, count), path if count > most else best)
    for (method, route), (total, _most, path) in sorted(answered.items(), key=lambda item: (-item[1][0], item[0]))[:MAX_TRAFFIC_ROUTES]:
        ctx.traffic.append((f"traffic:{method} {route}", HTTPExchange(method=method, path=path), total))
    return ctx


