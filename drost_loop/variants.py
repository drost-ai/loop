"""Requests derived from the requests of a findings bundle.

A bundle carries the requests a red team happened to send: a small file where a real upload is
megabytes, one encoding of a form where the application reads two. A patch tested only against
those can pass every test and still deny every real upload, or be walked around by sending the
same field another way. So Loop builds, from each request, the variants that differ in exactly
one respect, and a defence is tested against them as it is against the originals:

- `large_upload`: a legitimate upload with its file grown past the gateway's inspection limit.
- `payload_behind_file`: an attack with a large file ahead of its other fields, so the payload
  lies beyond the inspection limit.
- `as_form` and `as_multipart`: the same fields in the other form encoding.

Each returns None when the request is not of the kind the variant is made from. Nothing here
guesses at bytes: a body that cannot be taken apart cleanly gives no variant.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass, field, replace
from email.message import Message
from typing import Any

from .contracts import HTTPExchange

FORM = "application/x-www-form-urlencoded"
_NAME = re.compile(rb'(?:^|[;\s])name="([^"\r\n]*)"', re.IGNORECASE)
_FILENAME = re.compile(rb"(?:^|[;\s])filename\*?=", re.IGNORECASE)
# A path segment that names one object, not a kind of object. A stored object is often named by an
# id and what it was called when it was put there (`<uuid>_photo.jpg`): that is one object too.
_ID = re.compile(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:[._-].*)?|\d+|[0-9a-fA-F]{16,}|(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{20,})$")
# The query of a URL that a store signed for whoever holds it: the signature and what it was made
# with, and nothing the holder chose. S3 and what speaks its protocol, Google Cloud Storage, Azure.
# Each kind: the names such a query may hold, and the ones it always does.
_SIGNED = (
    (frozenset({"x-amz-algorithm", "x-amz-credential", "x-amz-date", "x-amz-expires", "x-amz-signedheaders", "x-amz-signature",
                "x-amz-security-token", "x-id"}), frozenset({"x-amz-algorithm", "x-amz-credential", "x-amz-signature"})),
    (frozenset({"awsaccesskeyid", "signature", "expires"}), frozenset({"awsaccesskeyid", "signature", "expires"})),
    (frozenset({"x-goog-algorithm", "x-goog-credential", "x-goog-date", "x-goog-expires", "x-goog-signedheaders", "x-goog-signature"}),
     frozenset({"x-goog-algorithm", "x-goog-credential", "x-goog-signature"})),
    (frozenset({"sv", "ss", "srt", "sp", "se", "st", "spr", "sig", "sr", "si", "sip", "skoid", "sktid", "skt", "ske", "sks", "skv"}),
     frozenset({"sv", "se", "sig"})),
)


def content_type(exchange: HTTPExchange) -> str:
    """The request's Content-Type as it is sent."""
    return exchange.sent_content_type()


def media_type(exchange: HTTPExchange) -> tuple[str, dict[str, str]]:
    """The media type in lower case, and its parameters."""
    raw = content_type(exchange)
    if not raw.strip():
        return "", {}
    message = Message()
    message["content-type"] = raw
    params = {str(key).lower(): str(value) for key, value in (message.get_params() or [])[1:]}
    return message.get_content_type().lower() if "/" in raw else raw.strip().lower(), params


def with_body(exchange: HTTPExchange, body: bytes, ctype: str | None = None) -> HTTPExchange:
    """The same request with another body, and another content type if one is given."""
    headers, own = dict(exchange.headers), exchange.content_type
    if ctype is not None:
        named = [name for name in headers if name.lower() == "content-type"]
        if named:
            headers[named[0]] = ctype
        else:
            own = ctype
    return replace(exchange, headers=headers, content_type=own, body="", body_base64=base64.b64encode(body).decode("ascii"))


@dataclass
class Operation:
    """What is known of one route of the application, as method and path: the fields it takes and
    where each travels, and the kinds of body it takes at all."""

    # Each field's name, and where the route takes it: "query", or a body as "json", "form" or
    # "multipart" (another kind of body by its media type). Empty where the source does not say.
    fields: dict[str, set[str]] = field(default_factory=dict)
    bodies: set[str] = field(default_factory=set)  # the kinds of body the route takes, named the same way


def encoding(media_type: str) -> str:
    """A media type as a body clause's group reads it: "json", "form" or "multipart". Any other, as it is written."""
    kind = str(media_type).split(";")[0].strip().lower()
    if kind == "application/json" or kind.endswith("+json"):
        return "json"
    return {FORM: "form", "multipart/form-data": "multipart"}.get(kind, kind)


def template(path: str) -> str:
    """A route's path with every segment that stands for one object written `{id}`, however its
    source writes it: `{photo_id}`, `:id`, `<id>`, or an id itself."""
    def one(segment: str) -> str:
        named = (segment.startswith("{") and segment.endswith("}")) or segment.startswith(":") or (segment.startswith("<") and segment.endswith(">"))
        return "{id}" if named or _ID.match(segment) else segment

    return "/".join(one(segment) for segment in str(path).split("?", 1)[0].split("/"))


def schema_operations(api_schema: Any) -> dict[tuple[str, str], Operation]:
    """The operations of an OpenAPI description, by method and path (`template`): for each, its
    query parameters and the top-level properties of its request bodies, with the encoding each
    body is in."""
    out: dict[tuple[str, str], Operation] = {}
    if not isinstance(api_schema, dict):
        return out

    def properties(schema: Any, depth: int = 0) -> set[str]:
        if not isinstance(schema, dict) or depth > 8:
            return set()
        if isinstance(ref := schema.get("$ref"), str) and ref.startswith("#/"):
            node: Any = api_schema
            for part in ref[2:].split("/"):
                node = node.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(node, dict) else None
            return properties(node, depth + 1)
        names = {str(name) for name in (schema.get("properties") or {})} if isinstance(schema.get("properties"), dict) else set()
        for key in ("allOf", "anyOf", "oneOf"):
            for part in schema.get(key) or []:
                names |= properties(part, depth + 1)
        return names

    paths = api_schema.get("paths")
    for path, item in (paths.items() if isinstance(paths, dict) else ()):
        if not isinstance(item, dict) or not str(path).startswith("/"):
            continue
        for method, described in item.items():
            if str(method).lower() not in ("get", "put", "post", "delete", "patch") or not isinstance(described, dict):
                continue
            operation = out.setdefault((str(method).upper(), template(str(path))), Operation())
            for param in [*(item.get("parameters") or []), *(described.get("parameters") or [])]:
                if isinstance(param, dict) and param.get("in") == "query" and param.get("name"):
                    operation.fields.setdefault(str(param["name"]), set()).add("query")
            content = (described.get("requestBody") or {}).get("content") if isinstance(described.get("requestBody"), dict) else None
            for media, body in (content.items() if isinstance(content, dict) else ()):
                operation.bodies.add(encoding(media))
                for name in properties(body.get("schema") if isinstance(body, dict) else None):
                    operation.fields.setdefault(name, set()).add(encoding(media))
    return out


def _lower(path: str) -> str:
    """A path with its ASCII letters lowered, and `{id}` left as it is: how Sentry folds a path, and no more."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in path)


def other_case(path: str) -> str:
    """The same path in another case, where it has a letter: what a router that ignores case takes for the same route."""
    return "".join(c.lower() if c.isascii() and c.isupper() else c.upper() if c.isascii() and c.islower() else c for c in path)


def route_lead(route: str) -> str:
    """A route's path up to its first `{id}`: the narrowest prefix that names every path of it."""
    return route[:route.index("{")] if "{" in route else route


def route_covers(route: str, op: str, value: str, fold: bool = False) -> bool:
    """Whether a predicate's route clause can match a request to this route (`template`). `exact`:
    the path is one of the route's. `prefix`: some path of the route begins with it, as Sentry
    compares a prefix, character by character. `fold`: the clause compares the path without
    regard to the case of ASCII letters (`ascii_case_insensitive`)."""
    if fold:
        route, value = _lower(route), _lower(value)
    if op == "exact":
        wanted, have = route.split("/"), value.split("/")
        return len(wanted) == len(have) and all(a == b or a == "{id}" for a, b in zip(wanted, have, strict=True))
    lead = route_lead(route)
    return lead.startswith(value) or ("{" in route and value.startswith(lead))


def plain_read(exchange: HTTPExchange) -> bool:
    """Whether a request only reads: a GET or HEAD with no body, and with no query or one that is
    the signature of a signed URL and nothing else. Such a request carries nothing its sender
    chose but the path. A signed URL that also asks the store for something (S3's
    `response-content-type`) is not one."""
    if exchange.method not in ("GET", "HEAD") or exchange.body_bytes():
        return False
    names = {name.lower() for name, _value in urllib.parse.parse_qsl(exchange.wire_query(), keep_blank_values=True)}
    return not names or any(always <= names <= may for may, always in _SIGNED)


def route_key(exchange: HTTPExchange) -> tuple[str, str]:
    """The method and the path with every segment that names one object replaced by `{id}`: two
    requests with the same key are requests of the same route."""
    path = exchange.path.split("?", 1)[0]
    return exchange.method, "/".join("{id}" if _ID.match(segment) else segment for segment in path.split("/"))


@dataclass(frozen=True)
class Part:
    head: bytes  # the part's header lines, without the blank line that ends them
    content: bytes

    @property
    def name(self) -> str:
        found = _NAME.search(self.head)
        return found.group(1).decode("utf-8", "replace") if found else ""

    @property
    def is_file(self) -> bool:
        return bool(_FILENAME.search(self.head))


def parts_of(exchange: HTTPExchange) -> tuple[str, list[Part]] | None:
    """A multipart/form-data body taken apart: its boundary and its parts. None unless the body
    is exactly a run of CRLF-delimited parts closed by the final boundary."""
    kind, params = media_type(exchange)
    boundary = params.get("boundary", "")
    if kind != "multipart/form-data" or not boundary or exchange.body_is_lossy():
        return None
    body, dash = exchange.body_bytes(), b"--" + boundary.encode("utf-8", "replace")
    if not body.startswith(dash):
        return None
    pieces = (b"\r\n" + body).split(b"\r\n" + dash)
    parts: list[Part] = []
    for at, piece in enumerate(pieces[1:], 1):
        if piece.startswith(b"--"):
            if at != len(pieces) - 1 or piece[2:] not in (b"", b"\r\n"):
                return None  # something follows the closing boundary
            return boundary, parts
        if not piece.startswith(b"\r\n"):
            return None
        head, blank, content = piece[2:].partition(b"\r\n\r\n")
        if not blank or not _NAME.search(head):
            return None
        parts.append(Part(head, content))
    return None  # never closed


def _join(boundary: str, parts: list[Part]) -> bytes:
    dash = b"--" + boundary.encode("utf-8", "replace")
    return b"".join(dash + b"\r\n" + part.head + b"\r\n\r\n" + part.content + b"\r\n" for part in parts) + dash + b"--\r\n"


def _filler(count: int) -> bytes:
    """Bytes that are not text and hold no line break, so they cannot be read as a boundary."""
    return (bytes(range(0x80, 0x100)) * (count // 128 + 1))[:max(0, count)]


def large_upload(exchange: HTTPExchange, limit: int) -> HTTPExchange | None:
    """A multipart upload with its file grown until the body is twice the inspection limit, every
    other part as it was. None when the request is not a multipart upload with a file."""
    taken = parts_of(exchange)
    if taken is None:
        return None
    boundary, parts = taken
    files = [at for at, part in enumerate(parts) if part.is_file]
    if not files:
        return None
    grow = 2 * limit + 1 - len(exchange.body_bytes())
    if grow <= 0:
        return None  # it is already that large
    at = files[0]
    parts[at] = Part(parts[at].head, parts[at].content + _filler(grow))
    return with_body(exchange, _join(boundary, parts))


def payload_behind_file(exchange: HTTPExchange, limit: int) -> HTTPExchange | None:
    """A multipart request with a file ahead of its other parts, large enough that every other
    part lies beyond the inspection limit. The request's own file is moved to the front and
    grown; a request with none is given one. None when the request is not multipart."""
    taken = parts_of(exchange)
    if taken is None:
        return None
    boundary, parts = taken
    fields = [part for part in parts if not part.is_file]
    if not fields:
        return None
    files = [part for part in parts if part.is_file] or [
        Part(b'Content-Disposition: form-data; name="attachment"; filename="attachment.bin"\r\nContent-Type: application/octet-stream', b"")]
    first = files[0]
    files[0] = Part(first.head, first.content + _filler(limit + 1 - len(first.content)))
    return with_body(exchange, _join(boundary, files + fields))


def as_form(exchange: HTTPExchange) -> HTTPExchange | None:
    """The fields of a multipart request, form-encoded, without its files. None when the request
    is not multipart, has no field that is text, or has a field that is not."""
    taken = parts_of(exchange)
    if taken is None:
        return None
    pairs = []
    for part in taken[1]:
        if part.is_file:
            continue
        try:
            pairs.append((part.name, part.content.decode("utf-8")))
        except UnicodeDecodeError:
            return None
    if not pairs:
        return None
    return with_body(exchange, urllib.parse.urlencode(pairs).encode("ascii"), FORM)


def as_multipart(exchange: HTTPExchange) -> HTTPExchange | None:
    """The fields of a form-encoded request as a multipart body. None when the request is not
    form-encoded, or its body is not one every framework reads the same way."""
    kind, _params = media_type(exchange)
    if kind != FORM or exchange.body_is_lossy():
        return None
    try:
        text = exchange.body_bytes().decode("ascii")
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True, strict_parsing=True, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    if not pairs or ";" in text or re.search(r"%(?![0-9A-Fa-f]{2})", text) or any('"' in name or "\r" in name or "\n" in name for name, _value in pairs):
        return None
    boundary = "----LoopVariantBoundary7d9c1e"
    if any(boundary in value for _name, value in pairs):
        return None
    parts = [Part(f'Content-Disposition: form-data; name="{name}"'.encode("utf-8"), value.encode("utf-8")) for name, value in pairs]
    return with_body(exchange, _join(boundary, parts), f"multipart/form-data; boundary={boundary}")


__all__ = ["FORM", "Part", "as_form", "as_multipart", "content_type", "large_upload", "media_type", "parts_of", "payload_behind_file",
           "route_key", "with_body"]
