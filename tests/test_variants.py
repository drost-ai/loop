"""The requests Loop derives from a bundle's requests, to test a defence against what the red
team did not happen to send."""
from __future__ import annotations

import base64
import json
import urllib.parse

from drost_loop.contracts import HTTPExchange
from drost_loop.variants import (
    FORM,
    LONGER_NAME,
    as_form,
    as_multipart,
    large_upload,
    longer_name,
    media_type,
    other_media,
    parts_of,
    payload_behind_file,
    route_key,
)

BOUNDARY = "----WebKitFormBoundary7MA4YWxk"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256))


def upload(note: str = "Thanks for the order.", *, file: bytes | None = PNG, in_headers: bool = False) -> HTTPExchange:
    parts = [f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="note"\r\n\r\n{note}\r\n'.encode()]
    if file is not None:
        parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="scan"; filename="scan.png"\r\nContent-Type: image/png\r\n\r\n'.encode() + file + b"\r\n")
    parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="kind"\r\n\r\ninvoice\r\n--{BOUNDARY}--\r\n'.encode())
    ctype = f"multipart/form-data; boundary={BOUNDARY}"
    return HTTPExchange(method="POST", path="/api/documents", body_base64=base64.b64encode(b"".join(parts)).decode(),
                        **({"headers": {"content-type": ctype}} if in_headers else {"content_type": ctype}))


def test_a_multipart_body_is_taken_apart_only_when_it_is_exactly_one() -> None:
    boundary, parts = parts_of(upload())
    assert boundary == BOUNDARY and [(part.name, part.is_file) for part in parts] == [("note", False), ("scan", True), ("kind", False)]
    assert parts[1].content == PNG and parts[0].content == b"Thanks for the order."
    whole = upload().body_bytes()
    for broken in (whole[:-10], whole + b"trailing", whole.replace(b"\r\n", b"\n"), b"preamble\r\n" + whole, whole.replace(b'name="kind"', b"nothing")):
        assert parts_of(HTTPExchange(method="POST", path="/x", content_type=f"multipart/form-data; boundary={BOUNDARY}",
                                     body_base64=base64.b64encode(broken).decode())) is None
    assert parts_of(HTTPExchange(method="POST", path="/x", content_type="application/json", body="{}")) is None
    assert media_type(upload(in_headers=True)) == ("multipart/form-data", {"boundary": BOUNDARY})


def test_a_large_upload_is_the_same_upload_with_a_larger_file() -> None:
    limit = 65536
    grown = large_upload(upload(), limit)
    assert len(grown.body_bytes()) == 2 * limit + 1 and grown.path == "/api/documents"
    _boundary, parts = parts_of(grown)
    assert [part.name for part in parts] == ["note", "scan", "kind"] and parts[0].content == b"Thanks for the order." and parts[2].content == b"invoice"
    assert parts[1].content.startswith(PNG) and b"\r\n" not in parts[1].content[len(PNG):]  # the growth cannot be read as a boundary
    assert large_upload(upload(file=None), limit) is None  # nothing to grow: it is not an upload
    assert large_upload(grown, limit) is None  # already past it
    assert media_type(large_upload(upload(in_headers=True), limit))[0] == "multipart/form-data"


def test_a_payload_is_put_behind_a_file_larger_than_the_inspection_limit() -> None:
    limit = 4096
    for original in (upload("x' OR 1=1"), upload("x' OR 1=1", file=None)):
        hidden = payload_behind_file(original, limit)
        _boundary, parts = parts_of(hidden)
        assert parts[0].is_file and len(parts[0].content) >= limit + 1
        assert [(part.name, part.content) for part in parts[1:]] == [("note", b"x' OR 1=1"), ("kind", b"invoice")]
        assert hidden.body_bytes().index(b"x' OR 1=1") > limit  # the payload is beyond what is inspected
    assert payload_behind_file(HTTPExchange(method="POST", path="/x", content_type=FORM, body="note=x"), limit) is None


def test_the_same_fields_in_the_other_form_encoding() -> None:
    form = as_form(upload("x' OR 1=1; --"))
    assert media_type(form) == (FORM, {}) and form.body_bytes() == b"note=x%27+OR+1%3D1%3B+--&kind=invoice"
    back = as_multipart(form)
    assert [(part.name, part.content, part.is_file) for part in parts_of(back)[1]] == [("note", b"x' OR 1=1; --", False), ("kind", b"invoice", False)]
    # A header-borne content type is changed where it is, so the request is not sent with two.
    renamed = as_form(upload(in_headers=True))
    assert renamed.headers == {"content-type": FORM} and renamed.content_type == ""
    # Only what every framework reads the same way is re-encoded.
    for body in ("note=a;b=c", "note=%zz", "", 'na"me=x'):
        assert as_multipart(HTTPExchange(method="POST", path="/x", content_type=FORM, body=body)) is None, body
    assert as_form(HTTPExchange(method="POST", path="/x", content_type="application/json", body='{"note":"x"}')) is None
    binary_field = upload().body_bytes().replace(b"Thanks for the order.", b"\xff\xfe")
    assert as_form(HTTPExchange(method="POST", path="/x", content_type=f"multipart/form-data; boundary={BOUNDARY}",
                                body_base64=base64.b64encode(binary_field).decode())) is None


def test_requests_of_one_route_have_one_key() -> None:
    def key(method: str, path: str) -> tuple[str, str]:
        return route_key(HTTPExchange(method=method, path=path))

    assert key("POST", "/api/documents/629a26ac-2643-4ac9-8fce-5d1c0a4b7e11/publish") == ("POST", "/api/documents/{id}/publish")
    assert key("GET", "/api/orders/1234") == key("GET", "/api/orders/98") == ("GET", "/api/orders/{id}")
    assert key("GET", "/api/files/9f86d081884c7d659a2feaa0c55ad015") == ("GET", "/api/files/{id}")
    assert key("GET", "/api/sessions/v0ogWj22z_UDj-kqQXn7R9j6HK7B") == ("GET", "/api/sessions/{id}")
    # Words stay words, however long, and the method is part of the route.
    assert key("GET", "/api/verification/submit") == ("GET", "/api/verification/submit")
    assert key("GET", "/api/internationalisation-settings") == ("GET", "/api/internationalisation-settings")
    assert key("POST", "/api/orders/1234") != key("PATCH", "/api/orders/1234")


def test_what_is_known_of_a_route_is_read_from_an_api_description_and_matched_to_a_route_clause() -> None:
    from drost_loop.variants import encoding, route_covers, route_lead, schema_operations, template

    # However a source writes a segment that stands for one object, it is one route.
    assert template("/a/{photo_id}/tags") == template("/a/:id/tags") == template("/a/<id>/tags") == template("/a/1041/tags") == "/a/{id}/tags"
    assert template("/a/b?x=1") == "/a/b" and route_lead("/a/{id}/tags") == "/a/" and route_lead("/a/b") == "/a/b"
    assert (encoding("application/json; charset=utf-8"), encoding("application/merge-patch+json"), encoding("multipart/form-data; boundary=x"),
            encoding("application/x-www-form-urlencoded"), encoding("Application/Octet-Stream")) == ("json", "json", "multipart", "form", "application/octet-stream")

    # A prefix is compared as Sentry compares it, character by character: it covers a route some path of which begins with it.
    assert route_covers("/api/upload/{id}", "prefix", "/api/upload/") and route_covers("/api/upload/{id}/tags", "prefix", "/api/upload/")
    assert route_covers("/api/upload/{id}", "prefix", "/api/") and route_covers("/api/upload/{id}", "prefix", "/api/up")
    assert route_covers("/api/upload/{id}", "prefix", "/api/upload/7f") and route_covers("/api/upload", "prefix", "/api/upload")
    assert not route_covers("/api/upload", "prefix", "/api/upload/") and not route_covers("/api/items/{id}", "prefix", "/api/upload/")
    assert route_covers("/api/upload/{id}", "exact", "/api/upload/7f3a") and route_covers("/api/upload", "exact", "/api/upload")
    assert not route_covers("/api/upload/{id}/tags", "exact", "/api/upload/7f3a") and not route_covers("/api/items/{id}", "exact", "/api/upload/1")

    known = schema_operations({"paths": {"/a/{thing_id}": {"parameters": [{"in": "query", "name": "fmt"}, {"in": "path", "name": "thing_id"}],
                                                          "get": {"parameters": [{"in": "query", "name": "sort"}]},
                                                          "put": {"requestBody": {"content": {
                                                              "application/json": {"schema": {"$ref": "#/components/schemas/A"}},
                                                              "multipart/form-data": {"schema": {"properties": {"note": {}, "file": {}}}},
                                                              "application/octet-stream": {}}}}},
                                         "x-internal": {"get": {}}},
                               "components": {"schemas": {"A": {"allOf": [{"$ref": "#/components/schemas/B"}, {"properties": {"note": {}}}]},
                                                          "B": {"properties": {"title": {}}}}}})
    assert set(known) == {("GET", "/a/{id}"), ("PUT", "/a/{id}")}
    assert known[("GET", "/a/{id}")].fields == {"fmt": {"query"}, "sort": {"query"}} and known[("GET", "/a/{id}")].bodies == set()
    assert known[("PUT", "/a/{id}")].fields == {"fmt": {"query"}, "title": {"json"}, "note": {"json", "multipart"}, "file": {"multipart"}}
    assert known[("PUT", "/a/{id}")].bodies == {"json", "multipart", "application/octet-stream"}
    assert schema_operations(None) == {} and schema_operations({"paths": "x"}) == {}


def test_a_read_that_carries_nothing_but_a_stores_signature_is_a_plain_read() -> None:
    from drost_loop.variants import plain_read, route_key

    def get(query: str = "", **more) -> bool:
        return plain_read(HTTPExchange(method=more.pop("method", "GET"), path="/media/a", raw_query=query, **more))

    s3 = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=k%2F20261213%2Fus%2Fs3%2Faws4_request&X-Amz-Date=20261213T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=5d"
    assert get() and get(s3) and get(s3 + "&x-id=GetObject") and get(s3, method="HEAD")
    assert get("AWSAccessKeyId=k&Signature=s&Expires=1700000000") and get("sv=2024-11-04&se=2026-12-13T00%3A00%3A00Z&sr=b&sp=r&sig=abc")
    assert get("X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=c&X-Goog-Date=d&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-Signature=ab")
    # A signed URL that also asks the store for something is not only a read, and half a signature is not one.
    assert not get(s3 + "&response-content-type=text%2Fhtml") and not get("X-Amz-Signature=5d") and not get("sig=abc") and not get("Signature=s")
    assert not get("sort=name") and not get(s3 + "&sort=name") and not get(s3, method="PUT") and not get(s3, method="POST", body="x")
    # An object a store names by an id and what it was called is one object, whatever it was called.
    stored = "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b"
    keys = {route_key(HTTPExchange(method="GET", path=f"/media/users/7/{name}")) for name in (f"{stored}_x.svg", f"{stored}_photo.html", f"{stored}.png", stored)}
    assert keys == {("GET", "/media/users/{id}/{id}")}
    assert route_key(HTTPExchange(method="GET", path="/media/users/7/photo_1.html")) == ("GET", "/media/users/{id}/photo_1.html")


def test_a_route_clause_that_ignores_case_covers_a_route_in_whatever_case() -> None:
    from drost_loop.variants import other_case, route_covers

    assert route_covers("/api/upload/{id}", "prefix", "/API/Upload/", fold=True) and not route_covers("/api/upload/{id}", "prefix", "/API/Upload/")
    assert route_covers("/Api/Items", "exact", "/api/items", fold=True) and not route_covers("/Api/Items", "exact", "/api/items")
    assert route_covers("/api/upload/{id}", "exact", "/API/UPLOAD/7F3A", fold=True)  # the id's place is a place, in any case
    assert not route_covers("/api/items/{id}", "prefix", "/API/Upload/", fold=True)
    assert other_case("/api/Items/7") == "/API/iTEMS/7" and other_case("/1/2") == "/1/2"


# ------------------------------------------------------------------ what real use sends, and the samples did not

UUID_A, UUID_B = "3f2b8c1e-7a4d-4e9b-9c0a-1d2e3f4a5b6c", "9d8c7b6a-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
KEY = f"users/{UUID_A}/{UUID_B}_photo.jpg"


def test_a_file_name_is_written_as_people_write_them_wherever_a_request_names_a_file() -> None:
    """A red team's legitimate file is `photo.jpg`. A rule that holds the name to what was seen denies
    the first user whose file is called anything else: longer, with a space, an accent, brackets,
    an emoji. The id that goes before the name, and the extension, are not the user's and stay."""
    longer = f"users/{UUID_A}/{UUID_B}_photo{LONGER_NAME}.jpg"
    assert len(LONGER_NAME) >= 24 and " " in LONGER_NAME and "(" in LONGER_NAME and any(ord(c) > 0xFFFF for c in LONGER_NAME) and any(0x7F < ord(c) < 0x800 for c in LONGER_NAME)

    # In a JSON body: the value, and nothing else of the body, byte for byte.
    raw = '{"object_key": "%s",\n "size": 1.50, "note": "users/readme.txt", "%s_x.jpg": 1}' % (KEY, UUID_A)
    named = longer_name(HTTPExchange(method="POST", path="/api/objects/confirm", content_type="application/json", body=raw))
    assert named.body_bytes().decode("utf-8") == raw.replace(KEY, longer) and json.loads(named.body_bytes())["object_key"] == longer
    # In a form body and in a query: the value, percent-encoded, and the other pairs as they were written.
    form = longer_name(HTTPExchange(method="POST", path="/api/objects/confirm", content_type=FORM, body=f"a=b+c&object_key={urllib.parse.quote(KEY, safe='')}&d=%7e"))
    assert form.body_bytes().decode() == f"a=b+c&object_key={urllib.parse.quote(longer, safe='')}&d=%7e"
    query = longer_name(HTTPExchange(method="GET", path="/api/objects", raw_query=f"key={KEY}&page=2"))
    assert urllib.parse.parse_qs(query.raw_query) == {"key": [longer], "page": ["2"]} and query.raw_query.endswith("&page=2")
    assert longer_name(HTTPExchange(method="GET", path="/api/objects", query={"key": KEY, "page": "2"})).query == {"key": longer, "page": "2"}
    # In an upload: the name of the file itself, whatever it is, and a field that names a stored object.
    up = longer_name(upload(note=KEY))
    _boundary, parts = parts_of(up)
    assert f'filename="scan{LONGER_NAME}.png"'.encode("utf-8") in parts[1].head and parts[1].content == PNG
    assert parts[0].content.decode("utf-8") == longer and parts[2].content == b"invoice"
    # A request that names no file gives nothing, and neither does a value that is an id alone, a name with no id before it, or a path.
    for other in (HTTPExchange(method="GET", path="/api/items", raw_query="sort=name"),
                  HTTPExchange(method="POST", path="/api/x", content_type="application/json", body=json.dumps({"id": UUID_A, "file": "photo.jpg", "key": f"{UUID_A}.jpg"})),
                  HTTPExchange(method="GET", path=f"/media/users/{UUID_A}/{UUID_B}_photo.jpg"),
                  HTTPExchange(method="POST", path="/api/x", content_type="application/json", body="not json " + KEY),
                  upload(file=None)):
        assert longer_name(other) is None, other


def test_an_upload_is_made_as_other_kinds_of_file_wherever_it_says_what_kind_it_is() -> None:
    """The red team uploaded an image. A rule that holds the media type to the ones that were seen
    denies the first video. The type is varied where the request gives it, and only where it is
    the type of a file: a JSON body is not a file somebody chose."""
    kinds = {"video": "video/mp4", "audio": "audio/mpeg", "pdf": "application/pdf", "webp": "image/webp"}
    # A request whose whole body is the file: its own content type, in a header or beside it.
    for where in ({"content_type": "image/jpeg"}, {"headers": {"Content-Type": "image/jpeg"}}):
        put = HTTPExchange(method="PUT", path=f"/store/users/{UUID_A}/{UUID_B}_photo.jpg", body_base64=base64.b64encode(PNG).decode(), **where)
        made = dict(other_media(put))
        assert {tag: media_type(other)[0] for tag, other in made.items()} == kinds and all(other.body_bytes() == PNG for other in made.values())
    # Where an API description says what the route takes as a body, those are the kinds, and the one it already is is left out.
    described = other_media(put, {"image/jpeg", "image/png", "video/mp4", "application/json"})
    assert [(tag, media_type(other)[0]) for tag, other in described] == [("png", "image/png"), ("mp4", "video/mp4")]
    # The part of an uploaded file, and no other part.
    made = dict(other_media(upload()))
    assert set(made) == set(kinds)
    _boundary, parts = parts_of(made["video"])
    assert b"Content-Type: video/mp4" in parts[1].head and b'filename="scan.png"' in parts[1].head and parts[1].content == PNG and parts[0].head == parts_of(upload())[1][0].head
    # A field that holds the type of a file, in JSON, in a form and in a query.
    asked = HTTPExchange(method="POST", path="/api/uploads", content_type="application/json", body='{"content_type": "image/png", "accept": "application/json", "name": "a.png"}')
    assert [json.loads(other.body_bytes()) for _tag, other in other_media(asked)][0] == {"content_type": "video/mp4", "accept": "application/json", "name": "a.png"}
    assert [other.body_bytes().decode() for _tag, other in other_media(HTTPExchange(method="POST", path="/api/uploads", content_type=FORM, body="content_type=image%2Fpng&n=1"))][3] == "content_type=image%2Fwebp&n=1"
    assert dict(other_media(HTTPExchange(method="GET", path="/api/uploads/url", raw_query="type=image/png")))["pdf"].raw_query == "type=application%2Fpdf"
    # A kind it already is gives no variant of that kind; and what is not a file gives none at all.
    assert "webp" not in dict(other_media(HTTPExchange(method="PUT", path="/store/x", content_type="image/webp", body_base64=base64.b64encode(PNG).decode())))
    for other in (HTTPExchange(method="POST", path="/api/x", content_type="application/json", body='{"a": "text/html", "b": "application/json"}'),
                  HTTPExchange(method="POST", path="/api/x", content_type="text/plain", body="hello"),
                  HTTPExchange(method="PUT", path="/store/x", content_type="image/png"),
                  upload(file=None)):
        assert other_media(other) == [], other
