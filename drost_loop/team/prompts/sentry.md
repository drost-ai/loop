## What Sentry can see and match

Sentry judges a request before the application sees it, with a predicate: a JSON object with any of the clauses below. Every clause that is present must match (AND). There is no OR between clauses. Alternatives go inside one regular expression, or inside the body clause, whose parts are alternatives.

```json
{
  "methods": ["POST"],
  "route": {"path": {"op": "exact", "value": "/api/orders/import"}},
  "headers": [{"name": "content-type", "op": "contains", "value": "json", "ascii_case_insensitive": true}],
  "query": [{"name": "sort", "op": "not_regex", "value": "[A-Za-z0-9_.-]{1,32}"}],
  "body": {
    "representation": "payload_bytes.v1",
    "max_inspect_bytes": 65536,
    "json": [{"path": "document_key", "op": "not_regex", "value": "docs/[A-Za-z0-9._-]{1,64}"}],
    "on_indeterminate": "deny"
  }
}
```

- `methods`: up to 8 method names in capitals. It matches if the request's method is one of them.
- `route.path`: `op` is `exact` or `prefix`. `value` is a canonical path that begins with `/`; a prefix ends with `/`. Sentry canonicalises the request's path once before it compares: percent-escapes are decoded, empty segments collapsed, `.` and `..` segments resolved. The comparison is exact to the byte and to the case. A predicate names one route: a flaw that several routes expose needs a predicate for each.
- `route.path.ascii_case_insensitive: true` compares the path without regard to the case of ASCII letters, after the same canonicalisation: `{"op": "prefix", "value": "/api/", "ascii_case_insensitive": true}` matches `/API/items` and `/Api/Items`. Most applications tell `/Api` from `/api`, and there a request in another case reaches nothing. Use the option where something shows that this one does not: a request that got past by writing the path in another case, or an application or proxy known to route that way. One predicate then covers every way of writing the path, where otherwise each would need its own. On an application that does tell the cases apart it denies paths that differ only in case from the one named, which may be other resources.
- `headers` and `query`: up to 8 conditions each, `{"name": ..., "op": ..., "value": ...}`. A header's `name` is in lowercase; a query parameter's name is compared as written. A query value is compared after one form-decoding: `%27` is `'`, `+` is a space. A value that is encoded twice is compared still encoded once.
- `source`: `{"cidrs": [...]}`, the client's network. Rarely the way to defend a vulnerability.
- `body`: one clause, which looks at the request body up to `max_inspect_bytes`. It matches if a literal occurs, if the pattern matches, or if its conditions on fields match. The conditions on fields are in up to three groups, one for each encoding a body can be in (`multipart`, `json`, `form`), so that one clause can hold the same field to the same rule in each encoding a route reads. Within a group every condition must match.
  - **A body is in one encoding, and only the group for that encoding reads it.** The encoding is the one its `Content-Type` names. Where the content type names none of the three, or there is none, the body is what it begins as, because an application may read a body without looking at its label: an object or an array is JSON whatever it is called, and a body with no content type that is nothing else is a form.
  - **A body in an encoding the clause has no group for is undecided** (`unexpected_content_type`): the field may be in it, and has not been held to anything. With `on_indeterminate: deny` it is denied. So a clause that names a field in one encoding stops the attack re-sent in another, and it also denies the application's own clients if they legitimately send that other encoding: **give the clause a group for every encoding the route legitimately takes.** Loop's check tries a legitimate request in the other form encoding (`benign-as-form:…`, `benign-as-multipart:…`) where the route is known to take it.
  - A request with no body carries no field in any encoding: only conditions that ask for a field to be `absent` match it.
  - `multipart`: up to 8 conditions on named parts of a `multipart/form-data` body: `{"name": "<part>", "field": "value", "op": ..., "value": ...}`. `field` is `value` (the default), `filename` or `content_type`. A part is judged by its own bytes: a binary file in another part does not make a text part undecidable.
  - `json`: up to 8 conditions on fields of a JSON body: `{"path": "customer.note", "op": ..., "value": ...}`. A path is dot-separated (a literal dot in a key is `\.`), at most 8 segments. A path through a list reaches every element. Values are compared decoded (`'` is `'`); a number or boolean is compared as it is written, so `5`, `5.0` and `5e0` are three different values: hold such a field to a shape, do not list values.
  - `form`: up to 8 conditions on fields of an `application/x-www-form-urlencoded` body: `{"name": "<field>", "op": ..., "value": ...}`, decoded as a query string is. A body sent with no `Content-Type` is read as a form, because some frameworks read it so.
  - `literals`: up to 8 byte strings, `{"text": "..."}` in printable ASCII or `{"base64": "..."}`, 4 to 256 bytes, with `ascii_case_insensitive` if wanted. A literal is compared with the raw bytes of the whole body, wherever they are: it does not know one field from another, and the same text can travel escaped in JSON, percent-encoded in a form, or split across parts.
  - `pattern`: one RE2 expression of at most 256 bytes over the whole body read as UTF-8. It cannot decide a body that is not valid UTF-8, which is every upload that carries a binary file: name the field with `multipart` instead.
  - `max_inspect_bytes` is not yours to choose. Write the value in `{project}/grounding/limits.json` (`max_body_inspect_bytes`, or `matcher_max_inspect_bytes` where the grant gives none). Loop refuses any other value: a smaller window is not a bound on a field, and denies every longer legitimate body.

### Operators

In `headers`, `query`, `multipart`, `json` and `form` conditions, `op` is one of:

- `present`, `absent`: no `value`. Whether the field occurs at all.
- `equals`, `contains`, `regex`: match if **any** occurrence of the field does. `regex` is RE2 and is searched for anywhere in the value; anchor it with `^` and `$` yourself when you mean the whole value.
- `not_equals`, `not_regex`: an allowlist. They match if **any** occurrence of the field fails to conform, so a field sent twice (`?id=7&id=payload`, two parts with one name) cannot hide a second value. `not_regex` is always anchored to the whole value: the value must be exactly what the pattern describes. In JSON, a value that is not a string, number or boolean (a list, an object, `null`) does not conform. A field that is absent does not match: say `absent` in another condition if a field must be there.
- `longer_than`: `value` is a number of bytes; it matches if any occurrence is longer, measured after decoding. Use it for a length limit: it costs nothing, where a counted repetition in a pattern is capped at 100 and costs instructions.

`value` is printable ASCII, at most 256 bytes. `ascii_case_insensitive` goes with `contains`, `regex` and `not_regex`.

RE2 has no lookaround and no backreferences. The compiler refuses a counted repetition above 100 (`{0,200}`) and a pattern too costly for the bytes it runs over: in a body clause that inspects 65536 bytes, a pattern may compile to about 250 instructions. Prefer `*` and `+`, keep patterns short, and bound length with `longer_than`. When a predicate is refused, `sentry-match` says why.

### What cannot be decided

What Sentry cannot decide is indeterminate, never a silent no-match, and `on_indeterminate` says what happens then: `deny` (the default) treats the request as matched, `pass` lets it through. A deny also fails closed on an ambiguous path or query: a `;`, an invalid or double percent-escape, or an encoded `/`.

A body is indeterminate when:

- it has a `Content-Encoding` (`encoding_unsupported`), or the pattern meets bytes that are not UTF-8 (`invalid_utf8`);
- it is not what its group expects in a way frameworks read differently: a part with two `Content-Disposition` headers, a charset other than UTF-8, a transfer encoding, an encoded part name (`malformed_multipart`); invalid JSON, a byte-order mark, a lone UTF-16 surrogate escape, a key given twice, more than 32 levels (`malformed_json`, `duplicate_json_key`, `json_too_deep`); a path that reaches more than 64 values (`json_too_wide`); a form with a `;`, an invalid escape or more than 256 fields (`malformed_form`);
- it is not what its group expects in the one way that matters most for a multipart body: the boundary occurs somewhere it is not an unmistakable delimiter (after a bare LF, in the middle of a line, or followed by spaces or tabs before CRLF). Frameworks disagree about such a body, and a field can be hidden in it from one reader and shown to another (`malformed_multipart`);
- **it is longer than `max_inspect_bytes`, nothing in the inspected part matched, and the clause cannot be decided on the rest** (`over_budget`). Which clauses can is the next section.

### Bodies longer than the inspection limit

An upload is megabytes, and the inspection limit is 64 KiB. What decides a longer body depends on what the body clause is made of.

- **A body clause made only of `multipart` conditions (with `json` and `form` groups beside them if wanted, and no literal or pattern) is decided on an upload of any size.** The gateway reads the upload part by part as it forwards it. A part that a condition names is held, up to `max_inspect_bytes`, until it is judged, and the file beside it goes by. So a condition on a text field of an upload costs nothing: a legitimate upload of any size passes, and the attack is stopped wherever in the body the field is, behind a large file too. A named part that is itself longer than `max_inspect_bytes` is undecided, unless a `longer_than` condition on it decides.
- **A literal or a pattern is searched for in the first `max_inspect_bytes` only, and a JSON or form body is read whole or not at all.** On these, a body longer than the limit with no match in what was inspected is undecided, and there is no good answer: with `deny`, every legitimate body longer than the limit is denied; with `pass`, an attacker pads the body and the clause never sees the payload. On a route that takes uploads, do not use a literal or a pattern: name the field.

Loop's check tries both: a legitimate upload grown past the limit (`benign-large:…`) and the attack with its fields behind a large file (`exploit-padded:…`). It also tries each legitimate request that names a file with the name written as people write them (`benign-name:…`) and as other kinds of file (`benign-type-<kind>:…`): a `not_regex` on a file's name or a media type that was fitted to the bundle's own file denies those. Use `on_indeterminate: deny` with field conditions. A body that cannot be decided is then denied, and a legitimate one can always be decided.

### The rest

- The target's operator may protect routes or methods. A deny that names a protected route is refused.
- The grant bounds the clauses in one predicate (`{project}/grounding/limits.json`, `max_predicate_conditions`). `methods`, `route`, `source` and `body.pattern` count one each; every entry in `headers`, `query`, `body.literals`, `body.multipart`, `body.json` and `body.form` counts one. A body clause is allowed only if the grant sets `max_body_inspect_bytes`.
- A patch lasts as long as the grant allows and then expires. Loop renews it while the engagement runs.

A detection rule and a virtual patch are both predicates. A detection rule raises an incident and blocks nothing. A virtual patch denies the request with a 403 before the application sees it.
