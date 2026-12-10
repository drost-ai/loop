## What Sentry can see and match

Sentry judges a request before the application sees it, with a predicate: a JSON object with any of the clauses below. Every clause that is present must match (AND). Alternatives go inside one regular expression, or in a body clause's list of literals; positive shape allowlists use `not_regex` or `not_equals` so that any request whose field value falls outside the legitimate shape matches (and is denied).

```json
{
  "methods": ["POST"],
  "route": {"path": {"op": "exact", "value": "/api/photos/confirm"}},
  "headers": [{"name": "content-type", "op": "contains", "value": "json", "ascii_case_insensitive": true}],
  "query": [{"name": "sort", "op": "not_regex", "value": "[A-Za-z0-9_.-]{1,32}"}],
  "body": {
    "representation": "payload_bytes.v1",
    "max_inspect_bytes": 16384,
    "json": [{"path": "storage_key", "op": "not_regex", "value": "uploads/[A-Za-z0-9._-]{1,64}"}],
    "on_indeterminate": "deny"
  }
}
```

- `methods`: up to 8 method names in capitals. It matches if the request's method is one of them.
- `route.path`: `op` is `exact` or `prefix`. `value` is a canonical path that begins with `/`; a prefix ends with `/`. Sentry canonicalises the request's path once before it compares: percent-escapes are decoded, empty segments collapsed, `.` and `..` segments resolved. The comparison is exact to the byte and to the case.
- `headers` and `query`: up to 8 conditions each. A header's `name` is in lowercase; a query parameter's name is compared as written. `op` is `present` (no `value`), `absent` (no `value`), `equals`, `not_equals`, `contains`, `regex` or `not_regex`. `value` is printable ASCII, at most 256 bytes. `ascii_case_insensitive` goes with `contains`, `regex` and `not_regex` only (never `equals` or `not_equals`).
  - Positive operators (`present`, `equals`, `contains`, `regex`) match if any occurrence of that header or parameter matches. `absent` matches when the header or parameter is omitted.
  - Negated allowlist operators (`not_equals`, `not_regex`) evaluate with **all-occurrences allowlist semantics** whenever the field is present: if a parameter or header is sent multiple times (`?id=good&id=payload`), the condition matches (denies) if **any** occurrence fails to conform. When the field is omitted altogether, `not_equals` and `not_regex` do not match (combine with `absent` only in a separate detection rule if absence itself is suspicious).
  - `not_regex` is **always anchored to the entire field value** (`\A(?:<pattern>)\z`): the whole value must match `<pattern>`. `regex` is searched anywhere in the value unless you anchor it with `^` and `$`.
  - A query value is compared after one form-decoding: `%27` is `'`, `+` is a space. A value that is encoded twice is compared still encoded once.
- `source`: `{"cidrs": [...]}`, the client's network. Rarely the way to defend a vulnerability.
- `body`: inspects the request body up to `max_inspect_bytes` (`representation` is always `"payload_bytes.v1"`). It supports **structured field matching** (`multipart` and `json`) as well as raw-byte matching (`literals` and `pattern`):
  - `multipart`: up to 8 conditions on named parts of a `multipart/form-data` upload. Each condition is `{"name": "<part_name>", "field": "value", "op": "...", "value": "...", "ascii_case_insensitive": ...}`, where `field` is `"value"` (default when omitted), `"filename"` or `"content_type"`, and `op` is `present`, `absent`, `equals`, `not_equals`, `contains`, `regex` or `not_regex`. All listed `multipart` conditions must match (AND). **Crucially, binary bytes in another multipart part (such as an uploaded PNG or JPEG file) do NOT affect text parts**: `caption` or `folder` is parsed and matched determinately even when a sibling `photo` part carries raw binary bytes, and non-UTF-8 bytes stuffed into an allowlisted `not_regex` part determinately match (deny).
  - `json`: up to 8 conditions on dot-separated field paths inside an `application/json` body (escape literal dots in key names as `\.`). Each condition is `{"path": "user.storage_key", "op": "...", "value": "...", "ascii_case_insensitive": ...}` with the same operators. All listed `json` conditions must match (AND). Traversing an array of objects checks every element; under `not_regex` or `not_equals`, non-scalar values (`null`, nested objects such as `{"$ne": ""}`, arrays) at the path determinately match (deny). Duplicate JSON object keys anywhere in the payload make the body indeterminate (`duplicate_json_key`), which `on_indeterminate: "deny"` blocks.
  - `literals`: up to 8 raw byte substrings (`{"text": "..."}` in printable ASCII or `{"base64": "..."}`, 4 to 256 bytes, optional `ascii_case_insensitive`). Any literal found in the inspected bytes matches.
  - `pattern`: one RE2 expression of at most 256 bytes evaluated over the whole raw body as UTF-8. Do NOT use raw `body.pattern` on `multipart/form-data` uploads that carry binary file parts (use `body.multipart` instead!), because raw binary file bytes make raw `body.pattern` indeterminate (`invalid_utf8`).
  - What cannot be decided (a body longer than `max_inspect_bytes` whose inspected prefix did not yet match, malformed multipart framing, malformed JSON, duplicate JSON keys, or a `Content-Encoding`) is indeterminate, never a silent no-match. `on_indeterminate` says what happens then: `"deny"` (the default, fail-closed) treats the request as matched; `"pass"` lets indeterminate bodies through. Prefer `"on_indeterminate": "deny"` on `body.json` and on `body.multipart` routes whose legitimate uploads fit within `max_inspect_bytes`; if legitimate file uploads on a `body.multipart` route may exceed `max_inspect_bytes`, note whether text fields precede the file or whether `"on_indeterminate": "pass"` is required for large uploads.
- A deny fails closed on ambiguous paths and queries: a `;`, an invalid or double percent-escape, or an encoded `/` is indeterminate, and a deny whose other clauses match treats it as matched.
- RE2 has no lookaround and no backreferences. The compiler refuses a counted repetition above 100 (`{0,200}`) and a pattern too costly for `max_inspect_bytes`. Prefer `*`, `+`, or bounded counts `<= 100` (`{1,64}`). When a predicate is refused, `sentry-match` says why.
- The target's operator may protect routes or methods. A deny that names a protected route is refused.
- The grant bounds the clauses in one predicate (`{project}/grounding/limits.json`, `max_predicate_conditions`). `methods`, `route`, `source` and `body.pattern` count one each; every entry in `headers`, `query`, `body.literals`, `body.multipart` and `body.json` counts one. A body clause is allowed only if the grant sets `max_body_inspect_bytes`, and may inspect at most that many bytes.

A detection rule and a virtual patch are both predicates. A detection rule raises an incident and blocks nothing. A virtual patch denies the request with a 403 before the application sees it.
