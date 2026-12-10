## What Sentry can see and match

Sentry judges a request before the application sees it, with a predicate: a JSON object with any of the clauses below. Every clause that is present must match (AND). There is no OR between clauses and no negation. Alternatives go inside one regular expression, or in one body clause's list of literals.

```json
{
  "methods": ["POST"],
  "route": {"path": {"op": "exact", "value": "/api/items"}},
  "headers": [{"name": "content-type", "op": "contains", "value": "json", "ascii_case_insensitive": true}],
  "query": [{"name": "sort", "op": "regex", "value": "[^A-Za-z0-9_.-]"}],
  "body": {
    "representation": "payload_bytes.v1",
    "max_inspect_bytes": 16384,
    "literals": [{"text": "a literal", "ascii_case_insensitive": true}],
    "pattern": "an RE2 expression",
    "pattern_case_insensitive": true,
    "on_indeterminate": "deny"
  }
}
```

- `methods`: up to 8 method names in capitals. It matches if the request's method is one of them.
- `route.path`: `op` is `exact` or `prefix`. `value` is a canonical path that begins with `/`; a prefix ends with `/`. Sentry canonicalises the request's path once before it compares: percent-escapes are decoded, empty segments collapsed, `.` and `..` segments resolved. The comparison is exact to the byte and to the case.
- `headers` and `query`: up to 8 conditions each. A header's `name` is in lowercase; a query parameter's name is compared as written. `op` is `present` (no `value`), `equals`, `contains` or `regex`. `value` is printable ASCII, at most 256 bytes. `ascii_case_insensitive` goes with `contains` and `regex` only.
  - A condition matches if any occurrence of that header or parameter matches. A parameter sent twice is two occurrences.
  - A query value is compared after one form-decoding: `%27` is `'`, `+` is a space. A value that is encoded twice is compared still encoded once.
  - A `regex` is RE2 and is searched for anywhere in the value. Anchor it with `^` and `$` yourself when you mean the whole value.
- `source`: `{"cidrs": [...]}`, the client's network. Rarely the way to defend a vulnerability.
- `body`: compares the bytes of the request body as they arrive, up to `max_inspect_bytes`. It matches if any literal occurs in them or the pattern matches them.
  - `literals`: up to 8. Each is `{"text": "..."}` in printable ASCII, or `{"base64": "..."}` for other bytes, 4 to 256 bytes long, with `ascii_case_insensitive` if wanted. A literal is compared with the raw bytes.
  - `pattern`: one RE2 expression of at most 256 bytes, read against the inspected bytes as UTF-8.
  - The body is not parsed. Sentry does not know a multipart part, a JSON field or a form field: a literal or a pattern sees the whole body as bytes. The same text can travel in a body in other spellings: escaped in a JSON string (`'`), percent-encoded in a form, split across multipart parts.
  - What cannot be decided is indeterminate, and never a silent no-match. A pattern cannot decide a body that is not valid UTF-8, which is every upload that carries a binary file. Nothing can decide a body longer than `max_inspect_bytes` whose inspected part does not match, or a body with a `Content-Encoding`. `on_indeterminate` says what happens then: `deny` (the default) treats the request as matched, `pass` lets it through. A patch that relies on a pattern over uploads and lets indeterminate bodies pass does not see those uploads at all.
- A deny fails closed on ambiguous input. A path or a query that cannot be canonicalised with certainty (a `;`, an invalid or double percent-escape, an encoded `/`) is indeterminate, and a deny whose other clauses match treats it as matched.
- RE2 has no lookaround and no backreferences. The compiler also refuses a counted repetition above 100 (`{0,200}`) and a pattern too costly for the bytes it inspects. Prefer `*` and `+`. When a predicate is refused, the compiler says why.
- The target's operator may protect routes or methods. A deny that names a protected route is refused.
- The grant bounds the clauses in one predicate (`{project}/grounding/limits.json`, `max_predicate_conditions`). Methods, the route, the source and a body pattern count one each. Every header condition, query condition and body literal counts one. A body clause is allowed only if the grant sets `max_body_inspect_bytes`, and may inspect at most that many bytes.

A detection rule and a virtual patch are both predicates. A detection rule raises an incident and blocks nothing. A virtual patch denies the request with a 403 before the application sees it.
