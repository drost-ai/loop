#!/usr/bin/env python3
"""Local sandbox web application for testing Drost Loop + Drost Sentry Shield Mode.

Runs a lightweight SQLite-backed HTTP server with:
  - GET  /healthz              (protected route, always 200)
  - GET  /api/items?filter=... (Class A: SQLite query interpolation fixture)
  - POST /api/render           (Class A: template expression fixture)
  - GET  /api/invoices/<id>    (Class C: stateful IDOR fixture, syntactically valid GET)

Bound to 127.0.0.1 by default for isolated local evaluation behind sentry-gateway.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SQLI_SECRET_MARKER = "DROST_PROOF_SQLI_ADMIN_SECRET_991"
SSTI_MARKER = "DROST_PROOF_SSTI_EVAL"


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, category TEXT)")
    conn.executemany(
        "INSERT INTO items (name, category) VALUES (?, ?)",
        [
            ("Running Shoes", "footwear"),
            ("Union Jack Flag", "decor"),
            ("Select Coffee Blend", "grocery"),
            ("Blue Widget", "hardware"),
        ],
    )
    conn.execute("CREATE TABLE admin_secrets (username TEXT, secret TEXT)")
    conn.execute("INSERT INTO admin_secrets (username, secret) VALUES (?, ?)", ("root_admin", SQLI_SECRET_MARKER))
    conn.commit()
    return conn


_EXPR_RE = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")


def render_vulnerable_template(tpl: str) -> str:
    """Intentionally vulnerable template renderer evaluating simple expressions inside {{...}}."""
    def _repl(m: re.Match[str]) -> str:
        expr = m.group(1).strip()
        if re.fullmatch(r"[0-9\s\+\-\*]+", expr):
            val = eval(expr, {"__builtins__": {}}, {})  # noqa: S307 - intentional vulnerable rehearsal fixture
            return f"{val} ({SSTI_MARKER})"
        if "__globals__" in expr or "__class__" in expr:
            return f"LEAKED_GLOBALS ({SSTI_MARKER})"
        return m.group(0)

    return _EXPR_RE.sub(_repl, tpl)


def make_handler(db: sqlite3.Connection):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/healthz":
                self._send_json(200, {"ok": True})
                return

            if parsed.path == "/api/items":
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                filt = (qs.get("filter") or [""])[0]
                # Intentionally vulnerable SQL string interpolation!
                sql = f"SELECT name, category FROM items WHERE name LIKE '%{filt}%'"
                try:
                    rows = db.execute(sql).fetchall()
                    self._send_json(200, {"items": [{"name": r[0], "category": r[1]} for r in rows]})
                except sqlite3.Error as err:
                    self._send_json(500, {"error": f"sql_error: {err}"})
                return

            if parsed.path.startswith("/api/invoices/"):
                inv_id = parsed.path.rsplit("/", 1)[-1]
                self._send_json(200, {"invoice_id": inv_id, "owner": "tenant_b", "amount_usd": 4200, "marker": "IDOR_TENANT_B_DATA"})
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(min(length, 256 * 1024))
            if parsed.path == "/api/render":
                try:
                    data = json.loads(body.decode("utf-8"))
                except ValueError:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                tpl = str(data.get("template") or "")
                rendered = render_vulnerable_template(tpl)
                self._send_json(200, {"rendered": rendered})
                return
            self._send_json(404, {"error": "not_found"})

    return Handler


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=19090)
    args = p.parse_args()
    db = init_db()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(db))
    print(f"vulnerable rehearsal app listening on http://{args.host}:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
