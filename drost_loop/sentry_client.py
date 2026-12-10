"""Standard-library client for Drost Sentry v1 API (Synthesizer & Loop adapter)."""
from __future__ import annotations

import json
import os
import socket
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class SentryError(Exception):
    def __init__(self, status: int, code: str, message: str, details: dict[str, Any] | None = None, violations: list[Any] | None = None) -> None:
        extra = f" violations={violations}" if violations else ""
        super().__init__(f"{status} {code}: {message}{extra}")
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}
        self.violations = violations or []


class SentryUnavailable(Exception):
    pass


def read_token(path: str | Path) -> str:
    p = Path(path)
    mode = os.stat(p).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise PermissionError(f"token file {p} must be owner-readable only (chmod 600)")
    token = p.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"token file {p} is empty")
    return token


def _parse_error(status: int, payload: bytes) -> SentryError:
    try:
        body = json.loads(payload.decode("utf-8", errors="replace"))
        err = body.get("error") if isinstance(body, dict) else {}
        if isinstance(err, dict):
            return SentryError(
                status,
                str(err.get("code") or "http_error"),
                str(err.get("message") or payload.decode("utf-8", errors="replace")[:200]),
                details=err.get("details"),
                violations=err.get("violations"),
            )
    except ValueError:
        pass
    return SentryError(status, "http_error", payload.decode("utf-8", errors="replace")[:200])


class SentryClient:
    """Calls Sentry's v1 API as a scoped principal (no ambient proxy)."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 30.0) -> None:
        self.base = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, method: str, path: str, body: Any = None, query: dict[str, Any] | None = None, *, timeout: float | None = None) -> Any:
        url = self.base + path
        if query:
            filtered = {k: v for k, v in query.items() if v is not None}
            if filtered:
                url += "?" + urllib.parse.urlencode(filtered)
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as err:
            raise _parse_error(err.code, err.read()) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as err:
            raise SentryUnavailable(f"{method} {path}: {getattr(err, 'reason', err)}") from None
        return json.loads(raw) if raw else None

    def whoami(self) -> dict[str, Any]:
        return self.request("GET", "/v1/whoami")

    def capabilities(self) -> dict[str, Any]:
        return self.request("GET", "/v1/capabilities")

    def grants(self) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/grants")["grants"]

    def incidents(self, target: str, *, limit: int = 50) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/incidents", query={"target": target, "limit": limit})["incidents"]

    def incident(self, incident_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/incidents/{incident_id}")

    def create_detection_rule(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/v1/detection-rules", body)

    def list_detection_rules(self, target: str, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/detection-rules", query={"target": target, "status": status, "limit": limit})["rules"]

    def revoke_detection_rule(self, rule_id: str, reason: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/detection-rules/{rule_id}/revoke", {"reason": reason})

    def preview_action(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/v1/actions/preview", body)

    def create_action(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", "/v1/actions", body)

    def get_action(self, action_id: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/actions/{action_id}")

    def list_actions(self, target: str, *, state: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        return self.request("GET", "/v1/actions", query={"target": target, "state": state, "limit": limit})["actions"]

    def revoke_action(self, action_id: str, reason: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/actions/{action_id}/revoke", {"reason": reason})

    def verify_action(self, action_id: str) -> dict[str, Any]:
        return self.request("POST", f"/v1/actions/{action_id}/verify")

    def get_route_shapes(self, target: str) -> dict[str, Any]:
        return self.request("GET", f"/v1/targets/{urllib.parse.quote(target, safe='')}/route-shapes")

