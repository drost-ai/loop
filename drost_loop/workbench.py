"""Networkless Workbench for Drost Loop Synthesizer.

Target HTTP transcripts, exploit payloads and response excerpts are hostile
untrusted data. Commands chosen by the Synthesizer model never execute inside
the Synthesizer container holding model provider credentials or the Sentry token:
they execute inside a separate `network_mode: none` `workbench` container
connected only via a Unix domain socket (`/run/workbench/workbench.sock`).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import signal
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("drost_loop.workbench")

CASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 180
OUTPUT_LIMIT = 200_000
_MAX_REQUEST = 256 * 1024
_ENVIRONMENT = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "dumb",
}


def sanitize_case_id(finding_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", finding_id.strip())
    if not CASE_ID_RE.match(cleaned):
        raise ValueError(f"invalid finding/case id: {finding_id!r}")
    return cleaned


async def run_command(
    socket_path: str | Path,
    case_id: str,
    command: str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    safe_id = sanitize_case_id(case_id)
    try:
        reader, writer = await asyncio.open_unix_connection(str(socket_path), limit=OUTPUT_LIMIT * 8)
    except OSError as err:
        raise ConnectionError(f"workbench socket unreachable at {socket_path}: {err}") from None
    try:
        payload = json.dumps({"case_id": safe_id, "command": command, "timeout": timeout}).encode("utf-8") + b"\n"
        writer.write(payload)
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=timeout + 20)
    except (asyncio.TimeoutError, OSError, ValueError) as err:
        raise ConnectionError(f"workbench did not answer: {err or type(err).__name__}") from None
    finally:
        writer.close()
    try:
        result = json.loads(line)
    except ValueError:
        raise ConnectionError("workbench returned non-JSON response") from None
    if "error" in result:
        raise ConnectionError(f"workbench refused command: {result['error']}")
    return result


async def serve(
    socket_path: str | Path,
    cases_root: str | Path,
    *,
    max_concurrent: int = 12,
    ready: asyncio.Event | None = None,
    stop: asyncio.Event | None = None,
) -> None:
    root = Path(cases_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    slots = asyncio.Semaphore(max_concurrent)
    sock = Path(socket_path)
    sock.parent.mkdir(parents=True, exist_ok=True)
    if sock.exists():
        sock.unlink()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            async with slots:
                answer = await _answer(root, line)
            writer.write(json.dumps(answer).encode("utf-8") + b"\n")
            await writer.drain()
        except (asyncio.TimeoutError, OSError, ValueError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path=str(sock), limit=_MAX_REQUEST)
    os.chmod(sock, 0o660)
    log.info("Drost Loop workbench listening on %s for cases under %s", sock, root)
    if ready is not None:
        ready.set()
    try:
        async with server:
            await (stop or asyncio.Event()).wait()
    finally:
        sock.unlink(missing_ok=True)


async def _answer(root: Path, line: bytes) -> dict[str, Any]:
    try:
        req = json.loads(line)
        case_id = str(req["case_id"])
        command = str(req["command"])
        timeout = max(1, min(int(req.get("timeout") or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    except (ValueError, KeyError, TypeError):
        return {"error": "malformed workbench command request"}
    if not CASE_ID_RE.match(case_id) or not command.strip():
        return {"error": "invalid case_id or empty command"}
    folder = (root / case_id).resolve()
    if folder.parent != root or not folder.is_dir():
        return {"error": f"case folder not found for {case_id}"}
    return await execute_local_command(folder, command, timeout)


async def execute_local_command(folder: Path, command: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    started = time.monotonic()
    process = await asyncio.create_subprocess_exec(
        "bash",
        "-c",
        command,
        cwd=str(folder),
        env=_ENVIRONMENT,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        start_new_session=True,
    )
    kept = bytearray()
    truncated = False

    async def _drain() -> None:
        nonlocal truncated
        assert process.stdout is not None
        while chunk := await process.stdout.read(65536):
            room = OUTPUT_LIMIT - len(kept)
            if room > 0:
                kept.extend(chunk[:room])
            if len(chunk) > room:
                truncated = True

    timed_out = False
    try:
        await asyncio.wait_for(asyncio.gather(_drain(), process.wait()), timeout=timeout)
    except asyncio.TimeoutError:
        timed_out = True
    finally:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()
    return {
        "exit_code": None if timed_out else process.returncode,
        "output": kept.decode("utf-8", errors="replace"),
        "truncated": truncated,
        "timed_out": timed_out,
        "seconds": round(time.monotonic() - started, 2),
    }
