"""Networkless Workbench for the Drost Loop Synthesizer.

Target HTTP transcripts, exploit payloads and response excerpts are hostile untrusted data.
Commands a model chooses never run in the Synthesizer container, which holds the model
provider's credentials and the Sentry token: they run in a separate `network_mode: none`
`workbench` container reached only over a Unix socket (`/run/workbench/workbench.sock`).

The workbench does three things, each inside one case folder:

    exec   run a bash command and return its exit code and output
    read   return the bytes of a file
    write  create or replace a file

Files a model names are opened here, in the container that has no secrets, and never by the
Synthesizer process on its own filesystem.

Nothing a command starts outlives it: when the command returns, or its time is up, every
process it left behind is killed.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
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
MAX_TIMEOUT = 600
OUTPUT_LIMIT = 200_000
READ_LIMIT = 1_000_000  # bytes one read returns
WRITE_LIMIT = 1_000_000  # bytes one write may carry
_MAX_REQUEST = 2 * 1024 * 1024
_MAX_REPLY = 4 * 1024 * 1024
_ENVIRONMENT = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "dumb",
}


class WorkbenchError(ConnectionError):
    """The workbench could not be reached, or refused the request."""


def sanitize_case_id(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name.strip())
    if not CASE_ID_RE.match(cleaned) or cleaned in (".", "..") or set(cleaned) <= {"."}:
        raise ValueError(f"invalid case id: {name!r}")
    return cleaned


def _inside(folder: Path, path: str) -> Path:
    """A path a model named, as a place inside the case folder. Absolute paths are taken as they
    are; either way the place must be in the folder once links are followed."""
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise ValueError("path must be non-empty text")
    place = Path(path) if os.path.isabs(path) else folder / path
    resolved = place.resolve()
    root = folder.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"{path} is outside the case folder")
    return resolved


# ------------------------------------------------------------------ what the workbench does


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

    async def _exited() -> None:
        # `process.wait()` does not return while anything still holds the command's output open,
        # and a job left in the background does. The exit code is known as soon as bash exits.
        pause = 0.005
        while process.returncode is None:
            await asyncio.sleep(pause)
            pause = min(pause * 2, 0.05)

    drain = asyncio.create_task(_drain())
    timed_out = False
    try:
        await asyncio.wait_for(_exited(), timeout=timeout)
    except asyncio.TimeoutError:
        timed_out = True
    finally:
        # The command ran in a session of its own. Whether it returned or ran out of time,
        # whatever is left of that session goes with it: a job it put in the background too.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        await process.wait()
        try:
            await asyncio.wait_for(drain, timeout=5)
        except asyncio.TimeoutError:
            drain.cancel()
    return {
        "exit_code": None if timed_out else process.returncode,
        "output": kept.decode("utf-8", errors="replace"),
        "truncated": truncated,
        "timed_out": timed_out,
        "seconds": round(time.monotonic() - started, 2),
    }


def read_local_file(folder: Path, path: str, max_bytes: int = READ_LIMIT) -> dict[str, Any]:
    place = _inside(folder, path)
    if not place.is_file():
        raise ValueError(f"{path} is not a file")
    size = place.stat().st_size
    limit = max(1, min(int(max_bytes), READ_LIMIT))
    with place.open("rb") as handle:
        data = handle.read(limit)
    return {"data_base64": base64.b64encode(data).decode("ascii"), "size": size, "truncated": size > len(data)}


def write_local_file(folder: Path, path: str, data: bytes) -> dict[str, Any]:
    if len(data) > WRITE_LIMIT:
        raise ValueError(f"one write carries at most {WRITE_LIMIT:,} bytes")
    place = _inside(folder, path)
    if place == folder.resolve() or place.is_dir():
        raise ValueError(f"{path} is a folder")
    place.parent.mkdir(parents=True, exist_ok=True)
    place.write_bytes(data)
    return {"size": len(data)}


# ------------------------------------------------------------------ the server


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
    os.umask(0o002)  # the Synthesizer, in the same group, can read and replace what is written here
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
        op = str(req.get("op") or "exec")
    except (ValueError, KeyError, TypeError):
        return {"error": "malformed workbench request"}
    if not CASE_ID_RE.match(case_id):
        return {"error": "invalid case_id"}
    folder = (root / case_id).resolve()
    if folder.parent != root or not folder.is_dir():
        return {"error": f"case folder not found for {case_id}"}
    try:
        if op == "exec":
            command = str(req.get("command") or "")
            if not command.strip():
                return {"error": "empty command"}
            timeout = max(1, min(int(req.get("timeout") or DEFAULT_TIMEOUT), MAX_TIMEOUT))
            return await execute_local_command(folder, command, timeout)
        if op == "read":
            return read_local_file(folder, req.get("path"), int(req.get("max_bytes") or READ_LIMIT))
        if op == "write":
            return write_local_file(folder, req.get("path"), base64.b64decode(str(req.get("data_base64") or ""), validate=True))
    except (ValueError, TypeError, binascii.Error, OSError) as err:
        return {"error": str(err) or type(err).__name__}
    return {"error": f"unknown operation {op!r}"}


# ------------------------------------------------------------------ the Synthesizer's side


async def _ask(socket_path: str | Path, request: dict[str, Any], wait: float) -> dict[str, Any]:
    try:
        reader, writer = await asyncio.open_unix_connection(str(socket_path), limit=_MAX_REPLY)
    except OSError as err:
        raise WorkbenchError(f"workbench socket unreachable at {socket_path}: {err}") from None
    try:
        writer.write(json.dumps(request).encode("utf-8") + b"\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=wait)
    except (asyncio.TimeoutError, OSError, ValueError) as err:
        raise WorkbenchError(f"workbench did not answer: {err or type(err).__name__}") from None
    finally:
        writer.close()
    try:
        result = json.loads(line)
    except ValueError:
        raise WorkbenchError("workbench returned non-JSON response") from None
    if not isinstance(result, dict):
        raise WorkbenchError("workbench returned a response that is not an object")
    return result


async def run_command(
    socket_path: str | Path,
    case_id: str,
    command: str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    timeout = max(1, min(int(timeout), MAX_TIMEOUT))
    result = await _ask(socket_path, {"case_id": sanitize_case_id(case_id), "op": "exec", "command": command, "timeout": timeout},
                        wait=timeout + 30)
    if "error" in result:
        raise WorkbenchError(f"workbench refused command: {result['error']}")
    return result


class FileRefused(ValueError):
    """The workbench would not read or write the file a model named: the message is for the model."""


class Workbench:
    """The workbench as the Synthesizer reaches it, for one case folder.

    In production it is the socket of the workbench container. `local` runs the same three
    operations in this process instead: for tests only, and never a configuration option.
    """

    def __init__(self, cases_dir: str | Path, case_id: str, *, socket_path: str | Path | None = None, local: bool = False) -> None:
        self.case_id = sanitize_case_id(case_id)
        self.folder = Path(cases_dir) / self.case_id
        self.socket_path, self.local = socket_path, local
        if socket_path is None and not local:
            raise WorkbenchError("a workbench socket is required")

    async def exec(self, command: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
        timeout = max(1, min(int(timeout), MAX_TIMEOUT))
        if self.socket_path is not None:
            return await run_command(self.socket_path, self.case_id, command, timeout=timeout)
        return await execute_local_command(self.folder, command, timeout)

    async def read(self, path: str, max_bytes: int = READ_LIMIT) -> tuple[bytes, int]:
        """The file's bytes, up to `max_bytes`, and its whole size."""
        if self.socket_path is not None:
            result = await _ask(self.socket_path, {"case_id": self.case_id, "op": "read", "path": path, "max_bytes": max_bytes}, wait=60)
            if "error" in result:
                raise FileRefused(str(result["error"]))
        else:
            try:
                result = read_local_file(self.folder, path, max_bytes)
            except (ValueError, OSError) as err:
                raise FileRefused(str(err)) from None
        return base64.b64decode(result["data_base64"]), int(result["size"])

    async def write(self, path: str, data: bytes | str) -> int:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        if self.socket_path is not None:
            result = await _ask(self.socket_path, {"case_id": self.case_id, "op": "write", "path": path,
                                                   "data_base64": base64.b64encode(raw).decode("ascii")}, wait=60)
            if "error" in result:
                raise FileRefused(str(result["error"]))
        else:
            try:
                result = write_local_file(self.folder, path, raw)
            except (ValueError, OSError) as err:
                raise FileRefused(str(err)) from None
        return int(result["size"])
