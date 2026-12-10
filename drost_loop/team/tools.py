"""The agents' tools.

bash, read_file, write_file and edit_file are requests to the workbench: nothing a model names
is run or opened in the Synthesizer's own container. The team board and the check of the output
are Loop's own, on Loop's side. Tess Core's built-in tools would act on the machine the
Synthesizer runs on, so a session is offered these tools and no others.

Every schema here is flat: a command, a path, a few words. What the team delivers is files,
which Loop reads strictly, so no tool takes a predicate as an argument.
"""
from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from typing import Any

from tess_core import ToolDefinition

from ..workbench import FileRefused, Workbench, WorkbenchError
from .whiteboard import KINDS, Refused, Whiteboard

READ_LINES = 2000  # lines read_file returns when the model gives no limit
READ_CHARS = 60_000  # the most one read_file may return
BASH_CHARS = 30_000  # the most output one bash call returns
POST_CHARS = 2400  # the longest entry the team board takes
RETRY_AFTER = (1, 3)  # seconds to wait before asking a workbench that did not answer again


class ToolFailed(Exception):
    """A tool call the model should correct: its message goes back to the model."""


class Agent:
    """One member of the team: its name, its budget of model calls, and how many it has made."""

    def __init__(self, name: str, budget: int | None = None, calls: int = 0) -> None:
        self.name, self.budget, self.calls = name, budget, calls
        self.posted = asyncio.Event()  # set when its claim is on the team board


class Seat:
    """The workbench as one agent uses it.

    Requests from all agents share one gate, so the team never asks more of the workbench at
    once than it can do. `writable` are the folders this agent's file tools may write under,
    relative to the case folder: its commands are not held to them, but its own files are.
    """

    def __init__(self, bench: Workbench, agent: Agent, gate: asyncio.Semaphore, writable: tuple[str, ...] = ()) -> None:
        self.bench, self.agent, self._gate, self.writable = bench, agent, gate, writable

    async def _ask(self, call, *args, again: bool = True):
        for wait in (*RETRY_AFTER, None):
            try:
                async with self._gate:
                    return await call(*args)
            except WorkbenchError as error:
                if wait is None or not again:
                    unsure = " It may or may not have run: check before you run it again." if not again else ""
                    raise ToolFailed(f"the workbench did not answer ({error}).{unsure}") from None
                await asyncio.sleep(wait)

    async def exec(self, command: str, timeout_sec: int = 120) -> dict:
        return await self._ask(self.bench.exec, command, timeout_sec, again=False)

    async def read(self, path: str, max_bytes: int) -> tuple[bytes, int]:
        return await self._ask(self.bench.read, path, max_bytes)

    async def write(self, path: str, data: bytes | str) -> int:
        self.may_write(path)
        return await self._ask(self.bench.write, path, data)

    def may_write(self, path: str) -> None:
        if not self.writable:
            return
        folder = str(self.bench.folder)
        relative = os.path.normpath(os.path.relpath(path, folder) if os.path.isabs(path) else path)
        if not any(relative == place or relative.startswith(place.rstrip("/") + "/") for place in self.writable):
            raise ToolFailed(f"you write only under: {', '.join(self.writable)}. {path} is not there.")


def params(required: list[str], **properties: dict) -> dict:
    """A JSON schema for a tool's arguments."""
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def given(args: dict, key: str, limit: int = 0) -> str:
    """An argument that must say something."""
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ToolFailed(f"give {key}")
    if limit and len(value) > limit:
        raise ToolFailed(f"{key} is {len(value):,} characters: at most {limit:,}. Put the detail in a file and name the file.")
    return value.strip()


def make_tool(seat: Seat, name: str, description: str, run: Callable[[dict], Awaitable[str]], schema: dict, parallel: bool = False) -> ToolDefinition:
    """A Tess Core tool whose handler runs `run(arguments)` and reports failures to the model.
    Each tool bounds its own result. A member with a budget is told the count after every call."""

    async def handler(arguments: dict, _context: Any) -> dict:
        try:
            text, failed = await run(arguments), False
        except (ToolFailed, FileRefused, Refused, KeyError, ValueError, TypeError) as exc:
            text, failed = f"error: {exc}", True
        agent = seat.agent
        if agent.budget:
            text += f"\n[call {agent.calls} of {agent.budget}]"
        return {"content": text, "isError": True} if failed else {"content": text}

    return ToolDefinition(name, description, schema, handler, "parallel" if parallel else None, maxResultChars=0)


def container_tools(seat: Seat) -> list[ToolDefinition]:
    """bash, read_file, write_file and edit_file, each a request to the workbench."""

    async def bash(args: dict) -> str:
        try:
            timeout = min(int(args.get("timeout_sec") or 120), 600)
        except (TypeError, ValueError):
            raise ToolFailed("timeout_sec is a number of seconds") from None
        result = await seat.exec(given(args, "command"), timeout_sec=timeout)
        output = str(result.get("output") or "")
        notes = (" (timed out)" if result.get("timed_out") else "") + (" (output cut by the workbench)" if result.get("truncated") else "")
        if len(output) > BASH_CHARS:
            output = (f"{output[:BASH_CHARS]}\n[{len(output) - BASH_CHARS:,} more characters not shown: send long output to a file "
                      "and read the part you need]")
        return f"exit code {result.get('exit_code')}{notes}\n{output}"

    async def read(args: dict) -> str:
        path = given(args, "path")
        data, size = await seat.read(path, 1_000_000)
        if b"\0" in data[:8192]:
            raise ToolFailed(f"{path} is a binary file of {size:,} bytes: look at it with bash (xxd, python3)")
        lines = data.decode("utf-8", "replace").splitlines()
        try:
            start = max(int(args.get("offset") or 1), 1)
            count = max(int(args.get("limit") or READ_LINES), 1)
        except (TypeError, ValueError):
            raise ToolFailed("offset and limit are line numbers") from None
        shown = lines[start - 1: start - 1 + count]
        text = "\n".join(f"{n:>6}\t{line[:2000]}" for n, line in enumerate(shown, start)) or "(empty file)"
        if len(text) > READ_CHARS:
            fit, used = 0, 0
            for line in shown:
                used += min(len(line), 2000) + 8
                if used > READ_CHARS:
                    break
                fit += 1
            raise ToolFailed(f"that is {len(text):,} characters, and one read returns at most {READ_CHARS:,}. From line {start}, "
                             f"{max(fit, 1)} lines fit: read with offset and limit, or search the file with bash.")
        after = start - 1 + len(shown)
        more = f"\n[{len(lines) - after} more lines: read on with offset={after + 1}]" if after < len(lines) else ""
        cut = f"\n[the file is {size:,} bytes and only its first {len(data):,} were read: read the rest with bash]" if size > len(data) else ""
        return text + more + cut

    async def write(args: dict) -> str:
        path, content = given(args, "path"), args.get("content")
        if not isinstance(content, str):
            raise ToolFailed("give content, as text")
        size = await seat.write(path, content)
        return f"wrote {size:,} bytes to {path}"

    async def edit(args: dict) -> str:
        path, old, new, every = given(args, "path"), args.get("old_string"), args.get("new_string"), bool(args.get("replace_all"))
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise ToolFailed("give old_string and new_string, as text")
        seat.may_write(path)
        data, size = await seat.read(path, 1_000_000)
        if size > len(data):
            raise ToolFailed(f"{path} is {size:,} bytes: too large to edit this way; change it with bash")
        text = data.decode("utf-8")
        count = text.count(old)
        if count == 0:
            raise ToolFailed(f"old_string is not in {path}; read the file and copy the text exactly")
        if count > 1 and not every:
            raise ToolFailed(f"old_string occurs {count} times in {path}; include more context, or set replace_all")
        await seat.write(path, text.replace(old, new, -1 if every else 1))
        return f"replaced {count if every else 1} occurrence(s) in {path}"

    string, integer = {"type": "string"}, {"type": "integer"}
    return [
        make_tool(seat, "bash", "Run a bash command on the workbench and return its exit code and output. Each call starts a fresh "
                  "shell in the case folder; nothing it starts keeps running after it returns.",
                  bash, params(["command"], command=string, timeout_sec={**integer, "description": "default 120, at most 600"})),
        make_tool(seat, "read_file", "Read a text file on the workbench, with line numbers (offset and limit for long files).",
                  read, params(["path"], path=string, offset={**integer, "description": "first line, from 1"},
                               limit={**integer, "description": f"lines to read, default {READ_LINES}"}), parallel=True),
        make_tool(seat, "write_file", "Create or overwrite a text file on the workbench. Missing folders are created.",
                  write, params(["path", "content"], path=string, content=string)),
        make_tool(seat, "edit_file", "Replace exact text in a file on the workbench: old_string must match once, or set replace_all.",
                  edit, params(["path", "old_string", "new_string"], path=string, old_string=string, new_string=string,
                               replace_all={"type": "boolean"})),
    ]


def team_tools(seat: Seat, board: Whiteboard, note: Callable[[str, dict], None]) -> list[ToolDefinition]:
    """The team board, as tools. `note(kind, payload)` tells the trace what this agent put on it."""
    who = seat.agent.name

    async def show(_args: dict) -> str:
        return board.show()

    async def claim(args: dict) -> str:
        area, produce = given(args, "area", 300), given(args, "produce", 600)
        groups = args.get("groups") or []
        if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
            raise ToolFailed("groups is a list of group ids from the readers' board, such as [\"G-001\"]; empty for work that is not a group")
        groups = [group.strip() for group in groups if group.strip()]
        board.claim(who, area, produce, groups)
        seat.agent.posted.set()
        note("team.claim", {"area": area, "produce": produce, "groups": groups})
        return board.show()

    async def post(args: dict) -> str:
        if args.get("kind") not in KINDS:
            raise ToolFailed(f"kind is one of: {', '.join(KINDS)}")
        text = given(args, "text", POST_CHARS)
        board.post(who, args["kind"], text)
        note("team.post", {"kind": args["kind"], "text": text})
        return board.show()

    async def done(args: dict) -> str:
        summary = given(args, "summary", POST_CHARS)
        board.done(who, summary)
        note("team.done", {"summary": summary})
        return board.show()

    string = {"type": "string"}
    return [
        make_tool(seat, "team_show", "Show the whole team board: the defence groups and who has claimed each, every claim, "
                  "every post, and who has finished.", show, params([])),
        make_tool(seat, "team_claim", "Claim work before you start it. `groups` are the defence groups of the readers' board you "
                  "take, by id; a group can be claimed by one engineer in a pass. `area` says what the work is, and `produce` what "
                  "you will leave. For work that is not a group (a shared test corpus, the test of the whole set), give no groups. "
                  "Returns the board.", claim,
                  params(["area", "produce"], area=string, produce=string, groups={"type": "array", "items": string})),
        make_tool(seat, "team_post", "Post something the other engineers need. Returns the board.", post,
                  params(["kind", "text"], kind={"type": "string", "enum": list(KINDS)}, text=string)),
        make_tool(seat, "team_done", "Finish: what you produced and where, how you checked it, what is unfinished or wrong, "
                  "and what the next engineer should take up. Returns the board.", done, params(["summary"], summary=string)),
    ]


def check_tools(seat: Seat, check: Callable[[], Awaitable[str]]) -> list[ToolDefinition]:
    """check_defenses: Loop's own check of the output folder, as the engineers may ask for it."""

    async def run(_args: dict) -> str:
        report = await check()
        return report if len(report) <= BASH_CHARS else report[:BASH_CHARS] + f"\n[{len(report) - BASH_CHARS:,} more characters not shown]"

    return [make_tool(
        seat, "check_defenses",
        "Have Loop check the output folder as it stands. This is the check that decides what is installed: it is run outside the "
        "workbench, with Sentry's own compiler and matcher, over the exact requests of the findings bundle, and where it can it "
        "asks Sentry for a preview. It reports, for every defence file, what is wrong with it, and which findings have no outcome.",
        run, params([]))]
