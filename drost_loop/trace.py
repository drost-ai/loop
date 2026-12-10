"""The record of one engagement's synthesis: what every member of the team did, in order.

One file of JSON lines for an engagement. Each line names the agent, the phase and the pass it
belongs to. `AgentTrace` turns one Tess Core session's events into lines of it, and counts the
agent's model calls, which is what its budget is counted in.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RESULT_LIMIT = 8000
TEXT_LIMIT = 20000


def _clip(value: Any, limit: int) -> str:
    txt = "" if value is None else str(value)
    return txt if len(txt) <= limit else txt[:limit] + f"... [{len(txt) - limit} more chars]"


class EngagementTrace:
    """The file. Safe to write from more than one thread."""

    def __init__(self, folder: str | Path, name: str) -> None:
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
        self.path = Path(folder) / f"{safe}.jsonl"
        self._lock = threading.Lock()

    def add(self, step: str, *, agent: str = "", phase: str = "", round: int = 0, **fields: Any) -> None:  # noqa: A002
        rec = {
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "agent": agent,
            "phase": phase,
            "round": round,
            "step": step,
            **fields,
        }
        line = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)


class AgentTrace:
    """One agent's session, as lines of the engagement's trace."""

    def __init__(self, trace: EngagementTrace, agent: Any, phase: str, round_: int = 1) -> None:
        self.trace, self.agent, self.phase, self.round = trace, agent, phase, round_
        self.steps = agent.calls  # model calls so far, with any made before this session was taken up again
        self.last_text = ""  # the newest message from the model
        self._thinking: list[str] = []

    def add(self, step: str, **fields: Any) -> None:
        self.trace.add(step, agent=self.agent.name, phase=self.phase, round=self.round, **fields)

    def handle(self, envelope: dict[str, Any]) -> None:
        event, data = envelope.get("event"), envelope.get("data") or {}
        if event == "message.assistant.thinking.partial":
            self._thinking.append(str(data.get("thinking_delta") or ""))
            return
        if event in ("message.assistant", "tool.started", "turn.completed", "turn.failed", "turn.cancelled"):
            self._flush_thinking()
        if event == "message.assistant":
            if str(data.get("text") or "").strip():
                self.last_text = str(data["text"])
                self.add("said", text=_clip(data.get("text"), TEXT_LIMIT))
        elif event == "tool.started":
            self.add("tool_call", tool=data.get("name"), id=data.get("tool_use_id"), input=data.get("input"))
        elif event == "tool.completed":
            out = data.get("output") if data.get("output") is not None else data.get("error")
            txt = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, default=str)
            self.add("tool_result", tool=data.get("name"), id=data.get("tool_use_id"), error=bool(data.get("error")),
                     output=(txt or "")[:RESULT_LIMIT], output_chars=len(txt or ""))
        elif event == "provider.response_completed":
            self.steps += 1
            self.agent.calls = self.steps
            usage = data.get("usage") or {}
            self.add("model_call", call=self.steps, input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens"))
        elif event in ("provider.retrying", "provider.failed"):
            self.add(str(event).replace(".", "_"), category=data.get("category"), attempt=data.get("attempt"),
                     message=_clip(data.get("message"), 500) or None)
        elif event in ("turn.completed", "turn.failed", "turn.cancelled"):
            self.add("turn_finished", outcome=str(event).split(".")[1], stop_reason=data.get("stop_reason"),
                     error=_clip(data.get("error"), 1000) or None, model_calls=self.steps)

    def _flush_thinking(self) -> None:
        txt, self._thinking = "".join(self._thinking).strip(), []
        if txt:
            self.add("thinking", text=_clip(txt, TEXT_LIMIT))
