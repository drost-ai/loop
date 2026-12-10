"""Structured Tess Core trace writer for Drost Loop Synthesizer sessions."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RESULT_LIMIT = 8000
TEXT_LIMIT = 20000


class SynthesisTrace:
    def __init__(self, folder: str | Path, finding_id: str) -> None:
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in finding_id)
        self.path = Path(folder) / f"{safe}.jsonl"
        self.finding_id = finding_id
        self.round = 1
        self._lock = threading.Lock()
        self._thinking: list[str] = []
        self.model_calls = 0
        self.tool_calls = 0

    def begin_round(self, round_num: int) -> None:
        self.round = round_num
        self._thinking = []

    def add(self, step: str, **fields: Any) -> None:
        rec = {
            "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "finding_id": self.finding_id,
            "round": self.round,
            "step": step,
            **fields,
        }
        line = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def on_event(self, envelope: dict[str, Any]) -> None:
        event, data = envelope.get("event"), envelope.get("data") or {}
        if event == "message.assistant.thinking.partial":
            self._thinking.append(str(data.get("thinking_delta") or ""))
            return
        if event in ("message.assistant", "tool.started", "turn.completed", "turn.failed", "turn.cancelled"):
            self._flush_thinking()
        if event == "message.assistant":
            self.add("said", text=_clip(data.get("text"), TEXT_LIMIT))
        elif event == "tool.started":
            self.tool_calls += 1
            self.add("tool_call", tool=data.get("name"), id=data.get("tool_use_id"), input=data.get("input"))
        elif event == "tool.completed":
            out = data.get("output") if data.get("output") is not None else data.get("error")
            txt = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, default=str)
            self.add(
                "tool_result",
                tool=data.get("name"),
                id=data.get("tool_use_id"),
                error=bool(data.get("error")),
                output=(txt or "")[:RESULT_LIMIT],
                output_chars=len(txt or ""),
            )
        elif event == "provider.response_completed":
            self.model_calls += 1
            usage = data.get("usage") or {}
            self.add(
                "model_call",
                input_tokens=usage.get("input_tokens"),
                output_tokens=usage.get("output_tokens"),
            )
        elif event in ("turn.completed", "turn.failed", "turn.cancelled"):
            self.add(
                "turn_finished",
                outcome=str(event).split(".")[1],
                stop_reason=data.get("stop_reason"),
                error=_clip(data.get("error"), 1000) or None,
                model_calls=self.model_calls,
                tool_calls=self.tool_calls,
            )

    def _flush_thinking(self) -> None:
        txt, self._thinking = "".join(self._thinking).strip(), []
        if txt:
            self.add("thinking", text=_clip(txt, TEXT_LIMIT))


def _clip(value: Any, limit: int) -> str:
    txt = "" if value is None else str(value)
    return txt if len(txt) <= limit else txt[:limit] + f"... [{len(txt) - limit} more chars]"
