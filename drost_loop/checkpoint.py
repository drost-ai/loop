"""Durable engagement checkpointing for `drost-loop run --resume <run_id>`."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .contracts import (
    FindingValidation,
    FindingsBundle,
    LiveCheck,
    utc_now_iso,
)

FORMAT_RUN_CHECKPOINT = "drost.loop.run-checkpoint.v1"


@dataclass
class InstalledSnapshot:
    name: str
    accepted_text: str
    revision: int
    state: str = ""
    rule_id: str = ""
    action_id: str = ""
    mode: str = ""
    policy_id: str = ""
    policy_revision: int = 0
    action_state: str = ""
    sentry_verification: str = ""
    preview_id: str = ""
    preview_state: str = ""
    protected_violations: int = 0
    incident_id: str = ""
    live: dict[str, dict[str, int]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "InstalledSnapshot":
        return cls(
            name=str(raw["name"]),
            accepted_text=str(raw["accepted_text"]),
            revision=int(raw.get("revision") or 1),
            state=str(raw.get("state") or ""),
            rule_id=str(raw.get("rule_id") or ""),
            action_id=str(raw.get("action_id") or ""),
            mode=str(raw.get("mode") or ""),
            policy_id=str(raw.get("policy_id") or ""),
            policy_revision=int(raw.get("policy_revision") or 0),
            action_state=str(raw.get("action_state") or ""),
            sentry_verification=str(raw.get("sentry_verification") or ""),
            preview_id=str(raw.get("preview_id") or ""),
            preview_state=str(raw.get("preview_state") or ""),
            protected_violations=int(raw.get("protected_violations") or 0),
            incident_id=str(raw.get("incident_id") or ""),
            live={
                str(fid): {str(k): int(v) for k, v in (lc or {}).items()}
                for fid, lc in (raw.get("live") or {}).items()
            },
            notes=[str(n) for n in (raw.get("notes") or [])],
        )

    def live_checks(self) -> dict[str, LiveCheck]:
        return {
            fid: LiveCheck(
                exploit_replays=int(d.get("exploit_replays") or 0),
                exploit_replays_blocked=int(d.get("exploit_replays_blocked") or 0),
                exploit_replays_blocked_elsewhere=int(d.get("exploit_replays_blocked_elsewhere") or 0),
                exploit_replay_errors=int(d.get("exploit_replay_errors") or 0),
                benign_controls=int(d.get("benign_controls") or 0),
                benign_controls_passed=int(d.get("benign_controls_passed") or 0),
            )
            for fid, d in self.live.items()
        }


@dataclass
class RunCheckpoint:
    run_id: str
    case_id: str
    bundle: FindingsBundle
    status: str = "running"  # running | completed | failed
    phase: str = "synthesis"  # synthesis | install | validate | revise | done
    round: int = 1
    synthesis_round: int = 0
    baseline_blocked: list[str] = field(default_factory=list)
    baseline_unanswered: list[str] = field(default_factory=list)
    accepted_texts: dict[str, dict[str, Any]] = field(default_factory=dict)  # name -> {"text": str, "revision": int}
    changed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    unaddressed: dict[str, str] = field(default_factory=dict)
    uncovered: dict[str, str] = field(default_factory=dict)
    model_calls: int = 0
    final_message: str = ""
    report: str = ""
    installed: dict[str, InstalledSnapshot] = field(default_factory=dict)
    validations: dict[str, list[FindingValidation]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    failure: str = ""
    updated_at: str = field(default_factory=utc_now_iso)
    format: str = FORMAT_RUN_CHECKPOINT

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "run_id": self.run_id,
            "case_id": self.case_id,
            "status": self.status,
            "phase": self.phase,
            "round": self.round,
            "synthesis_round": self.synthesis_round,
            "updated_at": utc_now_iso(),
            "bundle": self.bundle.to_dict(),
            "baseline": {
                "blocked": sorted(self.baseline_blocked),
                "unanswered": sorted(self.baseline_unanswered),
            },
            "accepted_texts": self.accepted_texts,
            "changed": sorted(self.changed),
            "removed": sorted(self.removed),
            "unaddressed": dict(self.unaddressed),
            "uncovered": dict(self.uncovered),
            "model_calls": self.model_calls,
            "final_message": self.final_message,
            "report": self.report,
            "installed": {name: snap.to_dict() for name, snap in self.installed.items()},
            "validations": {
                fid: [v.to_dict() for v in items]
                for fid, items in self.validations.items()
            },
            "notes": list(self.notes),
            "failure": self.failure,
        }

    def save(self, runs_dir: Path) -> Path:
        runs_dir.mkdir(parents=True, exist_ok=True)
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in self.run_id)
        target = runs_dir / f"{safe}.json"
        tmp = runs_dir / f".{safe}.json.tmp"
        tmp.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
        return target

    @classmethod
    def load(cls, runs_dir: Path, run_id: str) -> "RunCheckpoint":
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in run_id.strip())
        path = runs_dir / f"{safe}.json"
        if not path.is_file():
            raise FileNotFoundError(f"Run checkpoint not found: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("format") != FORMAT_RUN_CHECKPOINT:
            raise ValueError(f"Unexpected checkpoint format {raw.get('format')!r} in {path}")
        base = raw.get("baseline") or {}
        return cls(
            run_id=str(raw["run_id"]),
            case_id=str(raw["case_id"]),
            bundle=FindingsBundle.from_dict(raw["bundle"]),
            status=str(raw.get("status") or "running"),
            phase=str(raw.get("phase") or "synthesis"),
            round=int(raw.get("round") or 1),
            synthesis_round=int(raw.get("synthesis_round") or 0),
            baseline_blocked=[str(x) for x in (base.get("blocked") or [])],
            baseline_unanswered=[str(x) for x in (base.get("unanswered") or [])],
            accepted_texts={
                str(name): {"text": str(v["text"]), "revision": int(v.get("revision") or 1)}
                for name, v in (raw.get("accepted_texts") or {}).items()
            },
            changed=[str(x) for x in (raw.get("changed") or [])],
            removed=[str(x) for x in (raw.get("removed") or [])],
            unaddressed={str(k): str(v) for k, v in (raw.get("unaddressed") or {}).items()},
            uncovered={str(k): str(v) for k, v in (raw.get("uncovered") or {}).items()},
            model_calls=int(raw.get("model_calls") or 0),
            final_message=str(raw.get("final_message") or ""),
            report=str(raw.get("report") or ""),
            installed={
                str(name): InstalledSnapshot.from_dict(snap)
                for name, snap in (raw.get("installed") or {}).items()
            },
            validations={
                str(fid): [FindingValidation.from_dict(x) for x in (items or [])]
                for fid, items in (raw.get("validations") or {}).items()
            },
            notes=[str(n) for n in (raw.get("notes") or [])],
            failure=str(raw.get("failure") or ""),
            updated_at=str(raw.get("updated_at") or ""),
        )
