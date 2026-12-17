"""What Loop keeps of a run so that it can be taken up again: `drost-loop run --resume <run_id>`.

A checkpoint is what Loop believed when it last wrote it. It is not what stands on Sentry: a
patch may have expired since, and a run killed while it was installing a defence has left
actions the checkpoint never heard of. So a resumed run reads the checkpoint for what it had
decided (the defences it accepted, the verdicts it was given) and asks Sentry for what is
installed (`LoopApplier._restore`).
"""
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

RUNNING, INTERRUPTED, FAILED, COMPLETED = "running", "interrupted", "failed", "completed"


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
    expires_at: str = ""
    awaiting_operator: bool = False
    same_patch: list[str] = field(default_factory=list)  # the earlier actions this one renewed, with the same patch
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
            expires_at=str(raw.get("expires_at") or ""),
            awaiting_operator=bool(raw.get("awaiting_operator")),
            same_patch=[str(action) for action in (raw.get("same_patch") or [])],
            live={str(finding): {str(key): int(value) for key, value in (counts or {}).items()} for finding, counts in (raw.get("live") or {}).items()},
            notes=[str(note) for note in (raw.get("notes") or [])],
        )

    def live_checks(self) -> dict[str, LiveCheck]:
        known = set(LiveCheck.__dataclass_fields__)
        return {finding: LiveCheck(**{key: int(value) for key, value in counts.items() if key in known}) for finding, counts in self.live.items()}


@dataclass
class RunCheckpoint:
    run_id: str
    case_id: str
    bundle: FindingsBundle
    status: str = RUNNING  # running | interrupted | failed | completed
    phase: str = "synthesis"  # synthesis | install | validate | revise | done: where the run was
    round: int = 1  # the validation round the run is in
    synthesis_round: int = 0  # the synthesis passes that have produced a set: 0 before the first
    baseline_blocked: list[str] = field(default_factory=list)
    baseline_unanswered: list[str] = field(default_factory=list)
    accepted_texts: dict[str, dict[str, Any]] = field(default_factory=dict)  # the set that should be installed: name -> {"text", "revision"}
    changed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    unaddressed: dict[str, str] = field(default_factory=dict)
    uncovered: dict[str, str] = field(default_factory=dict)
    model_calls: int = 0
    final_message: str = ""
    report: str = ""
    installed: dict[str, InstalledSnapshot] = field(default_factory=dict)
    validations: dict[str, list[FindingValidation]] = field(default_factory=dict)
    pending: list[str] | None = None  # the findings still to validate in this round; None: not recorded
    accepted_costs: list[str] = field(default_factory=list)  # defences whose declared costs the operator accepted
    # requests reported as legitimate use that a patch was found to deny, by defence: its cost, for the operator to accept
    found_costs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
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
            "baseline": {"blocked": sorted(self.baseline_blocked), "unanswered": sorted(self.baseline_unanswered)},
            "accepted_texts": self.accepted_texts,
            "changed": sorted(self.changed),
            "removed": sorted(self.removed),
            "unaddressed": dict(self.unaddressed),
            "uncovered": dict(self.uncovered),
            "model_calls": self.model_calls,
            "final_message": self.final_message,
            "report": self.report,
            "installed": {name: snap.to_dict() for name, snap in self.installed.items()},
            "validations": {finding: [item.to_dict() for item in items] for finding, items in self.validations.items()},
            "pending": self.pending,
            "accepted_costs": sorted(self.accepted_costs),
            "found_costs": {name: list(items) for name, items in self.found_costs.items()},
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
        pending = raw.get("pending")
        return cls(
            run_id=str(raw["run_id"]),
            case_id=str(raw["case_id"]),
            bundle=FindingsBundle.from_dict(raw["bundle"]),
            status=str(raw.get("status") or RUNNING),
            phase=str(raw.get("phase") or "synthesis"),
            round=int(raw.get("round") or 1),
            synthesis_round=int(raw.get("synthesis_round") or 0),
            baseline_blocked=[str(x) for x in (base.get("blocked") or [])],
            baseline_unanswered=[str(x) for x in (base.get("unanswered") or [])],
            accepted_texts={str(name): {"text": str(item["text"]), "revision": int(item.get("revision") or 1)}
                            for name, item in (raw.get("accepted_texts") or {}).items()},
            changed=[str(x) for x in (raw.get("changed") or [])],
            removed=[str(x) for x in (raw.get("removed") or [])],
            unaddressed={str(k): str(v) for k, v in (raw.get("unaddressed") or {}).items()},
            uncovered={str(k): str(v) for k, v in (raw.get("uncovered") or {}).items()},
            model_calls=int(raw.get("model_calls") or 0),
            final_message=str(raw.get("final_message") or ""),
            report=str(raw.get("report") or ""),
            installed={str(name): InstalledSnapshot.from_dict(snap) for name, snap in (raw.get("installed") or {}).items()},
            validations={str(finding): [FindingValidation.from_dict(x) for x in (items or [])] for finding, items in (raw.get("validations") or {}).items()},
            pending=[str(x) for x in pending] if isinstance(pending, list) else None,
            accepted_costs=[str(x) for x in (raw.get("accepted_costs") or [])],
            found_costs={str(name): [dict(item) for item in (items or [])] for name, items in (raw.get("found_costs") or {}).items()},
            notes=[str(note) for note in (raw.get("notes") or [])],
            failure=str(raw.get("failure") or ""),
            updated_at=str(raw.get("updated_at") or ""),
        )
