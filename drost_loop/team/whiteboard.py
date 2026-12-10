"""The team's shared board: what each engineer has claimed, what it has posted, and who is finished.

It is one table, written only through the tools team_claim, team_post and team_done, and it is
kept on Loop's side: a command run in the workbench cannot reach it, so an entry is always by
the engineer the harness says it is by, and no entry is ever changed or removed.

The units of work are the defence groups of the readers' board. A claim names the groups it
takes, and the board shows which are still unclaimed. That is how an engineer who starts later
knows what is left, and how Loop knows whether another engineer is needed.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

KINDS = ("finding", "decision", "output", "problem", "request")  # what an engineer may post


class Refused(ValueError):
    """An entry the board does not take: the message is for the engineer."""


class Whiteboard:
    def __init__(self, path: Path, groups: list[dict]) -> None:
        """`groups` are the groups of the readers' board."""
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=60, check_same_thread=False)
        self.db.execute("create table if not exists entries (n integer primary key, at text, round integer, who text, "
                        "kind text, groups text, area text, body text)")
        self.db.commit()
        self.groups = {group["group"]: group for group in groups}
        self.round = 1  # the pass the team is in: 1, then one more for each revision

    def close(self) -> None:
        self.db.close()

    def _add(self, who: str, kind: str, body: str, groups: str = "", area: str = "") -> None:
        self.db.execute("insert into entries (at, round, who, kind, groups, area, body) values (?, ?, ?, ?, ?, ?, ?)",
                        (time.strftime("%H:%M:%S"), self.round, who, kind, groups, area, body))
        self.db.commit()

    # ------------------------------------------------------------------ what the tools do

    def claim(self, who: str, area: str, produce: str, groups: list[str]) -> None:
        if unknown := [group for group in groups if group not in self.groups]:
            raise Refused(f"there is no group {', '.join(unknown)} on the readers' board: the groups are in its index")
        if not_work := [group for group in groups if not self.groups[group]["defence"]]:
            raise Refused(f"{', '.join(not_work)} is not a defence group: only a group marked `defence` is a unit of work. "
                          "A constraint or an open question is something every defence respects, not something to claim.")
        if len(set(groups)) != len(groups):
            raise Refused("name each group once")
        taken = self.claimed(self.round)
        if again := [f"{group} (claimed by {taken[group]})" for group in groups if group in taken and taken[group] != who]:
            raise Refused(f"already claimed in this pass: {', '.join(again)}. Claim groups nobody has, or an area that is not a group.")
        self._add(who, "claim", produce, " ".join(groups), area)

    def post(self, who: str, kind: str, text: str) -> None:
        if kind not in KINDS and kind != "question":
            raise Refused(f"kind is one of: {', '.join(KINDS)}")
        self._add(who, kind, text)

    def done(self, who: str, summary: str) -> None:
        self._add(who, "done", summary)

    # ------------------------------------------------------------------ what is on it

    def claimed(self, round_: int | None = None) -> dict[str, str]:
        """The groups that are claimed, and by whom: in one pass, or in any."""
        rows = self.db.execute("select who, groups from entries where kind = 'claim'" + (" and round = ?" if round_ else "") + " order by n",
                               (round_,) if round_ else ())
        return {group: who for who, groups in rows for group in groups.split()}

    def unclaimed(self, round_: int | None = None, among: list[str] | None = None) -> list[str]:
        """The defence groups nobody has claimed, in one pass or in any; `among` narrows them."""
        taken = self.claimed(round_)
        return [name for name, group in self.groups.items()
                if group["defence"] and name not in taken and (among is None or name in among)]

    def has_claimed(self, who: str, round_: int) -> bool:
        return self.db.execute("select 1 from entries where kind = 'claim' and who = ? and round = ?", (who, round_)).fetchone() is not None

    def entries(self) -> list[dict]:
        rows = self.db.execute("select n, at, round, who, kind, groups, area, body from entries order by n")
        return [dict(zip(("n", "at", "round", "who", "kind", "groups", "area", "body"), row, strict=True)) for row in rows]

    def max_engineer_index(self) -> int:
        highest = 0
        for (who,) in self.db.execute("select distinct who from entries"):
            if isinstance(who, str) and who.startswith("E") and who[1:].isdigit():
                highest = max(highest, int(who[1:]))
        return highest

    def show(self) -> str:
        """The whole board, as an engineer reads it."""
        entries = self.entries()
        finished = {(entry["round"], entry["who"]) for entry in entries if entry["kind"] == "done"}
        taken_now, taken_ever = self.claimed(self.round), self.claimed()
        lines = [f"PASS {self.round}", "DEFENCE GROUPS (the units of work, from the readers' board)"]
        for name, group in self.groups.items():
            if not group["defence"]:
                continue
            if name in taken_now:
                state = f"claimed by {taken_now[name]}"
            elif name in taken_ever:
                state = f"unclaimed in this pass; built by {taken_ever[name]} in an earlier one"
            else:
                state = "UNCLAIMED"
            lines.append(f"  {name} [{state}] {' '.join(group['findings'])}: {group['subject']}")
        if len(lines) == 2:
            lines.append("  (the readers' board has no defence group: work from the findings themselves)")
        lines.append("CLAIMS")
        for entry in entries:
            if entry["kind"] == "claim":
                state = "finished" if (entry["round"], entry["who"]) in finished else "working"
                what = f"{entry['groups']} | " if entry["groups"] else ""
                lines.append(f"  [{entry['n']}] pass {entry['round']} {entry['at']} {entry['who']} ({state}): {what}{entry['area']} -> {entry['body']}")
        lines.append("POSTS")
        for entry in entries:
            if entry["kind"] != "claim":
                lines.append(f"  [{entry['n']}] pass {entry['round']} {entry['at']} {entry['who']} {entry['kind']}: {entry['body']}")
        return "\n".join(lines)
