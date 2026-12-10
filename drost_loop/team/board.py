"""The readers' rows, their answers to each other's rows, and the board built from both.

No judgement here. A reader's file is checked for form, for whether every finding is accounted
for, and for whether each quotation really is in the file it cites. The board only sorts rows,
links them and lays them side by side: two rows are put in one group only when each row's
writer named the other's row first as its counterpart. Every reader's version is kept.

A group that holds a `defence` row is a unit of work. The engineers claim such groups by id.

Everything here works on text Loop was handed and on Loop's own copy of the project files
(`lookup`). Nothing is read from the case folder.
"""
from __future__ import annotations

import collections
import json
import re
from collections.abc import Callable
from typing import Any

from ..contracts import VALID_CARRIER_LOCATIONS, VALID_PATCHABILITY

KINDS = ("defence", "constraint", "open_question")
VERDICTS = ("agree", "disagree", "not_applicable", "cannot_tell")
TEXT = ("subject", "requires", "test")
MAX_ROWS = 200  # rows one reader may write
MAX_LINE = 20_000  # characters of one row
NUMBERS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight")

Lookup = Callable[[str], "str | None"]  # a project file's text, by its path in the project folder


def number(count: int) -> str:
    return NUMBERS[count] if 0 <= count < len(NUMBERS) else str(count)


def lines_of(text: str) -> list[tuple[int, Any]]:
    """The JSON values in a file of JSON lines, each with its line number. A line that is not
    JSON is given as the error that says so."""
    found = []
    for at, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE:
            found.append((at, ValueError(f"longer than {MAX_LINE:,} characters")))
            continue
        try:
            found.append((at, json.loads(line)))
        except ValueError as error:
            found.append((at, error))
    return found


def strings_in(value: Any) -> list[str]:
    """Every string in a JSON value, keys included."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in (str(key), *strings_in(item))]
    if isinstance(value, list):
        return [text for item in value for text in strings_in(item)]
    return []


def quoted_in(quote: str, text: str) -> bool:
    """Whether a quotation is in a file. In a JSON file it may be part of a string as the file
    escapes it, or as the string reads once parsed."""
    wanted = quote.strip()
    if not wanted:
        return False
    if wanted in text:
        return True
    try:
        parsed = json.loads(text)
    except ValueError:
        # A file of JSON lines: each line on its own.
        parsed = [value for _at, value in lines_of(text) if not isinstance(value, Exception)]
    return any(wanted in item for item in strings_in(parsed))


def usable(row: Any) -> bool:
    """Whether a row has what the board needs to place and show it."""
    if not isinstance(row, dict) or not isinstance(row.get("id"), str) or row.get("kind") not in KINDS:
        return False
    sources = row.get("sources")
    if not isinstance(sources, list) or not sources:
        return False
    if not all(isinstance(source, dict) and all(isinstance(source.get(key), str) for key in ("file", "locator", "quote")) for source in sources):
        return False
    if not all(isinstance(row.get(key), str) for key in TEXT):
        return False
    findings = row.get("findings")
    return isinstance(findings, list) and all(isinstance(finding, str) for finding in findings)


def check_row(row: Any, where: str, lookup: Lookup, findings: set[str]) -> list[str]:
    """What is wrong with one row, in words for the reader who wrote it."""
    if not isinstance(row, dict):
        return [f"{where}: a row is a JSON object"]
    problems = []
    kind = row.get("kind")
    if kind not in KINDS:
        problems.append(f"{where}: kind must be one of {list(KINDS)}")
    for key in TEXT:
        if not isinstance(row.get(key), str) or not row[key].strip():
            problems.append(f"{where}: {key} must be non-empty text")
    if not isinstance(row.get("notes", ""), str):
        problems.append(f"{where}: notes must be text")
    named = row.get("findings")
    if not isinstance(named, list) or not all(isinstance(finding, str) for finding in named):
        problems.append(f"{where}: findings must be a list of finding ids (empty only for a row that is not a defence)")
        named = []
    elif unknown := [finding for finding in named if finding not in findings]:
        problems.append(f"{where}: findings names ids that are not in the bundle: {unknown}")
    sources = row.get("sources")
    if not isinstance(sources, list) or not sources:
        problems.append(f"{where}: sources must be a non-empty list")
        sources = []
    for source in sources:
        if not isinstance(source, dict) or not all(isinstance(source.get(key), str) and source[key].strip() for key in ("file", "locator", "quote")):
            problems.append(f"{where}: each source needs file, locator and quote as text")
            continue
        text = lookup(source["file"])
        if text is None:
            problems.append(f"{where}: no such file in the project folder: {source['file']}")
        elif not quoted_in(source["quote"], text):
            problems.append(f"{where}: the quote is not in {source['file']}: copy the decisive words exactly, without an ellipsis: {source['quote'][:80]!r}")
    readings = row.get("readings", [])
    if not isinstance(readings, list) or len(readings) == 1:
        problems.append(f"{where}: readings must be a list, empty for one reading, otherwise two or more")
        readings = []
    for reading in readings:
        if not isinstance(reading, dict) or not all(isinstance(reading.get(key), str) and reading[key].strip() for key in ("label", "text")):
            problems.append(f"{where}: each reading needs label and text")
    if readings and not isinstance(row.get("settled_by"), str):
        problems.append(f"{where}: with more than one reading, settled_by must say what settles it, or 'nothing'")
    if kind == "defence":
        if not named:
            problems.append(f"{where}: a defence row names the findings it covers")
        carrier = row.get("carrier")
        if not isinstance(carrier, dict) or not all(isinstance(carrier.get(key), str) and carrier[key].strip() for key in ("route", "location", "name")):
            problems.append(f"{where}: a defence row needs carrier with route, location and name as text (and encoding, where the payload travels inside a body)")
        elif carrier["location"] not in VALID_CARRIER_LOCATIONS:
            problems.append(f"{where}: carrier.location must be one of {sorted(VALID_CARRIER_LOCATIONS)}")
        if row.get("patchability") not in VALID_PATCHABILITY:
            problems.append(f"{where}: a defence row needs patchability, one of {sorted(VALID_PATCHABILITY)}")
        if not isinstance(row.get("legitimate"), str) or not row["legitimate"].strip():
            problems.append(f"{where}: a defence row needs legitimate: what legitimate requests carry in this place, and how you know")
    return problems


def check_rows(text: str, reader: int, lookup: Lookup, findings: list[str]) -> tuple[bool, str]:
    """Check a reader's rows file. Returns whether it passes, and the report the reader is given."""
    known = set(findings)
    problems, seen, covered, count = [], set(), set(), 0
    for at, row in lines_of(text):
        count += 1
        if isinstance(row, Exception):
            problems.append(f"line {at}: not JSON ({row})")
            continue
        where = f"line {at} ({row.get('id') if isinstance(row, dict) else None})"
        if not isinstance(row, dict) or not re.fullmatch(rf"R{reader}-\d{{3}}", str(row.get("id"))):
            problems.append(f"{where}: id must look like R{reader}-001")
        elif row["id"] in seen:
            problems.append(f"{where}: id used twice")
        if isinstance(row, dict):
            seen.add(row.get("id"))
        problems += check_row(row, where, lookup, known)
        if isinstance(row, dict) and row.get("kind") == "defence" and isinstance(row.get("findings"), list):
            covered.update(finding for finding in row["findings"] if isinstance(finding, str))
    if count > MAX_ROWS:
        problems.append(f"{count} rows: a reader writes at most {MAX_ROWS}")
    if missing := [finding for finding in findings if finding not in covered]:
        problems.append("these findings are in no defence row: " + ", ".join(missing)
                        + ". Every finding needs a defence row, even where the defence can only detect.")
    report = [f"{count} rows, {len(problems)} problems"] + [f"  {problem}" for problem in problems[:60]]
    if len(problems) > 60:
        report.append(f"  ... and {len(problems) - 60} more")
    return (not problems and count > 0), "\n".join(report)


def rows_of(texts: dict[int, str]) -> dict[int, list[dict]]:
    """Each reader's usable rows, from the text of its rows file."""
    return {reader: [row for _at, row in lines_of(text) if usable(row) and row["id"].startswith(f"R{reader}-")]
            for reader, text in texts.items()}


def place(row: dict) -> tuple[str, str, str]:
    source = row["sources"][0]
    return (source["file"], source["locator"], row["id"])


def for_reader(rows: dict[int, list[dict]], reader: int) -> list[dict]:
    """The other readers' rows, for one reader to check: sorted by source, so that rows about the
    same place sit near each other."""
    return sorted((row for other, theirs in rows.items() if other != reader for row in theirs), key=place)


def check_responses(text: str, reader: int, given: list[dict], own: list[dict], lookup: Lookup, findings: list[str]) -> tuple[bool, str]:
    """Check a reader's answers to the rows it was given. Returns whether they pass, and the report."""
    given_ids, own_ids = {row["id"] for row in given}, {row["id"] for row in own}
    problems, seen = [], set()
    for at, answer in lines_of(text):
        if isinstance(answer, Exception) or not isinstance(answer, dict):
            problems.append(f"line {at}: not a JSON object")
            continue
        where = f"line {at} ({answer.get('row_id')})"
        if str(answer.get("row_id")).startswith("NEW-"):
            if not re.fullmatch(rf"NEW-{reader}-\d{{3}}", str(answer["row_id"])):
                problems.append(f"{where}: a row you add is numbered NEW-{reader}-001, NEW-{reader}-002, ...")
            problems += check_row(answer.get("row"), f"{where} row", lookup, set(findings))
            continue
        if answer.get("row_id") not in given_ids:
            problems.append(f"{where}: not a row you were given")
        if answer.get("row_id") in seen:
            problems.append(f"{where}: answered twice")
        seen.add(answer.get("row_id"))
        if answer.get("verdict") not in VERDICTS:
            problems.append(f"{where}: verdict must be one of {list(VERDICTS)}")
        if not isinstance(answer.get("checked"), str) or not answer["checked"].strip():
            problems.append(f"{where}: checked must say what you opened in the project folder to decide")
        same = answer.get("same_as")
        if not isinstance(same, list) or any(item not in own_ids for item in same):
            problems.append(f"{where}: same_as must be a list of your own row ids (empty if you have none on this subject)")
        if answer.get("verdict") in ("disagree", "not_applicable", "cannot_tell") and not str(answer.get("my_reading") or "").strip():
            problems.append(f"{where}: with this verdict, my_reading must say what you read the evidence to require and why")
    missing = sorted(given_ids - seen)
    report = [f"{len(seen & given_ids)} of {len(given_ids)} rows answered, {len(problems)} problems"]
    report += [f"  {problem}" for problem in problems[:60]]
    if missing:
        report.append("  not answered: " + ", ".join(missing[:40]) + (" ..." if len(missing) > 40 else ""))
    return (not problems and not missing), "\n".join(report)


def writer_of(row_id: str) -> int:
    """The reader who wrote a row: R2-014 and NEW-2-001 are reader 2's."""
    return int(row_id.split("-")[1]) if row_id.startswith("NEW-") else int(row_id[1:].split("-")[0])


def build(rows: dict[int, list[dict]], responses: dict[int, str], findings: list[str]) -> list[dict]:
    """The board: every row, in groups, with the readers' answers beside it.

    `rows` are each reader's usable rows and `responses` the text of each reader's answers file.
    """
    readers = sorted(rows)
    table = {row["id"]: row for reader in readers for row in rows[reader]}
    answered: dict[int, list[dict]] = {}
    for reader in readers:
        answered[reader] = [answer for _at, answer in lines_of(responses.get(reader, "")) if isinstance(answer, dict)]
        for answer in answered[reader]:  # rows a reader added in the second round, which nobody had recorded
            row_id = str(answer.get("row_id"))
            if row_id.startswith(f"NEW-{reader}-") and isinstance(answer.get("row"), dict):
                added = dict(answer["row"], id=row_id)
                if usable(added):
                    table[row_id] = added
    parent = {key: key for key in table}

    def find(key: str) -> str:
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    # Two rows go in one group only when each row's writer named the other's row first as its
    # counterpart. Looser links are kept as cross-references ("related"), not used to merge.
    answers: dict[str, dict[int, dict]] = collections.defaultdict(dict)
    first: dict[tuple[int, str], str] = {}
    related: dict[str, set[str]] = collections.defaultdict(set)
    for reader in readers:
        for answer in answered[reader]:
            row_id = answer.get("row_id")
            if row_id not in table or str(row_id).startswith("NEW-") or not isinstance(answer.get("verdict"), str):
                continue
            kept = dict(answer, checked=str(answer.get("checked") or ""),
                        same_as=[own for own in answer["same_as"] if isinstance(own, str)] if isinstance(answer.get("same_as"), list) else [])
            answers[row_id][reader] = kept
            same = [own for own in kept["same_as"] if own in table]
            if same:
                first[(reader, row_id)] = same[0]
            for own in same:
                related[own].add(row_id)
                related[row_id].add(own)
    for (_reader, other), own in first.items():
        if first.get((writer_of(other), own)) == other:
            parent[find(own)] = find(other)
    groups: dict[str, list[str]] = collections.defaultdict(list)
    for key in table:
        groups[find(key)].append(key)

    board = []
    for members in sorted(groups.values(), key=lambda ids: min(place(table[i]) for i in ids)):
        members.sort()
        wrote = sorted({writer_of(i) for i in members})
        verdicts = {}
        for reader in readers:
            if reader in wrote:
                verdicts[reader] = "wrote"
            else:
                given = sorted({answers[i][reader]["verdict"] for i in members if reader in answers[i]})
                verdicts[reader] = "/".join(given) if given else "no answer"
        versions = [table[i] for i in members]
        carriers: list[dict] = []
        for row in versions:
            if isinstance(row.get("carrier"), dict) and row["carrier"] not in carriers:
                carriers.append(row["carrier"])
        board.append({
            "group": f"G-{len(board) + 1:03d}",
            "kinds": sorted({row["kind"] for row in versions}),
            "defence": any(row["kind"] == "defence" for row in versions),
            "subject": versions[0]["subject"],
            # In the order of the bundle: the findings any version of the row names.
            "findings": [finding for finding in findings if any(finding in row["findings"] for row in versions)],
            "carriers": carriers,
            "patchability": sorted({row["patchability"] for row in versions if row.get("patchability") in VALID_PATCHABILITY}),
            "readers": verdicts,
            "versions": versions,
            "responses": [dict(answers[i][reader], reader=reader) for i in members for reader in sorted(answers[i])],
            "related_rows": sorted({r for i in members for r in related[i]} - set(members)),
        })
    where = {row["id"]: group["group"] for group in board for row in group["versions"]}
    for group in board:
        group["related_groups"] = sorted({where[r] for r in group.pop("related_rows")} - {group["group"]})
        group["several_readings"] = any(row.get("readings") for row in group["versions"]) \
            or any(str(answer.get("my_reading") or "").strip() for answer in group["responses"])
        group["contested"] = any(answer["verdict"] in ("disagree", "not_applicable") for answer in group["responses"])
    return board


def with_unread(board: list[dict], findings: list[str], readers: list[int]) -> list[dict]:
    """The board, with a group for every finding that no defence row names.

    A finding is always a unit of work, whatever the readers did. Where they recorded nothing for
    it (a reader that failed, a row that could not be used), it gets a group of its own that says
    so, and the engineer who claims it works from the proof."""
    out = list(board)
    for finding in uncovered(board, findings):
        out.append({
            "group": f"G-{len(out) + 1:03d}", "kinds": ["defence"], "defence": True,
            "subject": f"{finding}: no reader recorded it, so there is no row to build to. Work from its proof.",
            "findings": [finding], "carriers": [], "patchability": [], "readers": {reader: "no row" for reader in readers},
            "versions": [], "responses": [], "related_groups": [], "several_readings": False, "contested": False, "unread": True})
    return out


def uncovered(board: list[dict], findings: list[str]) -> list[str]:
    """The findings no defence group of the board names."""
    named = {finding for group in board if group["defence"] for finding in group["findings"]}
    return [finding for finding in findings if finding not in named]


def flags(group: dict) -> str:
    return " ".join(flag for flag, on in (("CONTESTED", group["contested"]), ("SEVERAL-READINGS", group["several_readings"])) if on)


def carrier_said(carrier: dict) -> str:
    encoding = f", {carrier['encoding']}" if str(carrier.get("encoding") or "").strip() else ""
    return f"{carrier.get('route')}: {carrier.get('location')} `{carrier.get('name')}`{encoding}"


def index(board: list[dict], readers: list[int], findings: list[str]) -> str:
    """The board in short: one line for each group."""
    out = ["# Index of the readers' board", "",
           "A group marked `defence` is a unit of work: it is claimed by its id on the team board.", "",
           f"group | defence | findings | kinds | rows | readers {readers[0]}-{readers[-1]} | flags | subject" if readers else "group",
           "---|---|---|---|---|---|---|---"]
    for group in board:
        out.append(f"{group['group']} | {'defence' if group['defence'] else ''} | {' '.join(group['findings'])} | {','.join(group['kinds'])} | "
                   f"{' '.join(row['id'] for row in group['versions'])} | {' / '.join(group['readers'][reader] for reader in readers)} | "
                   f"{flags(group)} | {group['subject']}")
    if unread := [group["group"] for group in board if group.get("unread")]:
        out += ["", "No reader recorded the findings of " + ", ".join(unread) + ". Each is still a unit of work: whoever claims it "
                "reads the proof and establishes the root cause, the carrier and what legitimate use looks like before building."]
    return "\n".join(out) + "\n"


def document(board: list[dict], readers: list[int]) -> str:
    """The board in full, as text."""
    rows = sum(len(group["versions"]) for group in board)
    lines = ["# The readers' board", "",
             f"{rows} rows from {number(len(readers))} readers, in {len(board)} groups. Nothing here has been merged, ranked or "
             "decided: every reader's version is kept.", ""]
    for group in board:
        state = group["readers"]
        lines += [f"## {group['group']}: {group['subject']}", "",
                  "- Kinds: " + ", ".join(group["kinds"]) + (" | a unit of work" if group["defence"] else ""),
                  "- Findings: " + (", ".join(group["findings"]) or "none"),
                  "- Readers: " + "; ".join(f"reader {reader} {state[reader]}" for reader in readers)
                  + (" | CONTESTED" if group["contested"] else "") + (" | SEVERAL READINGS" if group["several_readings"] else ""),
                  "- Related groups: " + (", ".join(group["related_groups"]) or "none"), ""]
        for version in group["versions"]:
            lines += [f"### {version['id']}: {version['subject']}",
                      "- Findings: " + (", ".join(version["findings"]) or "none"),
                      "- Sources: " + " | ".join(f"{source['file']}, {source['locator']}: \"{source['quote']}\"" for source in version["sources"])]
            if isinstance(version.get("carrier"), dict):
                lines.append("- Carrier: " + carrier_said(version["carrier"]))
            lines.append(f"- Requires: {version['requires']}")
            if str(version.get("legitimate") or "").strip():
                lines.append(f"- Legitimate use: {version['legitimate']}")
            if version.get("patchability"):
                lines.append(f"- Patchability: {version['patchability']}")
            for reading in version.get("readings") or []:
                lines.append(f"- Reading {reading['label']}: {reading['text']}")
            if version.get("readings"):
                lines.append(f"- Settled by: {version.get('settled_by')}")
            lines += [f"- Test: {version['test']}"] + ([f"- Notes: {version['notes']}"] if str(version.get("notes") or "").strip() else []) + [""]
        for answer in group["responses"]:
            if answer["verdict"] != "agree" or str(answer.get("my_reading") or "").strip():
                lines.append(f"- Reader {answer['reader']} on {answer['row_id']}: {answer['verdict']}. Checked: {answer['checked']}. "
                             f"{answer.get('my_reading') or ''}".rstrip())
        lines.append("")
    return "\n".join(lines)


def summary(board: list[dict], readers: list[int]) -> str:
    """The board in one line: "9 rows in 4 groups (3 defence): 3 supported by 2 of 2, 1 contested"."""
    tally: collections.Counter[str] = collections.Counter()
    for group in board:
        support = sum(1 for verdict in group["readers"].values() if verdict in ("wrote", "agree"))
        tally["contested" if group["contested"] else f"supported by {support} of {len(readers)}"] += 1
    said = [f"{count} {state}" for state, count in sorted(tally.items(), reverse=True) if state != "contested"]
    if tally["contested"]:
        said.append(f"{tally['contested']} contested")
    rows = sum(len(group["versions"]) for group in board)
    return (f"{rows} rows in {len(board)} groups ({sum(1 for group in board if group['defence'])} defence): "
            + (", ".join(said) or "none"))
