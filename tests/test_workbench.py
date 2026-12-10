"""The workbench: commands leave nothing running, and files stay inside their case folder."""
from __future__ import annotations

import asyncio
import os
import tempfile
import time
from pathlib import Path

import pytest

from drost_loop.workbench import FileRefused, Workbench, execute_local_command, sanitize_case_id, serve


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_nothing_a_command_starts_outlives_it(tmp_path: Path) -> None:
    async def run() -> None:
        # In the background with its output thrown away: the command returns at once.
        quiet = await execute_local_command(tmp_path, "(sleep 60 >/dev/null 2>&1 & echo $! > quiet.pid); echo returned", timeout=20)
        assert quiet["exit_code"] == 0 and "returned" in quiet["output"] and quiet["seconds"] < 10
        # In the background still holding the command's output open.
        held = await execute_local_command(tmp_path, "sleep 60 & echo $! > held.pid; echo returned", timeout=20)
        assert held["exit_code"] == 0 and "returned" in held["output"] and held["seconds"] < 10
        # Out of time.
        late = await execute_local_command(tmp_path, "echo $$ > late.pid; sleep 60", timeout=1)
        assert late["timed_out"] and late["exit_code"] is None

    asyncio.run(run())
    time.sleep(0.2)
    for name in ("quiet.pid", "held.pid", "late.pid"):
        assert not alive(int((tmp_path / name).read_text().strip())), f"{name}: a process outlived its command"


def test_files_are_read_and_written_only_inside_the_case_folder(tmp_path: Path) -> None:
    cases = tmp_path / "cases"
    (cases / "eng-1").mkdir(parents=True)
    (tmp_path / "secret.token").write_text("the Sentry token")
    os.symlink(tmp_path / "secret.token", cases / "eng-1" / "link")
    bench = Workbench(cases, "eng-1", local=True)

    async def run() -> None:
        raw = bytes(range(256))
        assert await bench.write("work/a/b.bin", raw) == 256
        assert await bench.read("work/a/b.bin") == (raw, 256)
        assert await bench.read(str(cases / "eng-1" / "work" / "a" / "b.bin")) == (raw, 256)
        assert await bench.read("work/a/b.bin", max_bytes=10) == (raw[:10], 256)
        for path in ("../../secret.token", str(tmp_path / "secret.token"), "link", "work/../../eng-2/x"):
            with pytest.raises(FileRefused, match="outside the case folder"):
                await bench.read(path)
            with pytest.raises(FileRefused, match="outside the case folder"):
                await bench.write(path, b"x")
        with pytest.raises(FileRefused, match="not a file"):
            await bench.read("work/missing.txt")
        with pytest.raises(FileRefused, match="folder"):
            await bench.write("work", b"x")

    asyncio.run(run())
    assert (tmp_path / "secret.token").read_text() == "the Sentry token"


def test_the_socket_carries_all_three_operations(tmp_path: Path) -> None:
    cases = tmp_path / "cases"
    (cases / "eng-1").mkdir(parents=True)
    socket_path = Path(tempfile.mkdtemp(prefix="dlwb-")) / "wb.sock"  # short: a Unix socket path is limited

    async def run() -> None:
        ready, stop = asyncio.Event(), asyncio.Event()
        server = asyncio.create_task(serve(socket_path, cases, ready=ready, stop=stop))
        await ready.wait()
        try:
            bench = Workbench(cases, "eng-1", socket_path=socket_path)
            assert await bench.write("output/x.json", '{"a": 1}') == 8
            listed = await bench.exec("cat output/x.json && pwd")
            assert listed["exit_code"] == 0 and '{"a": 1}' in listed["output"] and listed["output"].strip().endswith("eng-1")
            assert (await bench.read("output/x.json"))[0] == b'{"a": 1}'
            with pytest.raises(FileRefused, match="outside the case folder"):
                await bench.read("../eng-2/x")
            with pytest.raises(ConnectionError, match="case folder not found"):
                await Workbench(cases, "eng-9", socket_path=socket_path).exec("true")
        finally:
            stop.set()
            await server

    asyncio.run(run())


def test_case_ids_cannot_name_another_folder() -> None:
    assert sanitize_case_id("eng_de3a501df69043368f0d") == "eng_de3a501df69043368f0d"
    assert sanitize_case_id("a/b c") == "a_b_c"
    for bad in ("", "..", "ab", "x" * 81):
        with pytest.raises(ValueError):
            sanitize_case_id(bad)
