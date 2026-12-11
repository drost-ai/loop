"""What the tests share: Sentry's real matcher, and requests that carry what a JSON string cannot."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def sentry_match_bin() -> str:
    """The path of a `sentry-match` that understands exact request bytes.

    `SENTRY_MATCH_BIN` names one. Without it, one is built from a Sentry checked out beside
    this repository. The checks that decide what may be installed are tested against Sentry's
    own matcher or not at all: there is no stand-in for it.
    """
    explicit = os.environ.get("SENTRY_MATCH_BIN", "").strip()
    if explicit:
        return explicit
    sibling = ROOT.parent / "sentry"
    if (sibling / "cmd" / "sentry-match" / "main.go").is_file() and shutil.which("go"):
        out = ROOT / ".pytest_cache" / "bin" / "sentry-match"
        out.parent.mkdir(parents=True, exist_ok=True)
        built = subprocess.run(["go", "build", "-o", str(out), "./cmd/sentry-match"], cwd=sibling, capture_output=True, text=True, check=False)
        if built.returncode != 0:
            pytest.fail(f"sentry-match could not be built from {sibling}:\n{built.stderr}")
        return str(out)
    found = shutil.which("sentry-match")
    if found:
        return found
    pytest.skip("sentry-match is not available: set SENTRY_MATCH_BIN, or check out Sentry beside this repository with Go installed")


def binary_multipart(description: str, boundary: str = "XBOUND") -> bytes:
    """A multipart upload with a text field and a binary file: bytes that are not valid UTF-8."""
    return b"".join([
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\n".encode(),
        description.encode(),
        f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n".encode(),
        bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xD8, 0xFE, 0x00, 0x80]),
        f"\r\n--{boundary}--\r\n".encode(),
    ])
