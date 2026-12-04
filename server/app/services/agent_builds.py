"""Company-specific agent downloads.

The agent exe carries a fixed 4 KiB slot (see agent/internal/config/embedded.go):
a 24-byte marker followed by zero padding. Stamping writes the company's JSON config
into that padding, so no rebuild is needed per company.

Note: stamping changes the file bytes, so an Authenticode signature would break.
When the agent gets code-signed, move the config to the signature's unauthenticated
attributes instead.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..config import settings

MARKER = b"VMAGENT-EMBEDDED-CFG-v1:"
SLOT_SIZE = 4096
PAYLOAD_MAX = SLOT_SIZE - len(MARKER)
_PATTERN = MARKER + b"\x00" * 64

BUILDS = {
    "setup": ("vmagent-setup.exe", "Universal installer: detects the host and installs the right agent "
                                   "(Windows 7 SP1 / Server 2008 R2 and newer, 32- and 64-bit)"),
    "modern":("vmagent-windows-amd64.exe", "Windows 10/11, Server 2016 and newer (64-bit)"),
    "legacy": ("vmagent-legacy-windows-amd64.exe", "Windows 7 SP1, 8.1, Server 2008 R2 / 2012 / 2012 R2 (64-bit)"),
    "legacy-386": ("vmagent-legacy-windows-386.exe", "Windows 7 / 8.1 (32-bit)"),
}


class BuildError(Exception):
    pass


def build_path(build: str) -> Path:
    if build not in BUILDS:
        raise BuildError("Unknown build")
    return Path(settings.agent_builds_dir) / BUILDS[build][0]


def available() -> list[dict]:
    out = []
    for key, (fname, desc) in BUILDS.items():
        p = Path(settings.agent_builds_dir) / fname
        out.append({"build": key, "file": fname, "description": desc, "available": p.is_file()})
    return out


def stamp_bytes(data: bytes, config: dict) -> bytes:
    idx = data.find(_PATTERN)
    if idx < 0:
        raise BuildError("Config slot not found (is this a VulnMgr agent build, and not already stamped?)")
    if data.find(_PATTERN, idx + 1) >= 0:
        raise BuildError("Config slot is ambiguous")
    payload = json.dumps(config, separators=(",", ":")).encode()
    if len(payload) > PAYLOAD_MAX:
        raise BuildError(f"Config is {len(payload)} bytes; the slot holds {PAYLOAD_MAX}")
    start = idx + len(MARKER)
    out = bytearray(data)
    out[start:start + PAYLOAD_MAX] = payload.ljust(PAYLOAD_MAX, b"\x00")
    return bytes(out)


def stamp(build: str, config: dict) -> bytes:
    path = build_path(build)
    if not path.is_file():
        raise BuildError(f"{path.name} is not on the server; build the agent and copy it to {settings.agent_builds_dir}")
    return stamp_bytes(path.read_bytes(), config)
