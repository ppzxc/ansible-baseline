#!/usr/bin/env python3
"""공개 트리에 운영 상세가 없는지를 본다."""

from __future__ import annotations

import re
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PEM = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
HOST = re.compile(r"\bns\d{4}\b")
OCTETS = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOCUMENTATION = (
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
)


def violations(text: str) -> list[str]:
    """이 문자열에서 공개 저장소에 두면 안 되는 조각을 찾는다."""
    found: list[str] = []
    if PEM.search(text):
        found.append("private key")
    if HOST.search(text):
        found.append("admin number")
    for match in OCTETS.findall(text):
        try:
            address = IPv4Address(match)
        except ValueError:
            continue
        if not (address.is_loopback or address.is_unspecified) and not any(address in network for network in DOCUMENTATION):
            found.append(match)
    return found


def main() -> int:
    listed = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    problems: list[str] = []
    for raw in listed.stdout.split(b"\0"):
        if not raw:
            continue
        path = ROOT / raw.decode()
        if not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", "replace")
        hits = violations(text)
        if hits:
            problems.append(f"{raw.decode()}: {', '.join(hits)}")
    if problems:
        sys.stderr.write("\n".join(problems) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
