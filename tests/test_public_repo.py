"""공개 저장소 검사가 운영 상세를 거르는지."""

from __future__ import annotations

from scripts.check_public_repo import main, violations


def test_scanner_flags_private_details_built_without_literals() -> None:
    admin = "ns" + "0001"
    address = ".".join(["10", "1", "2", "3"])
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    assert violations(f"host {admin}") == ["admin number"]
    assert address in violations(f"bind {address}")
    assert violations(header) == ["private key"]
    assert violations("use 192.0.2.10") == []
    assert violations("bind 127.0.0.1") == []


def test_tracked_tree_has_no_private_details() -> None:
    assert main() == 0
