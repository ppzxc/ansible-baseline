"""프로비저닝 완료 표식 고정 표와 접속 해석이 같은 말을 하는지."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.resolve import resolve_connection
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

DOC = Path(__file__).resolve().parent.parent / "docs" / "spec" / "completion-marker.md"
ENDPOINTS = {"ssh": {"address": "192.0.2.10", "port": 22}}
CREDENTIALS = {"admin": {"username": "baseline-admin"}, "boot": {"username": "bootstrap-user"}}


def _rows() -> list[list[str]]:
    rows = []
    for line in DOC.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells and re.fullmatch(r"\[MARKER-\d{3}\]", cells[0]):
            rows.append(cells)
    return rows


def test_table_has_every_case() -> None:
    assert [row[0] for row in _rows()] == ["[MARKER-001]", "[MARKER-002]", "[MARKER-003]"]


@pytest.mark.parametrize("row", _rows(), ids=lambda row: row[0])
def test_resolution_follows_the_table(row: list[str]) -> None:
    _, ready, bootstrap, mode, _done, _account = row
    access = {"admin_credential": "admin"}
    if bootstrap == "있다":
        access["bootstrap_credential"] = "boot"
    asset = {"access": access}
    admin_ready = ready == "된다"
    if mode.startswith("`[ACCESS-MISSING]"):
        with pytest.raises(SelectError, match=r"\[ACCESS-MISSING\]"):
            resolve_connection(asset, ENDPOINTS, CREDENTIALS, admin_ready=admin_ready)
        return
    fact = resolve_connection(asset, ENDPOINTS, CREDENTIALS, admin_ready=admin_ready)
    assert f"`{fact['mode']}`" == mode
    assert fact["user"] == ("baseline-admin" if admin_ready else "bootstrap-user")


def test_ready_ignores_a_missing_bootstrap() -> None:
    fact = resolve_connection({"access": {"admin_credential": "admin"}}, ENDPOINTS, CREDENTIALS, admin_ready=True)
    assert fact["mode"] == "identity"
