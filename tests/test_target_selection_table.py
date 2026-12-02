"""`docs/spec/target-selection.md` 고정 표의 각 행을 코드에 넣어 본다. 표가 이 테스트의 출처다."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import (
    SelectError,
    admit_hosts,
    parse_targets,
    select_run,
)

DOC = Path(__file__).resolve().parent.parent / "docs" / "spec" / "target-selection.md"
ROW = re.compile(r"^\|\s*\[(?P<prefix>SELECT|NAME|ADMIT)-(?P<num>\d{3})\]\s*\|(?P<cells>.*)\|\s*$")
JSON_CELL = re.compile(r"`((?:[^`]|\\`)*)`")


def _rows(prefix: str) -> list[tuple[str, list[str]]]:
    rows = []
    for line in DOC.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match and match["prefix"] == prefix:
            rows.append((f"{prefix}-{match['num']}", [cell.strip() for cell in match["cells"].split("|")]))
    return rows


def _json(cell: str) -> Any:
    return json.loads(JSON_CELL.fullmatch(cell.strip()).group(1))  # type: ignore[union-attr]


def _text(cell: str) -> str:
    return JSON_CELL.search(cell).group(1)  # type: ignore[union-attr]


def _rejects(cell: str) -> bool:
    return cell.strip().startswith("거부")


def test_the_table_has_all_three_parts() -> None:
    assert len(_rows("SELECT")) >= 10
    assert len(_rows("NAME")) >= 10
    assert len(_rows("ADMIT")) >= 9


@pytest.mark.parametrize(("spec_id", "cells"), _rows("SELECT"), ids=[r[0] for r in _rows("SELECT")])
def test_select_rows(spec_id: str, cells: list[str]) -> None:
    target, apply, openbao, inventory, hosts, *rest = cells
    args = (_json(target), _json(apply), _json(openbao), _json(inventory))
    if _rejects(hosts):
        with pytest.raises(SelectError, match=re.escape(_text(rest[0]))):
            select_run(*args)
        return
    plan = select_run(*args)
    assert plan == {"hosts": _json(hosts), "source": _text(rest[0]), "check_only": _json(rest[1])}, spec_id


@pytest.mark.parametrize(("spec_id", "cells"), _rows("NAME"), ids=[r[0] for r in _rows("NAME")])
def test_name_rows(spec_id: str, cells: list[str]) -> None:
    value, result = cells[0], cells[1]
    assert _rejects(result), f"{spec_id}: 이름 검증 행은 거부만 둔다"
    with pytest.raises(SelectError, match=re.escape(_text(result))):
        parse_targets(_json(value))


def _admit_args(cell: str) -> list[Any]:
    return json.loads("[" + ", ".join(JSON_CELL.findall(cell)) + "]")


@pytest.mark.parametrize(("spec_id", "cells"), _rows("ADMIT"), ids=[r[0] for r in _rows("ADMIT")])
def test_admit_rows(spec_id: str, cells: list[str]) -> None:
    names, known, groups, allowed, excluded, max_hosts = _admit_args(cells[0])
    call = {
        "known_hosts": known,
        "group_names": groups,
        "allowed": allowed,
        "excluded": excluded,
        "max_hosts": max_hosts,
    }
    if _rejects(cells[1]):
        with pytest.raises(SelectError, match=re.escape(_text(cells[1]))):
            admit_hosts(names, **call)
        return
    assert admit_hosts(names, **call) == _json(cells[1]), spec_id
