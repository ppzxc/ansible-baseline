"""고정 표 세 개가 각각 테스트의 출처로 쓰이는지. 표 행이 코드와 따로 놀지 않게 한다."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "docs" / "spec"
# 고정 표 파일, 행 ID의 접두어, 그 표를 읽어 코드와 맞춰 보는 테스트
FIXED = {
    "target-selection.md": ("SELECT", "test_target_selection_table.py"),
    "completion-marker.md": ("MARKER", "test_completion_marker.py"),
    "audit-watch-keys.md": ("AUDIT", "test_audit_rules.py"),
}


@pytest.mark.parametrize(("table", "prefix", "test"), [(t, p, s) for t, (p, s) in FIXED.items()])
def test_each_fixed_table_is_read_by_its_test(table: str, prefix: str, test: str) -> None:
    text = (SPEC / table).read_text(encoding="utf-8")
    assert len(re.findall(rf"^\|\s*\[{prefix}-\d{{3}}\]", text, re.MULTILINE)) >= 3, f"{table}: 표 행이 없다"
    source = (ROOT / "tests" / test).read_text(encoding="utf-8")
    assert table in source, f"{test}가 {table}을 읽지 않는다"
