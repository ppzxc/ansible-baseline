"""명세 ID 검증: 명세 표, 태스크 이름, 검증 경로가 1:1로 이어지는지."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("validate_specs", ROOT / "scripts" / "validate_specs.py")
assert _spec and _spec.loader
validate_specs = importlib.util.module_from_spec(_spec)
sys.modules["validate_specs"] = validate_specs
_spec.loader.exec_module(validate_specs)


def test_the_repository_specs_are_one_to_one() -> None:
    errors, matrix = validate_specs.validate(ROOT)
    assert errors == []
    assert len(matrix) > 100


def _tree(
    tmp_path: Path,
    doc_rows: str = "| [COMMON-001] | Set timezone | unit |",
    task: str = '- name: "[COMMON-001] Set timezone"',
    test_text: str = "# COMMON-001\n",
    converge: str = "  roles:\n    - common\n",
    verify: bool = True,
) -> Path:
    for role, name in validate_specs.ROLE_DOCS.items():
        (tmp_path / "roles" / role / "tasks").mkdir(parents=True, exist_ok=True)
        (tmp_path / "docs" / "spec").mkdir(parents=True, exist_ok=True)
        (tmp_path / "docs" / "spec" / name).write_text(doc_rows + "\n" if role == "common" else "", encoding="utf-8")
    (tmp_path / "roles" / "common" / "tasks" / "main.yml").write_text(task + "\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text(test_text, encoding="utf-8")
    scenario = tmp_path / "molecule" / "fast"
    scenario.mkdir(parents=True)
    (scenario / "converge.yml").write_text(converge, encoding="utf-8")
    (scenario / "molecule.yml").write_text("", encoding="utf-8")
    if verify:
        (scenario / "verify.yml").write_text("", encoding="utf-8")
    return tmp_path


def _errors(root: Path) -> list[str]:
    return validate_specs.validate(root)[0]


def test_a_consistent_tree_passes(tmp_path: Path) -> None:
    assert _errors(_tree(tmp_path)) == []


def test_an_id_in_the_table_but_not_in_a_task_name_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, task='- name: "Set timezone"'))
    assert any(e.startswith("[MISSING IN CODE] COMMON-001") for e in errors), errors


def test_a_task_id_missing_from_the_table_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, doc_rows=""))
    assert any(e.startswith("[MISSING IN DOCS] COMMON-001") for e in errors), errors


def test_a_renamed_task_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, task='- name: "[COMMON-001] Set the timezone"'))
    assert any(e.startswith("[NAME MISMATCH] COMMON-001") for e in errors), errors


def test_a_duplicate_task_id_fails(tmp_path: Path) -> None:
    task = '- name: "[COMMON-001] Set timezone"\n- name: "[COMMON-001] Set timezone"'
    assert any(e.startswith("[DUPLICATE CODE ID]") for e in _errors(_tree(tmp_path, task=task)))


def test_a_task_listed_under_the_wrong_role_fails(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "docs" / "spec" / "security.md").write_text("| [COMMON-001] | Set timezone | unit |\n", encoding="utf-8")
    (root / "docs" / "spec" / "common.md").write_text("", encoding="utf-8")
    assert any(e.startswith("[ROLE MISMATCH]") for e in _errors(root))


def test_a_unit_link_without_a_test_reference_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, test_text="nothing\n"))
    assert any(e.startswith("[NO TEST] COMMON-001") for e in errors), errors


def test_a_test_pointing_at_an_unknown_id_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, test_text="# COMMON-001 and COMMON-099\n"))
    assert any(e.startswith("[DANGLING TEST ID] COMMON-099") for e in errors), errors


def test_a_molecule_link_needs_a_scenario_that_converges_the_role(tmp_path: Path) -> None:
    rows = "| [COMMON-001] | Set timezone | molecule:fast |"
    assert _errors(_tree(tmp_path, doc_rows=rows, test_text="")) == []
    other = tmp_path / "other"
    other.mkdir()
    errors = _errors(_tree(other, doc_rows=rows, test_text="", converge="  roles:\n    - security\n"))
    assert any(e.startswith("[NO SCENARIO] COMMON-001") for e in errors), errors
    nover = tmp_path / "nover"
    nover.mkdir()
    errors = _errors(_tree(nover, doc_rows=rows, test_text="", verify=False))
    assert any(e.startswith("[NO SCENARIO] COMMON-001") for e in errors), errors


def test_a_bad_link_value_fails(tmp_path: Path) -> None:
    errors = _errors(_tree(tmp_path, doc_rows="| [COMMON-001] | Set timezone | someday |"))
    assert any(e.startswith("[BAD LINK] COMMON-001") for e in errors), errors


@pytest.mark.parametrize("name", list(validate_specs.ROLE_DOCS.values()))
def test_every_role_has_its_spec_table(name: str) -> None:
    assert (ROOT / "docs" / "spec" / name).exists()
