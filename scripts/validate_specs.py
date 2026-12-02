#!/usr/bin/env python3
"""명세 ID 검증기. 명세 표, 태스크 이름, 검증 경로가 1:1로 이어지는지 본다.

- 명세 표: `docs/spec/<롤>.md`의 `| [ID] | 태스크 이름 | 검증 |` 행
- 태스크: `roles/<롤>/tasks/*.yml`의 `- name: "[ID] 이름"`
- 검증: `unit`은 `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다.
  `molecule:<시나리오>`는 그 시나리오가 verify를 갖고 그 태스크 파일을 converge로 돌린다(구조 확인).

고정 표(감시 키, 완료 표식, 대상 선택)의 ID는 이 검증기 밖이고, 각자의 테스트가 출처로 쓴다.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
# 명세 표 파일. 롤 이름과 문서 이름의 대응이다.
ROLE_DOCS = {
    "common": "common.md",
    "security": "security.md",
    "access_security": "access-security.md",
    "docker_engine": "docker-engine.md",
    "funa_env": "funa-env.md",
}
ID = r"[A-Z]+-\d{3}(?:-[A-Z]+)?"
TASK_NAME = re.compile(r"""^\s*-?\s*name:\s*["']?\[(?P<id>""" + ID + r""")\]\s*(?P<name>.+?)["']?\s*$""")
DOC_ROW = re.compile(r"^\|\s*\[(?P<id>" + ID + r")\]\s*\|\s*(?P<name>.+?)\s*\|\s*(?P<link>[^|]+?)\s*\|\s*$")
ID_TOKEN = re.compile(r"\b(?:COMMON|SEC|ACC|DOC|FUNA)-\d{3}(?:-[A-Z]+)?\b")
LINK = re.compile(r"^(unit|molecule:[a-z_]+)$")


class DocRow(NamedTuple):
    name: str
    link: str
    role: str
    file: str


class TaskRow(NamedTuple):
    name: str
    role: str
    file: str


def doc_rows(root: Path) -> tuple[dict[str, DocRow], list[str]]:
    rows: dict[str, DocRow] = {}
    errors: list[str] = []
    for role, name in ROLE_DOCS.items():
        path = root / "docs" / "spec" / name
        if not path.exists():
            errors.append(f"[MISSING DOC] {name} 이(가) 없습니다 (롤 {role})")
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            match = DOC_ROW.match(line)
            if not match:
                continue
            spec_id = match["id"]
            if spec_id in rows:
                errors.append(f"[DUPLICATE DOC ID] {spec_id} ({name}, {rows[spec_id].file})")
            else:
                rows[spec_id] = DocRow(match["name"], match["link"], role, name)
    return rows, errors


def task_ids(root: Path) -> tuple[dict[str, TaskRow], list[str]]:
    """`{id: TaskRow}`."""
    tasks: dict[str, TaskRow] = {}
    errors: list[str] = []
    for path in sorted((root / "roles").glob("*/tasks/*.yml")):
        for line in path.read_text(encoding="utf-8").splitlines():
            match = TASK_NAME.match(line)
            if not match:
                continue
            spec_id = match["id"]
            if spec_id in tasks:
                errors.append(f"[DUPLICATE CODE ID] {spec_id} ({path.name}, {tasks[spec_id].file})")
            else:
                tasks[spec_id] = TaskRow(match["name"], path.parent.parent.name, path.name)
    return tasks, errors


def collect_test_refs(root: Path) -> dict[str, set[str]]:
    refs: dict[str, set[str]] = defaultdict(set)
    files = [*sorted((root / "tests").glob("*.py")), *sorted((root / "molecule").glob("*/verify*.yml"))]
    for path in files:
        if path.name == "test_spec_ids.py":  # 이 검증기의 시험은 가짜 ID를 쓴다
            continue
        for token in ID_TOKEN.findall(path.read_text(encoding="utf-8")):
            refs[token].add(path.name)
    return refs


def scenario_coverage(root: Path) -> dict[str, set[tuple[str, str]]]:
    """verify가 있는 molecule 시나리오가 converge로 돌리는 `(롤, 태스크 파일)`. 구조만 본다."""
    out: dict[str, set[tuple[str, str]]] = {}
    for scenario in sorted((root / "molecule").glob("*/")):
        converge = scenario / "converge.yml"
        if not converge.exists() or not (scenario / "verify.yml").exists():
            continue
        text = converge.read_text(encoding="utf-8")
        covered: set[tuple[str, str]] = set()
        for role in ROLE_DOCS:
            if re.search(rf"^\s*-\s*{role}\s*$", text, re.MULTILINE):
                covered.add((role, "main.yml"))
        for match in re.finditer(r"name:\s*(\w+)\s*\n\s*tasks_from:\s*([\w.]+)", text):
            file = match[2] if match[2].endswith(".yml") else match[2] + ".yml"
            covered.add((match[1], file))
        if "baseline_apply.yml" in text:
            raw = "baseline_raw_release_file" in (scenario / "molecule.yml").read_text(encoding="utf-8")
            covered |= {("common", "raw.yml"), ("security", "raw.yml")} if raw else {(r, "main.yml") for r in ROLE_DOCS}
        if ("security", "main.yml") in covered:
            covered.add(("security", "audit.yml"))
        out[scenario.name] = covered
    return out


def validate(root: Path = ROOT) -> tuple[list[str], list[tuple[str, str, str]]]:
    """`(오류, 행렬)`. 행렬은 `(ID, 롤, 검증)`이다."""
    docs, errors = doc_rows(root)
    tasks, code_errors = task_ids(root)
    errors += code_errors
    refs = collect_test_refs(root)
    coverage = scenario_coverage(root)
    for spec_id in sorted(set(docs) | set(tasks)):
        in_docs, in_code = spec_id in docs, spec_id in tasks
        if in_docs and not in_code:
            errors.append(f"[MISSING IN CODE] {spec_id} 은(는) 명세 표에 있지만 태스크 이름에 없습니다")
            continue
        if in_code and not in_docs:
            errors.append(
                f"[MISSING IN DOCS] {spec_id} 은(는) 태스크({tasks[spec_id].role})에 있지만 명세 표에 없습니다"
            )
            continue
        doc, task = docs[spec_id], tasks[spec_id]
        link, role, file = doc.link, task.role, task.file
        if doc.name != task.name:
            errors.append(f"[NAME MISMATCH] {spec_id}: 표 '{doc.name}' / 태스크 '{task.name}'")
        if doc.role != role:
            errors.append(f"[ROLE MISMATCH] {spec_id}: 표는 {doc.role}, 태스크는 {role}")
        if not LINK.match(link):
            errors.append(f"[BAD LINK] {spec_id}: 검증 열은 unit 또는 molecule:<시나리오>여야 합니다 ('{link}')")
        elif link == "unit":
            if spec_id not in refs:
                errors.append(
                    f"[NO TEST] {spec_id}: 검증이 unit인데 tests/나 molecule verify가 이 ID를 가리키지 않습니다"
                )
        elif (role, file) not in coverage.get(link.split(":", 1)[1], set()):
            errors.append(
                f"[NO SCENARIO] {spec_id}: {link} 은(는) verify가 없거나 {role}/{file} 을(를) 돌리지 않습니다"
            )
    errors += [
        f"[DANGLING TEST ID] {token} ({', '.join(sorted(files))}): 명세 표에 없는 ID를 테스트가 가리킵니다"
        for token, files in sorted(refs.items())
        if token not in docs
    ]
    matrix = [(spec_id, docs[spec_id].role, docs[spec_id].link) for spec_id in sorted(docs)]
    return errors, matrix


def main() -> int:
    errors, matrix = validate()
    unit = sum(1 for _, _, link in matrix if link == "unit")
    print(f"명세 {len(matrix)}개: unit {unit}, molecule {len(matrix) - unit}")
    if errors:
        print("명세 검증 실패:")
        for error in errors:
            print(f"  - {error}")
        return 1
    print("명세 검증 통과: 명세 표, 태스크, 검증 경로가 1:1이다")
    return 0


if __name__ == "__main__":
    sys.exit(main())
