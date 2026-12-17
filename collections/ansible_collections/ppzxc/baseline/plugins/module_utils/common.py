"""기본 OS 롤의 순수 판정. 네트워크도 파일도 열지 않는다."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

# 대상 선택·방화벽·설정 진행 그룹은 서버가 무엇인지가 아니라 어느 실행이 건드리는지를 말한다.
SELECTION_GROUP_PREFIXES = (
    "host_agents_",
    "host_audit_",
    "firewall_",
    "provision_",
    "setup_",
    "agents_only",
)
# playbooks/baseline.yml이 대상 선별 중에 동적으로 만드는 그룹. 서버 역할이 아니다.
SELECTION_GROUP_NAMES = ("all", "baseline_targets")
ACCOUNT_NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def node_role_from_groups(group_names: Iterable[str] | None, fallback: str = "server") -> str:
    """NODE_ROLE의 기본값. `all`, `baseline_targets`와 선택 그룹은 건너뛴 첫 그룹이다."""
    for name in group_names or []:
        if name not in SELECTION_GROUP_NAMES and not name.startswith(SELECTION_GROUP_PREFIXES):
            return name
    return fallback


def parse_removed_users(value: Any, protected: Iterable[str] = ()) -> list[str]:
    """`target_removed_users`를 지울 계정 목록으로 만든다.

    목록, 쉼표나 공백으로 나눈 문자열을 받고 빈 값은 빈 목록이다. 객체와 올바르지 않은 이름은 거부하고,
    root와 `protected`(이 실행이 만드는 계정)는 지우지 못한다.
    """
    if value is None:
        names: list[Any] = []
    elif isinstance(value, str):
        names = [part for part in re.split(r"[,\s]+", value) if part]
    elif isinstance(value, list):
        names = [item for item in value if not (isinstance(item, str) and item.strip() == "")]
    else:
        raise SelectError("target_removed_users는 문자열이나 목록이어야 합니다")
    blocked = {"root", *protected}
    result: list[str] = []
    for item in names:
        if not isinstance(item, str) or not ACCOUNT_NAME.match(item.strip()):
            raise SelectError("target_removed_users에 올바르지 않은 계정 이름이 있습니다")
        name = item.strip()
        if name in blocked:
            raise SelectError(f"지울 수 없는 계정입니다: {name}")
        if name not in result:
            result.append(name)
    return result
