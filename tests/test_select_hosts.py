"""고른 호스트가 인벤토리 규칙을 통과하는지."""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError, admit_hosts


def _admit(
    names: list[str],
    *,
    known_hosts: list[str] | None = None,
    group_names: list[str] | None = None,
    allowed: list[str] | None = None,
    excluded: list[str] | None = None,
    max_hosts: int = 5,
) -> list[str]:
    return admit_hosts(
        names,
        known_hosts=known_hosts if known_hosts is not None else ["host-a", "host-b", "host-c"],
        group_names=group_names if group_names is not None else ["all", "servers", "provision_allowed"],
        allowed=allowed if allowed is not None else ["host-a", "host-b", "host-c"],
        excluded=excluded if excluded is not None else [],
        max_hosts=max_hosts,
    )


def test_allowed_hosts_keep_their_order() -> None:
    assert _admit(["host-b", "host-a"]) == ["host-b", "host-a"]


def test_empty_allow_list_denies_every_host() -> None:
    with pytest.raises(SelectError, match="허용 목록\\(provision_allowed\\)에 없는 호스트"):
        _admit(["host-a"], allowed=[])


def test_excluded_host_is_rejected_even_when_allowed() -> None:
    with pytest.raises(SelectError, match="provision_excluded") as error:
        _admit(["host-a"], excluded=["host-a"])
    assert "허용 목록" not in str(error.value)


def test_unknown_host_is_rejected() -> None:
    with pytest.raises(SelectError, match="host-z"):
        _admit(["host-z"])


def test_group_name_is_rejected() -> None:
    with pytest.raises(SelectError, match="servers"):
        _admit(["servers"], known_hosts=["servers", "host-a"], allowed=["servers", "host-a"])


def test_six_hosts_fail_at_the_default_max() -> None:
    names = ["host-a", "host-b", "host-c", "host-d", "host-e", "host-f"]
    with pytest.raises(SelectError, match="provision_max_hosts=5"):
        _admit(names, known_hosts=names, allowed=names)


def test_raised_max_admits_six_hosts() -> None:
    names = ["host-a", "host-b", "host-c", "host-d", "host-e", "host-f"]
    assert _admit(names, known_hosts=names, allowed=names, max_hosts=6) == names
