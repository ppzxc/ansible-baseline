"""대상 순위와, 대상 없는 실행이 적용되지 않는지."""

from __future__ import annotations

import io
import json
import urllib.error
from typing import Self

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import (
    SelectError,
    enabled_host_names,
    fetch_enabled_hosts,
    select_run,
)


def test_one_env_target_runs_only_that_host() -> None:
    plan = select_run("host-a", None, ["host-a", "host-b"], ["host-c"])
    assert plan == {"hosts": ["host-a"], "source": "env", "check_only": False}


def test_many_env_targets_run_those_hosts() -> None:
    plan = select_run("host-a, host-b,host-a", False, ["host-c"], [])
    assert plan["hosts"] == ["host-a", "host-b"]
    assert plan["source"] == "env"
    assert plan["check_only"] is False


def test_env_list_runs_those_hosts() -> None:
    plan = select_run(["host-b", "host-a"], "false", ["host-c"], [])
    assert plan["hosts"] == ["host-b", "host-a"]
    assert plan["check_only"] is False


def test_missing_env_uses_openbao_and_does_not_apply() -> None:
    plan = select_run("", None, ["host-b", "host-a"], ["host-c"])
    assert plan == {"hosts": ["host-b", "host-a"], "source": "openbao", "check_only": True}


def test_full_apply_requires_the_env_flag() -> None:
    plan = select_run(None, "true", ["host-a"], ["host-c"])
    assert plan["source"] == "openbao"
    assert plan["check_only"] is False


def test_inventory_is_last_and_still_a_preview() -> None:
    plan = select_run("  ", False, [], ["host-c", "host-c"])
    assert plan == {"hosts": ["host-c"], "source": "inventory", "check_only": True}


def test_openbao_beats_inventory() -> None:
    plan = select_run(None, True, ["host-a"], ["host-c"])
    assert plan["hosts"] == ["host-a"]
    assert plan["source"] == "openbao"


def test_no_hosts_fails() -> None:
    with pytest.raises(SelectError, match="target_hosts"):
        select_run(None, None, [], [])


@pytest.mark.parametrize("value", ["*", "all", "host-a:host-b", "a b", "host-a,", ["host-a", 1]])
def test_env_targets_reject_patterns(value: object) -> None:
    with pytest.raises(SelectError):
        select_run(value, None, ["host-a"], [])


def test_garbage_apply_flag_fails() -> None:
    with pytest.raises(SelectError, match="baseline_apply"):
        select_run("host-a", "enabled", [], [])


def test_enabled_flag_shape() -> None:
    assert enabled_host_names({"host-b": {"baseline": {"enabled": True}}, "host-a": {}}) == ["host-b"]
    assert enabled_host_names({"host-a": {"baseline": {"enabled": False}}}) == []
    with pytest.raises(SelectError, match="host-a"):
        enabled_host_names({"host-a": {"baseline": {"enabled": "true"}}})


class _Body:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self.status = status
        self._raw = io.BytesIO(json.dumps(payload).encode())

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def read(self, *args: object) -> bytes:
        return self._raw.read()


def test_openbao_read_keeps_enabled_hosts_and_hides_the_token() -> None:
    pages = {
        "/v1/inventory/metadata/assets?list=true": {"data": {"keys": ["host-a", "gone", "host-b"]}},
        "/v1/inventory/data/assets/host-a": {"data": {"data": {"baseline": {"enabled": True}}}},
        "/v1/inventory/data/assets/host-b": {"data": {"data": {"baseline": {"enabled": False}}}},
    }

    def urlopen(request, timeout: int, context: object) -> _Body:
        assert request.get_header("X-vault-token") == "super-secret"
        path = request.full_url.removeprefix("https://bao.example")
        if path.endswith("/gone"):
            raise urllib.error.HTTPError(request.full_url, 404, "missing", hdrs=None, fp=None)  # type: ignore[arg-type]
        return _Body(pages[path])

    hosts = fetch_enabled_hosts(urlopen, "https://bao.example", "super-secret")
    assert hosts == ["host-a"]
    with pytest.raises(SelectError, match=r"status=403") as error:
        def deny(request, timeout: int, context: object) -> _Body:
            raise urllib.error.HTTPError(request.full_url, 403, "no", hdrs=None, fp=None)  # type: ignore[arg-type]

        fetch_enabled_hosts(deny, "https://bao.example", "super-secret")
    assert "super-secret" not in str(error.value)
