"""설정 순위와 가짜 접속 사실."""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.resolve import resolve_connection, resolve_setting
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

SECRET = "inventory-secret-value"
PLANTED = "planted-password-value"


def test_env_beats_openbao_inventory_and_default() -> None:
    value = resolve_setting(
        "timezone",
        env={"timezone": "env-value"},
        openbao={"timezone": "openbao-value"},
        inventory={"timezone": "inventory-value"},
        default="default-value",
        host_bound=False,
        secret=False,
    )
    assert value == "env-value"


def test_blank_env_falls_through_to_openbao() -> None:
    value = resolve_setting(
        "timezone",
        env={"timezone": "  "},
        openbao={"timezone": "openbao-value"},
        inventory={"timezone": "inventory-value"},
        default="default-value",
        host_bound=False,
        secret=False,
    )
    assert value == "openbao-value"


def test_inventory_beats_default_when_openbao_is_blank() -> None:
    value = resolve_setting(
        "timezone",
        env={},
        openbao={"timezone": ""},
        inventory={"timezone": "inventory-value"},
        default="default-value",
        host_bound=False,
        secret=False,
    )
    assert value == "inventory-value"


def test_default_is_last() -> None:
    value = resolve_setting(
        "timezone",
        env={},
        openbao={},
        inventory={},
        default="default-value",
        host_bound=False,
        secret=False,
    )
    assert value == "default-value"


def test_host_bound_key_ignores_env() -> None:
    value = resolve_setting(
        "timezone",
        env={"timezone": "env-value"},
        openbao={"timezone": "openbao-value"},
        inventory={},
        default="default-value",
        host_bound=True,
        secret=False,
    )
    assert value == "openbao-value"


def test_inventory_secret_fails_without_the_value() -> None:
    with pytest.raises(SelectError, match="timezone") as error:
        resolve_setting(
            "timezone",
            env={"timezone": "env-value"},
            openbao={"timezone": "openbao-value"},
            inventory={"timezone": SECRET},
            default="default-value",
            host_bound=False,
            secret=True,
        )
    assert SECRET not in str(error.value)


def test_connection_returns_the_admin_username() -> None:
    plan = resolve_connection(
        {"access": {"admin_credential": "admin"}},
        {"ssh": {"address": "192.0.2.10", "port": 22}},
        {"admin": {"username": "baseline-admin", "password": PLANTED}},
    )
    assert plan == {"user": "baseline-admin", "address": "192.0.2.10", "port": 22, "mode": "identity"}
    assert PLANTED not in str(plan)


def test_missing_access_raises_without_the_planted_secret() -> None:
    with pytest.raises(SelectError, match=r"\[ACCESS-MISSING\]") as error:
        resolve_connection(
            {},
            {"ssh": {"address": "192.0.2.10", "port": 22}},
            {"admin": {"username": "baseline-admin", "password": PLANTED}},
        )
    assert PLANTED not in str(error.value)
