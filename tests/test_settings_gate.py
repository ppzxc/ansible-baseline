"""설정 해석 관문: 우선순위, 빈 값, 호스트 고정, 비밀, ENV 이름, 옵션 분류."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings import (
    OPTIONS,
    SECRET_OPTIONS,
    read_setting_documents,
    resolve_options,
    resolve_setting,
)

ROOT = Path(__file__).resolve().parent.parent
PLANTED = "planted-secret-value"


def _resolve(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "env": {},
        "openbao_common": {},
        "openbao_host": {},
        "openbao_secret_common": {},
        "openbao_secret_host": {},
        "inventory": {},
        "defaults": {},
        "specs": {"baseline_common_timezone": "E"},
    }
    base.update(over)
    return resolve_options(**base)


def test_env_name_is_the_uppercase_option_key() -> None:
    assert _resolve(env={"BASELINE_COMMON_TIMEZONE": "UTC"})["baseline_common_timezone"] == "UTC"


def test_full_precedence_is_env_host_common_inventory_default() -> None:
    kwargs: dict[str, Any] = {
        "defaults": {"baseline_common_timezone": "default"},
        "inventory": {"baseline_common_timezone": "inventory"},
        "openbao_common": {"baseline_common_timezone": "common"},
        "openbao_host": {"baseline_common_timezone": "host"},
    }
    assert _resolve(env={"BASELINE_COMMON_TIMEZONE": "env"}, **kwargs)["baseline_common_timezone"] == "env"
    assert _resolve(**kwargs)["baseline_common_timezone"] == "host"
    kwargs["openbao_host"] = {"baseline_common_timezone": "   "}
    assert _resolve(**kwargs)["baseline_common_timezone"] == "common"
    kwargs["openbao_common"] = {"baseline_common_timezone": ""}
    assert _resolve(**kwargs)["baseline_common_timezone"] == "inventory"
    kwargs["inventory"] = {"baseline_common_timezone": "  "}
    assert _resolve(**kwargs)["baseline_common_timezone"] == "default"


def test_host_bound_key_ignores_env() -> None:
    out = _resolve(
        env={"BASELINE_SECURITY_FIREWALL_ALLOWED_TCP_PORTS": "9999"},
        openbao_host={"baseline_security_firewall_allowed_tcp_ports": ["22"]},
        specs={"baseline_security_firewall_allowed_tcp_ports": "H"},
    )
    assert out["baseline_security_firewall_allowed_tcp_ports"] == ["22"]


def test_selector_and_test_keys_do_not_read_env_or_openbao() -> None:
    out = _resolve(
        env={
            "BASELINE_SECURITY_FIREWALL_MANAGED": "false",
            "BASELINE_COMMON_LIVE": "true",
        },
        openbao_common={
            "baseline_security_firewall_managed": False,
            "baseline_common_live": True,
        },
        inventory={
            "baseline_security_firewall_managed": True,
            "baseline_common_live": False,
        },
        specs={
            "baseline_security_firewall_managed": "I",
            "baseline_common_live": "T",
        },
    )
    assert out == {
        "baseline_security_firewall_managed": True,
        "baseline_common_live": False,
    }


def test_inventory_secret_fails_without_the_value() -> None:
    specs = {"baseline_security_rsyslog_remote_client_key": "S"}
    with pytest.raises(SelectError) as error:
        _resolve(
            specs=specs,
            env={"BASELINE_SECURITY_RSYSLOG_REMOTE_CLIENT_KEY": PLANTED},
            openbao_secret_host={"baseline_security_rsyslog_remote_client_key": PLANTED},
            inventory={"baseline_security_rsyslog_remote_client_key": PLANTED},
        )
    assert "baseline_security_rsyslog_remote_client_key" in str(error.value)
    assert PLANTED not in str(error.value)


def test_secret_reads_env_and_secret_documents_only() -> None:
    key = next(iter(SECRET_OPTIONS)) if SECRET_OPTIONS else "baseline_security_rsyslog_remote_client_key"
    specs = {key: "S"}
    assert _resolve(
        specs=specs,
        env={key.upper(): "from-env"},
        openbao_secret_host={key: "from-secret"},
        openbao_common={key: "not-secret-doc"},
    )[key] == "from-env"
    assert _resolve(
        specs=specs,
        openbao_common={key: "not-secret-doc"},
        openbao_secret_host={key: "from-secret"},
    )[key] == "from-secret"


def test_every_option_is_classified_and_matches_role_defaults_and_catalog() -> None:
    defaults_keys: set[str] = set()
    for role in ("common", "docker_engine", "security", "access_security"):
        defaults = yaml.safe_load((ROOT / "roles" / role / "defaults" / "main.yml").read_text(encoding="utf-8"))
        defaults_keys |= set(defaults)
    assert set(OPTIONS) == defaults_keys

    catalog = (ROOT / "docs" / "baseline-options.md").read_text(encoding="utf-8")
    for key, flag in OPTIONS.items():
        assert any(f"`{key}`" in line and f"`{flag}`" in line for line in catalog.splitlines()), (key, flag)


def test_read_setting_documents_uses_host_options_and_optional_404() -> None:
    docs = {
        "inventory/config/common": {"baseline_common_timezone": "UTC"},
        "inventory/assets/host-a": {
            "baseline": {"enabled": True, "options": {"baseline_common_timezone": "Asia/Seoul"}}
        },
        "secrets/assets/host-a/baseline": {"baseline_security_rsyslog_remote_client_key": "secret"},
    }

    def read(path: str) -> dict:
        if path not in docs:
            raise SelectError(f"OpenBao 읽기 실패 {path} status=404")
        return docs[path]

    out = read_setting_documents(read, "host-a")
    assert out["common"]["baseline_common_timezone"] == "UTC"
    assert out["host"]["baseline_common_timezone"] == "Asia/Seoul"
    assert out["secret_host"]["baseline_security_rsyslog_remote_client_key"] == "secret"
    assert out["secret_common"] == {}


def test_structured_env_values_are_parsed_and_validated() -> None:
    specs = {
        "baseline_common_sysctl_extra_settings": "E",
        "baseline_common_ntp_servers": "E",
        "baseline_common_timezone": "E",
    }
    out = _resolve(
        env={
            "BASELINE_COMMON_SYSCTL_EXTRA_SETTINGS": '{"vm.swappiness": 10}',
            "BASELINE_COMMON_NTP_SERVERS": json.dumps(["time-a.example.com"]),
            "BASELINE_COMMON_TIMEZONE": "UTC",
        },
        specs=specs,
    )
    assert out["baseline_common_sysctl_extra_settings"] == {"vm.swappiness": 10}
    assert out["baseline_common_ntp_servers"] == ["time-a.example.com"]
    assert out["baseline_common_timezone"] == "UTC"
    for bad in ("not-json", "[]", '"text"'):
        with pytest.raises(SelectError) as error:
            _resolve(
                env={"BASELINE_COMMON_SYSCTL_EXTRA_SETTINGS": bad},
                specs=specs,
            )
        assert "BASELINE_COMMON_SYSCTL_EXTRA_SETTINGS" in str(error.value)
    with pytest.raises(SelectError):
        _resolve(
            env={"BASELINE_COMMON_NTP_SERVERS": '{"not": "a list"}'},
            specs=specs,
        )


def test_blank_values_fall_through_in_resolve_setting() -> None:
    value = resolve_setting(
        "baseline_common_timezone",
        env={"baseline_common_timezone": "  "},
        openbao={"baseline_common_timezone": "UTC"},
        inventory={"baseline_common_timezone": "Asia/Seoul"},
        default="default",
        host_bound=False,
        secret=False,
    )
    assert value == "UTC"
