"""베이스라인 옵션의 단일 해석 관문.

순위는 ENV > OpenBao 호스트 옵션 > OpenBao 공통 문서 > Inventory > 롤 기본값이다.
옵션마다 해석 표기(E/H/S/I/D/T)를 갖는다. 분류는 롤별 `settings_<role>.py`에 모은다.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings_access_security import OPTIONS as ACCESS_OPTIONS
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings_common import OPTIONS as COMMON_OPTIONS
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings_docker_engine import OPTIONS as DOCKER_OPTIONS
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings_security import OPTIONS as SECURITY_OPTIONS

# E 일반, H 호스트 고정, S 비밀, I 선택자/구조, D 롤 기본값, T 테스트/CI 전용
FLAGS = {"E", "H", "S", "I", "D", "T"}

OPTIONS: dict[str, str] = {}
for _part in (COMMON_OPTIONS, DOCKER_OPTIONS, SECURITY_OPTIONS, ACCESS_OPTIONS):
    for _key, _flag in _part.items():
        if _flag not in FLAGS:
            raise ValueError(f"unknown option flag for {_key}: {_flag}")
        if _key in OPTIONS:
            raise ValueError(f"duplicate option classification: {_key}")
        OPTIONS[_key] = _flag

# 실행 선택자는 옵션 카탈로그 S00에 있지만 롤 기본값이 아니라 인벤토리/extra vars에서 온다.
SELECTORS = {
    "target_hosts",
    "baseline_apply",
    "target_removed_users",
    "baseline_enabled",
    "provision_max_hosts",
    "provision_allowed",
    "provision_excluded",
    "raw_provisioning_path",
    "firewall_unmanaged",
}

SECRET_OPTIONS = {key for key, flag in OPTIONS.items() if flag == "S"}
HOST_BOUND_OPTIONS = {key for key, flag in OPTIONS.items() if flag == "H"}
INVENTORY_ONLY_OPTIONS = {key for key, flag in OPTIONS.items() if flag in ("I", "T")}

# ENV로 받는 구조 값은 JSON 문자열이어야 한다. 일반 문자열 옵션은 그대로 둔다.
STRUCTURED_OPTION_TYPES: dict[str, type] = {}
for _key in (
    "baseline_common_os_support_matrix",
    "baseline_common_mount_options",
    "baseline_common_sysctl_settings",
    "baseline_common_sysctl_hardening_settings",
    "baseline_common_sysctl_ipv6_settings",
    "baseline_common_sysctl_extra_settings",
    "baseline_common_node",
    "baseline_common_custom_environment",
    "baseline_docker_engine_daemon_json_extra",
    "baseline_security_audit_watch_key_paths",
):
    STRUCTURED_OPTION_TYPES[_key] = dict
for _key in (
    "baseline_common_required_partitions",
    "baseline_common_packages",
    "baseline_common_removed_packages",
    "baseline_common_disabled_services",
    "baseline_common_ntp_pools",
    "baseline_common_ntp_servers",
    "baseline_common_accounts",
    "baseline_common_removed_users",
    "baseline_common_kernel_modules_blacklist",
    "baseline_common_aliases",
    "baseline_docker_engine_default_ulimits",
    "baseline_docker_engine_fhs_directories",
    "baseline_security_ssh_allow_groups",
    "baseline_security_ssh_allowed_source_ips",
    "baseline_security_ssh_source_allowed",
    "baseline_security_firewall_drop_unbind_interfaces",
    "baseline_security_firewall_allowed_tcp_ports",
    "baseline_security_firewall_allowed_services",
    "baseline_security_firewall_internal_subnets",
    "baseline_security_firewall_internal_ports",
    "baseline_security_firewall_dmz_ports",
    "baseline_security_firewall_monitoring_subnets",
    "baseline_security_firewall_ingress_rules",
    "baseline_security_firewall_allowed_outgoing_tcp_ports",
    "baseline_security_admin_subnets",
    "baseline_security_sudo_nopasswd_accounts",
    "baseline_security_audit_watch_paths",
    "baseline_security_audit_container_config_paths",
    "baseline_security_audit_config_watch_paths",
    "baseline_security_audit_syslog_watch_paths",
    "baseline_security_audit_firewall_watch_paths",
    "baseline_security_audit_ssh_key_accounts",
    "baseline_security_audit_evidence_watch_paths",
    "baseline_security_exceptions",
    "baseline_access_security_allowed_principals",
    "baseline_access_security_boundary_worker_tags",
):
    STRUCTURED_OPTION_TYPES[_key] = list


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and value.strip() == "":
        return False
    return True


def _first_present(layers: list[Mapping[str, Any]], key: str) -> tuple[bool, Any]:
    for layer in layers:
        if _present(layer.get(key)):
            return True, layer[key]
    return False, None


def resolve_setting(
    key: str,
    *,
    env: Mapping[str, Any],
    openbao: Mapping[str, Any],
    inventory: Mapping[str, Any],
    default: Any,
    host_bound: bool,
    secret: bool,
    openbao_secret: Mapping[str, Any] | None = None,
) -> Any:
    """환경 변수, OpenBao, 인벤토리, 기본값 순이다. 빈 문자열은 없는 값이다.

    호스트에 묶인 키는 환경 변수를 읽지 않는다. 비밀은 인벤토리를 읽지 않고,
    인벤토리에 그 키가 있으면 값을 출력하지 않고 실패한다. 비밀의 OpenBao 계층은
    secret 문서(openbao_secret)만이다.
    """
    if secret and _present(inventory.get(key)):
        raise SelectError(f"인벤토리에 비밀 키가 있습니다: {key}")
    layers: list[Mapping[str, Any]] = []
    if not host_bound:
        layers.append(env)
    layers.append(openbao_secret if secret and openbao_secret is not None else openbao)
    if not secret:
        layers.append(inventory)
    for layer in layers:
        if _present(layer.get(key)):
            return layer[key]
    return default


def _parse_structured_env(key: str, value: Any) -> Any:
    expected = STRUCTURED_OPTION_TYPES.get(key)
    if expected is None:
        return value
    kind = "dict" if expected is dict else "list"
    parsed = value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            raise SelectError(f"ENV {key.upper()}는 JSON {kind} 문자열이어야 합니다") from None
    elif not isinstance(value, expected):
        raise SelectError(f"ENV {key.upper()}는 JSON {kind} 문자열이어야 합니다")
    if not isinstance(parsed, expected):
        raise SelectError(f"ENV {key.upper()}는 JSON {kind} 문자열이어야 합니다")
    return parsed


def _env_layer(env: Mapping[str, Any], keys: set[str]) -> dict[str, Any]:
    """옵션 키의 대문자 ENV 이름을 읽는다. `VAULT_*`와 기존 실행 변수는 이 함수 밖이다."""
    out: dict[str, Any] = {}
    for key in keys:
        env_name = key.upper()
        if env_name in env and _present(env[env_name]):
            out[key] = _parse_structured_env(key, env[env_name])
    return out


def resolve_options(
    *,
    env: Mapping[str, Any],
    openbao_common: Mapping[str, Any] | None = None,
    openbao_host: Mapping[str, Any] | None = None,
    openbao_secret_common: Mapping[str, Any] | None = None,
    openbao_secret_host: Mapping[str, Any] | None = None,
    inventory: Mapping[str, Any] | None = None,
    defaults: Mapping[str, Any] | None = None,
    specs: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """모든 옵션의 유효 값을 계산한다. 값이 어느 계층에도 없으면 결과에서 뺀다.

    `specs`를 주면 그 분류만 계산하고, 없으면 전체 `OPTIONS`를 계산한다.
    반환에는 비밀 값이 들어갈 수 있으므로 호출하는 태스크가 `no_log`를 써야 한다.
    """
    common = openbao_common or {}
    host = openbao_host or {}
    secret_common = openbao_secret_common or {}
    secret_host = openbao_secret_host or {}
    inv = inventory or {}
    base_defaults = defaults or {}
    classifications = dict(specs or OPTIONS)
    keys = set(classifications)

    env_keys = {key for key, flag in classifications.items() if flag in ("E", "D", "S")}
    env_for_options = _env_layer(env, env_keys)
    result: dict[str, Any] = {}
    for key, flag in classifications.items():
        if flag not in FLAGS:
            raise SelectError(f"알 수 없는 옵션 분류: {key}={flag}")
        if flag == "S":
            if _present(inv.get(key)):
                raise SelectError(f"인벤토리에 비밀 키가 있습니다: {key}")
            layers = [env_for_options, secret_host, secret_common]
        elif flag == "I":
            layers = [inv]
        elif flag == "T":
            layers = [inv]
        elif flag == "H":
            layers = [host, common, inv]
        else:  # E and D share the full precedence chain
            layers = [env_for_options, host, common, inv]
        found, value = _first_present(layers, key)
        if found:
            result[key] = value
        elif key in base_defaults and _present(base_defaults[key]):
            result[key] = base_defaults[key]
    return result


def _optional_read(read: Any, path: str) -> Mapping[str, Any]:
    """OpenBao 문서를 읽는다. 없는 문서(404)는 빈 문서다. 다른 실패는 그대로 올린다."""
    try:
        doc = read(path)
    except SelectError as error:
        if "status=404" in str(error):
            return {}
        raise
    return doc if isinstance(doc, Mapping) else {}


def read_setting_documents(read: Any, host: str) -> dict[str, Mapping[str, Any]]:
    """OpenBao의 기존 `inventory/`·`secrets/` 마운트에서 설정 문서를 읽는다."""
    asset = _optional_read(read, f"inventory/assets/{host}")
    baseline = asset.get("baseline") if isinstance(asset, Mapping) else None
    options = baseline.get("options") if isinstance(baseline, Mapping) else None
    if baseline is not None and not isinstance(baseline, Mapping):
        raise SelectError(f"inventory/assets/{host}의 baseline 절이 객체가 아닙니다")
    if options is not None and not isinstance(options, Mapping):
        raise SelectError(f"inventory/assets/{host}의 baseline.options가 객체가 아닙니다")
    return {
        "common": _optional_read(read, "inventory/config/common"),
        "host": options or {},
        "secret_common": _optional_read(read, "secrets/config/common"),
        "secret_host": _optional_read(read, f"secrets/assets/{host}/baseline"),
    }
