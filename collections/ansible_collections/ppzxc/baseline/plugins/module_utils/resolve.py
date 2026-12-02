"""설정 값과 접속 사실. 네트워크를 열지 않는다."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and value.strip() == "":
        return False
    return True


def resolve_setting(
    key: str,
    *,
    env: Mapping[str, Any],
    openbao: Mapping[str, Any],
    inventory: Mapping[str, Any],
    default: Any,
    host_bound: bool,
    secret: bool,
) -> Any:
    """환경 변수, OpenBao, 인벤토리, 기본값 순이다. 빈 문자열은 없는 값이다.

    호스트에 묶인 키는 환경 변수를 읽지 않는다. 비밀은 인벤토리를 읽지 않고,
    인벤토리에 그 키가 있으면 값을 출력하지 않고 실패한다.
    """
    if secret and _present(inventory.get(key)):
        raise SelectError(f"인벤토리에 비밀 키가 있습니다: {key}")
    layers: list[Mapping[str, Any]] = []
    if not host_bound:
        layers.append(env)
    layers.append(openbao)
    if not secret:
        layers.append(inventory)
    for layer in layers:
        if _present(layer.get(key)):
            return layer[key]
    return default


def resolve_connection(
    asset: Mapping[str, Any],
    endpoints: Mapping[str, Any],
    credentials: Mapping[str, Any],
    *,
    admin_ready: bool = True,
) -> dict[str, Any]:
    """ssh 엔드포인트와 계정에서 접속 사실만 고른다.

    `admin_ready`는 Automation Identity로 관리 계정 SSH 접속이 되는지다(프로비저닝 완료 표식).
    참이면 `identity`로 관리 계정을 쓰고, 거짓이면 `bootstrap_credential`의 `bootstrap`이다.
    access 절이 없으면 `[ACCESS-MISSING]`이다. 실패 메시지에는 비밀 값을 넣지 않는다.
    """
    access = asset.get("access") if isinstance(asset, Mapping) else None
    if not isinstance(access, Mapping):
        raise SelectError("[ACCESS-MISSING] access 절이 없습니다")
    endpoint = endpoints.get("ssh") if isinstance(endpoints, Mapping) else None
    if not isinstance(endpoint, Mapping):
        raise SelectError("[ACCESS-MISSING] ssh 엔드포인트가 없습니다")
    cred_name = access.get("admin_credential" if admin_ready else "bootstrap_credential")
    credential = credentials.get(cred_name) if isinstance(credentials, Mapping) and isinstance(cred_name, str) else None
    username = credential.get("username") if isinstance(credential, Mapping) else None
    address = endpoint.get("address")
    port = endpoint.get("port")
    username_ok = isinstance(username, str) and username.strip() != ""
    if not username_ok or not isinstance(address, str) or not isinstance(port, int):
        raise SelectError("[ACCESS-MISSING] ssh 접속 사실이 없습니다")
    return {"user": username, "address": address, "port": port, "mode": "identity" if admin_ready else "bootstrap"}
