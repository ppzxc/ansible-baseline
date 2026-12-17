"""이번 실행의 대상과, 그 실행이 호스트를 바꿔도 되는지.

순위는 env(`target_hosts`) > OpenBao Asset 문서의 `baseline.enabled` > 인벤토리 호스트 변수 `baseline_enabled`다.
env에 이름을 주면 그 호스트만 적용한다. 하나여도 되고 쉼표로 여러 개여도 된다.
env에 이름이 없으면 OpenBao에서 `baseline.enabled`가 true인 호스트 전체이고, 거기에도 없으면 인벤토리다.
그 넓은 실행은 기본이 check와 diff다. 실제로 적용하려면 env `baseline_apply=true`가 있어야 한다.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

_APPLY_TRUE = {"true", "yes", "1", "on"}
_APPLY_FALSE = {"", "false", "no", "0", "off"}
_FORBIDDEN = set("*:!&")


class SelectError(Exception):
    """대상 해석 실패. 메시지에는 경로와 상태만 있고 비밀은 없다."""


def parse_apply(value: Any) -> bool:
    """전체 적용 확인. 없거나 false면 적용하지 않는다. 다른 값은 실패한다."""
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _APPLY_FALSE:
            return False
        if text in _APPLY_TRUE:
            return True
    raise SelectError("baseline_apply는 true 또는 false여야 합니다")


def parse_targets(value: Any) -> list[str]:
    """env 대상. 빈 값이면 없는 것이다. 패턴과 빈 항목은 거부한다."""
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        items = [part.strip() for part in raw.split(",")]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, str)):
        items = []
        for item in value:
            if not isinstance(item, str):
                raise SelectError("target_hosts 항목은 호스트 이름이어야 합니다")
            items.append(item.strip())
    else:
        raise SelectError("target_hosts는 호스트 이름 또는 쉼표로 이은 목록이어야 합니다")

    names: list[str] = []
    for item in items:
        if not item:
            raise SelectError("target_hosts에 빈 항목이 있습니다")
        if item == "all" or any(char in item for char in _FORBIDDEN) or any(char.isspace() for char in item):
            raise SelectError(f"target_hosts는 호스트 이름만 받습니다({item})")
        if item not in names:
            names.append(item)
    return names


def enabled_host_names(docs: Mapping[str, Any]) -> list[str]:
    """Asset 문서에서 `baseline.enabled`가 true인 이름. 객체 모양이 틀리면 그 호스트 때문에 실패한다."""
    problems: list[str] = []
    names: list[str] = []
    for name in sorted(docs):
        document = docs[name] if isinstance(docs[name], Mapping) else {}
        if "baseline" not in document:
            continue
        block = document["baseline"]
        unknown = sorted(set(block) - {"enabled", "options"}) if isinstance(block, Mapping) else []
        options_ok = not isinstance(block, Mapping) or "options" not in block or isinstance(block["options"], Mapping)
        if (
            not isinstance(block, Mapping)
            or not isinstance(block.get("enabled"), bool)
            or unknown
            or not options_ok
        ):
            problems.append(name)
            continue
        if block["enabled"]:
            names.append(name)
    if problems:
        raise SelectError("baseline 절이 잘못된 호스트: " + ", ".join(problems))
    return names


def admit_hosts(
    names: list[str],
    *,
    known_hosts: list[str],
    group_names: list[str],
    allowed: list[str],
    excluded: list[str],
    max_hosts: int,
) -> list[str]:
    """고른 이름을 인벤토리 규칙으로 확인한다. 첫 실패에서 멈춘다.

    순서는 그룹 이름, 미등록 호스트, 제외 그룹, 허용 그룹, 최대 대수다.
    제외 그룹은 허용 그룹보다 우선한다. 허용 목록이 비어 있으면 전부 거부한다.
    """
    if isinstance(max_hosts, bool) or not isinstance(max_hosts, int):
        raise SelectError("provision_max_hosts는 정수여야 합니다")
    groups = set(group_names)
    known = set(known_hosts)
    blocked = set(excluded)
    for name in names:
        if name in groups:
            raise SelectError(f"target_hosts에 인벤토리 그룹 이름이 있습니다: {name}")
    for name in names:
        if name not in known:
            raise SelectError(f"인벤토리에 없는 호스트가 target_hosts에 있습니다: {name}")
    for name in names:
        if name in blocked:
            raise SelectError(
                f"프로비저닝 제외 그룹(provision_excluded)에 속한 호스트가 target_hosts에 있습니다: {name}"
            )
    denied = [name for name in names if name not in allowed]
    if denied:
        raise SelectError("허용 목록(provision_allowed)에 없는 호스트: " + ", ".join(denied))
    if len(names) > max_hosts:
        raise SelectError(
            f"프로비저닝 대상이 상한을 초과했습니다: {len(names)}대 (provision_max_hosts={max_hosts})"
        )
    return list(names)


def select_run(
    target_hosts: Any,
    apply: Any,
    openbao_enabled: Sequence[str],
    inventory_enabled: Sequence[str],
) -> dict[str, Any]:
    """`{hosts, source, check_only}`. `check_only`면 이 실행은 check와 diff만 한다."""
    names = parse_targets(target_hosts)
    confirmed = parse_apply(apply)
    if names:
        return {"hosts": names, "source": "env", "check_only": False}
    hosts = [name for name in openbao_enabled if name]
    source = "openbao"
    if not hosts:
        hosts = [name for name in inventory_enabled if name]
        source = "inventory"
    ordered = list(dict.fromkeys(hosts))
    if not ordered:
        raise SelectError(
            "baseline 대상이 없습니다. target_hosts를 주거나 OpenBao baseline.enabled를 켜십시오"
        )
    return {"hosts": ordered, "source": source, "check_only": not confirmed}


def _request(
    urlopen: Any, url: str, token: str, namespace: str, context: ssl.SSLContext, body: dict[str, str] | None = None
) -> tuple[int, Any]:
    headers = {"X-Vault-Namespace": namespace}
    if token:
        headers["X-Vault-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")
    try:
        with urlopen(request, timeout=15, context=context) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, None


def _context(cacert: str | None, skip_verify: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if skip_verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif cacert:
        context.load_verify_locations(cacert)
    return context


def approle_login(
    urlopen: Any,
    addr: str,
    role_id: str,
    secret_id: str,
    namespace: str = "infra",
    cacert: str | None = None,
    skip_verify: bool = False,
) -> str:
    """AppRole로 로그인해 클라이언트 토큰을 받는다. 실패 메시지에는 경로와 상태만 있다."""
    path = "/v1/auth/approle/login"
    status, body = _request(
        urlopen, addr.rstrip("/") + path, "", namespace, _context(cacert, skip_verify),
        {"role_id": role_id, "secret_id": secret_id},
    )
    token = ((body or {}).get("auth") or {}).get("client_token") if isinstance(body, Mapping) else None
    if status != 200 or not isinstance(token, str) or not token:
        raise SelectError(f"OpenBao 로그인 실패 {path} status={status}")
    return token


def fetch_enabled_hosts(
    urlopen: Any,
    addr: str,
    token: str,
    namespace: str = "infra",
    cacert: str | None = None,
    skip_verify: bool = False,
) -> list[str]:
    """OpenBao `inventory/assets`에서 `baseline.enabled`가 true인 호스트. 404 문서는 대상이 아니다."""
    context = _context(cacert, skip_verify)
    root = addr.rstrip("/")
    status, listing = _request(urlopen, f"{root}/v1/inventory/metadata/assets?list=true", token, namespace, context)
    if status != 200 or not isinstance(listing, Mapping):
        raise SelectError(f"OpenBao 읽기 실패 /v1/inventory/metadata/assets status={status}")
    keys = (listing.get("data") or {}).get("keys") or []
    docs: dict[str, Any] = {}
    for key in keys:
        if not isinstance(key, str) or not key or key.endswith("/"):
            continue
        path = "/v1/inventory/data/assets/" + urllib.parse.quote(key, safe="")
        item_status, body = _request(urlopen, root + path, token, namespace, context)
        if item_status == 404:
            continue
        if item_status != 200 or not isinstance(body, Mapping):
            raise SelectError(f"OpenBao 읽기 실패 {path} status={item_status}")
        docs[key] = (body.get("data") or {}).get("data") or {}
    return enabled_host_names(docs)


class OpenBaoEnv(NamedTuple):
    """환경에서 읽은 OpenBao 접속 값. `token`은 로그인을 마친 것이다."""

    addr: str
    token: str
    namespace: str
    cacert: str | None
    skip_verify: bool


def openbao_from_env(urlopen: Any = urllib.request.urlopen) -> OpenBaoEnv:
    """주소는 `VAULT_ADDR`(없으면 `OPENBAO_URL`)다.

    토큰은 `VAULT_TOKEN`(없으면 `OPENBAO_TOKEN`)이 있으면 그것을 쓰고, 없으면 `VAULT_ROLE_ID`와 `VAULT_SECRET_ID`로 AppRole 로그인한다.
    """
    env = os.environ
    addr = (env.get("VAULT_ADDR") or env.get("OPENBAO_URL") or "").strip()
    token = (env.get("VAULT_TOKEN") or env.get("OPENBAO_TOKEN") or "").strip()
    role_id, secret_id = (env.get("VAULT_ROLE_ID") or "").strip(), (env.get("VAULT_SECRET_ID") or "").strip()
    if not addr or not (token or (role_id and secret_id)):
        raise SelectError(
            "OpenBao 주소와 인증이 없습니다. target_hosts를 주거나 VAULT_ADDR과 VAULT_ROLE_ID, VAULT_SECRET_ID를 설정하십시오"
        )
    namespace = (env.get("VAULT_NAMESPACE") or "infra").strip() or "infra"
    skip = (env.get("VAULT_SKIP_VERIFY") or "").strip().lower() in _APPLY_TRUE
    cacert = (env.get("VAULT_CACERT") or "").strip() or None
    if not token:
        token = approle_login(urlopen, addr, role_id, secret_id, namespace, cacert, skip)
    return OpenBaoEnv(addr, token, namespace, cacert, skip)


def enabled_hosts_from_env(urlopen: Any = urllib.request.urlopen) -> list[str]:
    """환경의 OpenBao 값으로 `baseline.enabled` 호스트를 읽는다."""
    bao = openbao_from_env(urlopen)
    return fetch_enabled_hosts(urlopen, bao.addr, bao.token, bao.namespace, bao.cacert, bao.skip_verify)
