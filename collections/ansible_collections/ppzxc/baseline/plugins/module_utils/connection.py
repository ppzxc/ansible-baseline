"""호스트 하나의 SSH 접속 사실을 OpenBao 문서에서 해석한다.

읽는 문서: `inventory/assets/<호스트>`, `inventory/assets/<호스트>/endpoints`, `secrets/assets/<호스트>/credentials/<이름>`,
Endpoint가 `identity`일 때만 `secrets/automation/ssh`. 관리 계정(`access.admin_credentials`의 첫째)으로 키 로그인만 한다.
실패 메시지에는 문서 경로와 키 이름만 있고 비밀 값은 없다.
"""

from __future__ import annotations

import os
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import (
    OpenBaoEnv,
    SelectError,
    _context,
    _request,
)

Reader = Callable[[str], Mapping[str, Any]]


def openbao_reader(urlopen: Any, bao: OpenBaoEnv) -> Reader:
    """KV v2 문서 읽기 함수. `read("inventory/assets/host-a")`는 문서 본문 dict이다. 없는 문서와 다른 상태는 실패다."""
    context = _context(bao.cacert, bao.skip_verify)
    root = bao.addr.rstrip("/")

    def read(path: str) -> Mapping[str, Any]:
        mount, _, rest = path.partition("/")
        url = f"{root}/v1/{mount}/data/{urllib.parse.quote(rest, safe='/')}"
        status, body = _request(urlopen, url, bao.token, bao.namespace, context)
        if status != 200 or not isinstance(body, Mapping):
            raise SelectError(f"OpenBao 읽기 실패 {path} status={status}")
        doc = (body.get("data") or {}).get("data")
        return doc if isinstance(doc, Mapping) else {}

    return read


def _need(doc: Mapping[str, Any], key: str, where: str) -> Any:
    if doc.get(key) in (None, ""):
        raise SelectError(f"{where}에 {key}가 없습니다")
    return doc[key]


_PYTHON_DEFAULT = "/usr/bin/python3"
_PYTHON_FORBIDDEN = ("venv", "semaphore", "/tmp")


def _python_interpreter(asset: Mapping[str, Any], host: str) -> str:
    """원격 Python. 접속 해석이 제어 노드에서 돌아 제어 노드의 경로가 호스트 변수로 남는 것을 막는다."""
    value = (asset.get("access") or {}).get("python_interpreter") or _PYTHON_DEFAULT
    if not isinstance(value, str) or not value.startswith("/") or any(bad in value for bad in _PYTHON_FORBIDDEN):
        raise SelectError(f"inventory/assets/{host}의 access.python_interpreter는 venv, semaphore, tmp가 아닌 절대 경로여야 합니다")
    return value


def read_connection(read: Reader, host: str, preference: tuple[str, ...] = ("ssh",)) -> dict[str, Any]:
    """관리 계정의 키 로그인 사실. 키로 들어갈 수 없는 구성은 이유를 밝히고 실패한다."""
    asset = read(f"inventory/assets/{host}")
    names = (asset.get("access") or {}).get("admin_credentials") or []
    if not names:
        raise SelectError(
            f"[ACCESS-MISSING] '{host}'의 Asset 문서(inventory/assets/{host})에 access.admin_credentials가 없습니다"
        )
    endpoints = read(f"inventory/assets/{host}/endpoints")
    name = next((p for p in preference if p in endpoints), None)
    if name is None:
        raise SelectError(f"{host}에 선호 순서 {list(preference)}의 Endpoint가 등록돼 있지 않습니다")
    endpoint = endpoints[name]
    where = f"{host}/endpoints의 {name}"
    if endpoint.get("via"):
        raise SelectError(f"{where}의 via 경유는 아직 지원하지 않습니다")
    address, port = _need(endpoint, "address", where), _need(endpoint, "port", where)
    cred_name = names[0]
    cred_where = f"Credential {host}/{cred_name}"
    cred = read(f"secrets/assets/{host}/credentials/{cred_name}")
    if endpoint.get("identity") and cred_name == endpoint.get("credential"):
        key_doc, key_where = read("secrets/automation/ssh"), "secrets/automation/ssh"
    elif cred.get("type") == "ssh_key":
        key_doc, key_where = cred, cred_where
    else:
        raise SelectError(f"{cred_where}는 ssh_key가 아니라 키 로그인을 할 수 없습니다")
    if key_doc.get("passphrase"):
        raise SelectError(f"{key_where}의 passphrase가 있는 키는 아직 지원하지 않습니다")
    out: dict[str, Any] = {
        "address": address,
        "port": int(port),
        "user": _need(cred, "username", cred_where),
        "private_key": _need(key_doc, "private_key", key_where),
        "python_interpreter": _python_interpreter(asset, host),
        "become_method": "",
        "become_password": "",
    }
    become = endpoint.get("become")
    if become:
        method = _need(become, "method", f"{where}의 become")
        pw = (read(f"secrets/assets/{host}/credentials/{become['credential']}") if become.get("credential") else cred).get(
            "password"
        )
        if method == "su" and not pw:
            raise SelectError(f"{where}의 su 승격에는 비밀번호가 필요합니다")
        out["become_method"], out["become_password"] = method, pw or ""
    return out


def write_key(path: str, key: str) -> None:
    """개인키를 0600 파일로 쓴다. 이미 있으면 덮어쓰되 권한은 항상 0600이다."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(key if key.endswith("\n") else key + "\n")
