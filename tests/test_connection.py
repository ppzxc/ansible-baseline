"""OpenBao 문서에서 접속 사실을 해석하는 코드: 순수 해석, 읽기 경로, 키 파일, 가짜 서버로 돌린 모듈."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.connection import (
    openbao_reader,
    read_connection,
    write_key,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import OpenBaoEnv, SelectError

ROOT = Path(__file__).resolve().parent.parent
KEY = "-----BEGIN FAKE KEY-----\nfake-key-body\n-----END FAKE KEY-----"
ENDPOINT = {"ssh": {"protocol": "ssh", "address": "192.0.2.10", "port": 2222, "credential": "bot", "become": {"method": "sudo"}}}


def _docs(**over: object) -> dict[str, dict]:
    docs: dict[str, dict] = {
        "inventory/assets/host-a": {"access": {"admin_credentials": ["ops"], "bootstrap_credential": "bot"}},
        "inventory/assets/host-a/endpoints": ENDPOINT,
        "secrets/assets/host-a/credentials/ops": {"type": "ssh_key", "username": "baseline-admin", "private_key": KEY},
        "secrets/assets/host-a/credentials/bot": {"type": "password", "username": "bot", "password": "bot-secret-pw"},
        "secrets/automation/ssh": {"private_key": "auto-key", "public_key": "pub"},
    }
    docs.update(over)  # type: ignore[arg-type]
    return docs


def _read(docs: dict[str, dict]):
    def read(path: str) -> dict:
        if path not in docs:
            raise SelectError(f"OpenBao 읽기 실패 {path} status=404")
        return docs[path]

    return read


def test_admin_credential_key_login_with_sudo() -> None:
    facts = read_connection(_read(_docs()), "host-a")
    assert facts == {
        "address": "192.0.2.10",
        "port": 2222,
        "user": "baseline-admin",
        "private_key": KEY,
        "python_interpreter": "/usr/bin/python3",
        "become_method": "sudo",
        "become_password": "",
    }


def test_identity_endpoint_uses_the_automation_key_for_its_default_credential() -> None:
    endpoint = {"ssh": {**ENDPOINT["ssh"], "credential": "ops", "identity": "automation"}}
    docs = _docs(**{"inventory/assets/host-a/endpoints": endpoint})
    assert read_connection(_read(docs), "host-a")["private_key"] == "auto-key"


def test_become_password_comes_from_the_become_credential() -> None:
    endpoint = {"ssh": {**ENDPOINT["ssh"], "become": {"method": "su", "credential": "bot"}}}
    facts = read_connection(_read(_docs(**{"inventory/assets/host-a/endpoints": endpoint})), "host-a")
    assert (facts["become_method"], facts["become_password"]) == ("su", "bot-secret-pw")


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"inventory/assets/host-a": {"access": {}}}, r"\[ACCESS-MISSING\] 'host-a'"),
        ({"inventory/assets/host-a": {}}, r"\[ACCESS-MISSING\]"),
        ({"inventory/assets/host-a/endpoints": {"telnet": {}}}, "Endpoint가 등록돼 있지 않습니다"),
        ({"inventory/assets/host-a/endpoints": {"ssh": {**ENDPOINT["ssh"], "via": "ns/ssh"}}}, "via 경유"),
        ({"inventory/assets/host-a/endpoints": {"ssh": {"protocol": "ssh", "port": 22}}}, "address가 없습니다"),
        ({"secrets/assets/host-a/credentials/ops": {"type": "password", "username": "u", "password": "p"}}, "ssh_key가 아니라"),
        ({"secrets/assets/host-a/credentials/ops": {"type": "ssh_key", "username": "u", "private_key": KEY, "passphrase": "x"}}, "passphrase"),
        ({"secrets/assets/host-a/credentials/ops": {"type": "ssh_key", "private_key": KEY}}, "username가 없습니다"),
    ],
)
def test_unusable_connections_fail_with_a_reason_and_no_secret(override: dict, message: str) -> None:
    with pytest.raises(SelectError, match=message) as error:
        read_connection(_read(_docs(**override)), "host-a")
    for secret in ("fake-key-body", "bot-secret-pw", "auto-key"):
        assert secret not in str(error.value)


def test_python_interpreter_follows_the_asset_document() -> None:
    asset = {"access": {"admin_credentials": ["ops"], "python_interpreter": "/usr/local/bin/python3.11"}}
    facts = read_connection(_read(_docs(**{"inventory/assets/host-a": asset})), "host-a")
    assert facts["python_interpreter"] == "/usr/local/bin/python3.11"


@pytest.mark.parametrize("bad", ["python3", "/opt/semaphore/apps/ansible/venv/bin/python3", "/tmp/py", "/opt/venv/bin/python"])
def test_python_interpreter_refuses_relative_and_controller_paths(bad: str) -> None:
    asset = {"access": {"admin_credentials": ["ops"], "python_interpreter": bad}}
    with pytest.raises(SelectError, match="access.python_interpreter"):
        read_connection(_read(_docs(**{"inventory/assets/host-a": asset})), "host-a")


def test_su_without_a_password_fails() -> None:
    endpoint = {"ssh": {**ENDPOINT["ssh"], "become": {"method": "su"}}}
    with pytest.raises(SelectError, match="su 승격"):
        read_connection(_read(_docs(**{"inventory/assets/host-a/endpoints": endpoint})), "host-a")


def test_reader_builds_kv2_urls_and_names_the_path_and_status_on_failure() -> None:
    seen: list[str] = []

    class Body:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            return json.dumps({"data": {"data": {"k": "v"}}}).encode()

    def urlopen(request, timeout, context):
        seen.append(request.full_url)
        return Body()

    bao = OpenBaoEnv("https://bao.example/", "tok", "infra", None, False)
    assert openbao_reader(urlopen, bao)("secrets/assets/host-a/credentials/ops") == {"k": "v"}
    assert seen == ["https://bao.example/v1/secrets/data/assets/host-a/credentials/ops"]

    def deny(request, timeout, context):
        import urllib.error

        raise urllib.error.HTTPError(request.full_url, 403, "no", hdrs=None, fp=None)  # type: ignore[arg-type]

    with pytest.raises(SelectError, match=r"inventory/assets/host-a status=403") as error:
        openbao_reader(deny, bao)("inventory/assets/host-a")
    assert "tok" not in str(error.value).replace("status", "")


def test_write_key_is_0600_even_over_a_loose_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "k.key"
    path.write_text("old")
    path.chmod(0o644)
    write_key(str(path), KEY)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == KEY + "\n"


class _Bao(BaseHTTPRequestHandler):
    docs = _docs()

    def do_GET(self) -> None:
        parts = self.path.removeprefix("/v1/").split("/data/", 1)
        doc = self.docs.get(f"{parts[0]}/{parts[1]}") if len(parts) == 2 and self.headers["X-Vault-Token"] == "dev-token" else None
        self.send_response(200 if doc is not None else 404)
        self.end_headers()
        if doc is not None:
            self.wfile.write(json.dumps({"data": {"data": doc}}).encode())

    def log_message(self, *args: object) -> None:
        pass


def _module(tmp_path: Path, host: str) -> tuple[dict, Path]:
    server = HTTPServer(("127.0.0.1", 0), _Bao)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = tmp_path / "out.key"
    env = {**os.environ, "VAULT_ADDR": f"http://127.0.0.1:{server.server_port}", "VAULT_TOKEN": "dev-token", "ANSIBLE_NOCOLOR": "1"}
    try:
        run = subprocess.run(
            ["uv", "run", "ansible", "localhost", "-m", "ppzxc.baseline.baseline_connect", "-a", f"host={host} key_path={key}", "-o"],
            cwd=ROOT, capture_output=True, text=True, env=env, timeout=120, check=False,
        )
    finally:
        server.shutdown()
    return {"out": run.stdout, "rc": run.returncode}, key


def test_module_reads_from_a_fake_openbao_and_writes_the_key(tmp_path: Path) -> None:
    result, key = _module(tmp_path, "host-a")
    assert result["rc"] == 0, result["out"]
    assert '"error": ""' in result["out"] and "baseline-admin" in result["out"]
    assert "fake-key-body" not in result["out"]
    assert stat.S_IMODE(key.stat().st_mode) == 0o600 and "fake-key-body" in key.read_text()


def test_module_reports_a_missing_document_as_error_not_failure(tmp_path: Path) -> None:
    result, key = _module(tmp_path, "missing-host")
    assert result["rc"] == 0, result["out"]
    assert "inventory/assets/missing-host status=404" in result["out"]
    assert not key.exists()


def test_play_resolves_the_connection_and_sweeps_stale_keys(tmp_path: Path) -> None:
    server = HTTPServer(("127.0.0.1", 0), _Bao)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Bao.docs = _docs(**{"inventory/assets/host-a/endpoints": {"ssh": {**ENDPOINT["ssh"], "address": "127.0.0.1", "port": 1}}})
    inventory = tmp_path / "hosts.yml"
    inventory.write_text("all:\n  children:\n    provision_allowed:\n      hosts:\n        host-a:\n", encoding="utf-8")
    old = tmp_path / "baseline-old.key"
    old.write_text("stale")
    os.utime(old, (1, 1))
    old_run = tmp_path / "baseline-run-old"
    old_run.mkdir()
    (old_run / "baseline-host-a.key").write_text("stale")
    os.utime(old_run, (1, 1))
    env = {
        **os.environ,
        "VAULT_ADDR": f"http://127.0.0.1:{server.server_port}",
        "VAULT_TOKEN": "dev-token",
        "ANSIBLE_NOCOLOR": "1",
        "TMPDIR": str(tmp_path),
    }
    try:
        run = subprocess.run(
            ["uv", "run", "ansible-playbook", "site.yml", "-i", str(inventory), "-e", "target_hosts=host-a"],
            cwd=ROOT, capture_output=True, text=True, env=env, timeout=180, check=False,
        )
    finally:
        server.shutdown()
        _Bao.docs = _docs()
    output = run.stdout + run.stderr
    assert "Publish the connection" in output, output
    assert "UNREACHABLE" in output, output  # 포트 1은 닫혀 있다. 접속 해석이 끝났다는 뜻이다.
    assert "fake-key-body" not in output
    # 모든 호스트가 실패하면 정리 플레이가 돌지 못한다. 키는 실행별 임시 디렉터리에 0600으로 남고 12시간 뒤 다음 실행이 지운다.
    keys = list(tmp_path.glob("baseline-run-*/baseline-host-a.key"))
    assert len(keys) == 1
    assert stat.S_IMODE(keys[0].stat().st_mode) == 0o600
    assert not (tmp_path / "baseline-old.key").exists()
    assert not old_run.exists()
