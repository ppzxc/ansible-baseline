"""funa_env 롤: 가짜 OpenBao 문서와 로컬 연결의 ansible-playbook으로 파일 렌더링을 실제로 실행한다.

root가 아니므로 소유자는 현재 사용자로 바꿔 돌린다(`baseline_funa_env_owner*`).
기본값이 root:dockermgmt, 0644/0640인지는 기본값 파일로 따로 확인한다.
"""

from __future__ import annotations

import getpass
import grp
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "funa_env"
USER_GROUP = grp.getgrgid(os.getgid()).gr_name
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))

NODE = {
    "node_external_hostname": "host-a.funa.example.com",
    "node_external_wildcard_hostname": "*.host-a.funa.example.com",
    "notification_header": "[FUNA host-a] alert",
    "node_name": "host-a",
}
CLUSTER = {
    "floating_hostname": "vip.funa.example.com",
    "health_check_uri": "/health",
    "service_name": "funa",
    "tz": "Asia/Seoul",
    "notification_smtp_from": "a@funa.example.com",
    "notification_smtp_host": "smtp.funa.example.com",
    "notification_smtp_port": 25,
    "notification_smtp_to": "b@funa.example.com",
    "notification_smtp_username": "user",
    "notification_naver_works_bot_url": "https://bot.funa.example.com/x",
}
PROXY = {"admin_token": "admin-token-SECRET", "db_password": "db-pass-SECRET"}
VRRP = {"notification_smtp_password": "smtp-pass-SECRET", "notification_naver_works_bot_token": "bot-token-SECRET"}
CF = {"type": "api_token", "token": "cf-token-SECRET"}
SECRETS = [*PROXY.values(), *VRRP.values(), CF["token"]]


def docs(host: str = "host-a", **override: Any) -> dict[str, Any]:
    """호스트 하나의 문서 묶음. 값이 None인 키는 문서를 뺀다."""
    full = {
        f"inventory/assets/{host}": {"description": "Fake FUNA node", "type": "server", "funa": NODE},
        "inventory/services/funa": CLUSTER,
        "secrets/services/funa/proxy": PROXY,
        "secrets/services/funa/vrrp": VRRP,
        f"secrets/assets/{host}/credentials/cloudflare": CF,
    }
    full.update(override)
    return {k: v for k, v in full.items() if v is not None}


def run(
    tmp_path: Path,
    hosts: dict[str, dict[str, Any]] | None = None,
    groups: tuple[str, ...] = ("funa_cluster",),
    check: bool = False,
    extra: dict[str, Any] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    hosts = {"host-a": docs()} if hosts is None else hosts
    dest = tmp_path / "etc"
    prof = tmp_path / "profile.d"
    prof.mkdir(exist_ok=True)
    units = tmp_path / "systemd"
    units.mkdir(exist_ok=True)
    (tmp_path / "play.yml").write_text(
        yaml.safe_dump([{"hosts": "all", "gather_facts": False, "become": False, "roles": ["funa_env"]}])
    )
    variables = {
        "ansible_connection": "local",
        "ansible_python_interpreter": "/usr/bin/python3",
        "baseline_funa_env_dir": str(dest / "funa-cluster"),
        "baseline_funa_env_profile_dir": str(prof),
        "baseline_funa_env_owner": getpass.getuser(),
        "baseline_funa_env_owner_group": USER_GROUP,
        "baseline_funa_env_group": USER_GROUP,
        "baseline_funa_env_systemd_dir": str(units),
        "baseline_funa_env_systemd_manage": False,
        **(extra or {}),
    }
    inventory = {
        "all": {
            "hosts": {h: {"baseline_funa_env_docs": d} for h, d in hosts.items()},
            "vars": variables,
            "children": {g: {"hosts": {h: {} for h in hosts}} for g in groups},
        }
    }
    (tmp_path / "inv.yml").write_text(yaml.safe_dump(inventory))
    command = ["uv", "run", "ansible-playbook", "-i", str(tmp_path / "inv.yml"), str(tmp_path / "play.yml"), "--diff"]
    if check:
        command.append("--check")
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=180,
        cwd=ROOT,
        check=False,
        env={**os.environ, "ANSIBLE_NOCOLOR": "1", "PY_COLORS": "0", "ANSIBLE_LOCALHOST_WARNING": "False"},
    )
    return result, dest / "funa-cluster", prof


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _kv(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if line and not line.startswith("#"))


def _changed_zero(result: subprocess.CompletedProcess[str], host: str = "host-a") -> bool:
    return re.search(rf"{host}\s*:.*changed=0", result.stdout) is not None


def test_renders_files_with_modes_and_consumer_separation(tmp_path: Path) -> None:
    result, d, prof = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    cluster, proxy, vrrp = d / "cluster.env", d / "proxy.secrets.env", d / "vrrp.secrets.env"
    assert (_mode(cluster), _mode(proxy), _mode(vrrp)) == (0o644, 0o640, 0o640)
    assert grp.getgrgid(proxy.stat().st_gid).gr_name == USER_GROUP
    kv = _kv(cluster)
    assert kv["FUNA_NODE_EXTERNAL_HOSTNAME"] == "host-a.funa.example.com"
    assert kv["TZ"] == "Asia/Seoul"
    assert kv["FUNA_NODE_EXTERNAL_WILDCARD_HOSTNAME"] == "'*.host-a.funa.example.com'"
    assert kv["FUNA_NOTIFICATION_HEADER"] == "'[FUNA host-a] alert'"
    assert kv["FUNA_NODE_NAME"] == "host-a"
    assert set(_kv(proxy)) == {"FUNA_ADMIN_TOKEN", "DB_PASSWORD", "CLOUDFLARE_API_TOKEN"}
    assert set(_kv(vrrp)) == {"FUNA_NOTIFICATION_SMTP_PASSWORD", "FUNA_NOTIFICATION_NAVER_WORKS_BOT_TOKEN"}
    assert _kv(proxy)["CLOUDFLARE_API_TOKEN"] == "cf-token-SECRET"
    assert not any(v in proxy.read_text() for v in VRRP.values())
    assert not any(v in vrrp.read_text() for v in PROXY.values())
    assert not any(s in cluster.read_text() for s in SECRETS)
    loader = prof / "funa-cluster.sh"
    assert _mode(loader) == 0o644
    assert "set -a" in loader.read_text()
    assert not re.search(r"^\s*alias\b", loader.read_text(), re.MULTILINE)


def test_no_secret_in_output_or_diff(tmp_path: Path) -> None:
    result, _, _ = run(tmp_path)
    assert result.returncode == 0
    assert not any(s in result.stdout + result.stderr for s in SECRETS)


def test_second_run_changes_nothing(tmp_path: Path) -> None:
    assert run(tmp_path)[0].returncode == 0
    result, _, _ = run(tmp_path)
    assert result.returncode == 0, result.stdout
    assert _changed_zero(result), result.stdout


def _unsafe_vrrp_dir(tmp_path: Path) -> Path:
    """keepalived가 스크립트를 끄는 상태: 디렉터리 SGID와 그룹 쓰기, 스크립트 그룹 쓰기."""
    d = tmp_path / "vrrp" / "config"
    d.mkdir(parents=True)
    d.chmod(0o2775)
    for name, mode in (("check.sh", 0o775), ("notify.sh", 0o775), ("keepalived.conf", 0o664), ("note.txt", 0o666)):
        f = d / name
        f.write_text("x\n")
        f.chmod(mode)
    return d


def test_keepalived_config_is_kept_root_only_and_idempotent(tmp_path: Path) -> None:
    d = _unsafe_vrrp_dir(tmp_path)
    extra = {"baseline_funa_env_vrrp_config_dir": str(d)}
    result, _, _ = run(tmp_path, extra=extra)
    assert result.returncode == 0, result.stdout + result.stderr
    assert _mode(d) == 0o755
    assert (_mode(d / "check.sh"), _mode(d / "notify.sh"), _mode(d / "keepalived.conf")) == (0o755, 0o755, 0o644)
    assert _mode(d / "note.txt") == 0o666, "스크립트와 설정이 아닌 파일은 건드리지 않는다"
    assert _changed_zero(run(tmp_path, extra=extra)[0])


def test_missing_keepalived_config_directory_is_ignored(tmp_path: Path) -> None:
    d = tmp_path / "no-such" / "config"
    result, _, _ = run(tmp_path, extra={"baseline_funa_env_vrrp_config_dir": str(d)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not d.exists()


def test_login_shell_loader_loads_readable_files_only(tmp_path: Path) -> None:
    _, d, prof = run(tmp_path)
    (d / "vrrp.secrets.env").chmod(0o000)
    script = f'. {prof}/funa-cluster.sh; echo "$TZ|$DB_PASSWORD|$FUNA_NOTIFICATION_NAVER_WORKS_BOT_TOKEN"'
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
    (d / "vrrp.secrets.env").chmod(0o640)
    assert out.stdout.strip().split("|") == ["Asia/Seoul", "db-pass-SECRET", ""]


def test_host_outside_the_group_gets_nothing(tmp_path: Path) -> None:
    d = _unsafe_vrrp_dir(tmp_path)
    result, funa_dir, prof = run(tmp_path, groups=("other",), extra={"baseline_funa_env_vrrp_config_dir": str(d)})
    assert result.returncode == 0, result.stdout
    assert not funa_dir.exists()
    assert list(prof.iterdir()) == []
    assert not (tmp_path / "systemd" / "funa-vrrp-ensure.service").exists()
    assert _mode(d) == 0o2775 and _mode(d / "check.sh") == 0o775, "그룹 밖 호스트의 keepalived 설정은 그대로다"


def _without(data: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k != key}


@pytest.mark.parametrize(
    ("document", "data", "expect"),
    [
        (
            "secrets/services/funa/proxy",
            _without(PROXY, "db_password"),
            "secrets/services/funa/proxy 문서에 필수 키가 없습니다 — db_password",
        ),
        ("inventory/services/funa", _without(CLUSTER, "tz"), "inventory/services/funa 문서에 필수 키가 없습니다 — tz"),
        (
            "secrets/assets/host-a/credentials/cloudflare",
            {"type": "api_token"},
            "secrets/assets/+/credentials/+ 문서에 필수 키가 없습니다 — token",
        ),
        (
            "inventory/assets/host-a",
            {"description": "Fake", "type": "server"},
            "inventory/assets/+ 문서에 필수 키가 없습니다 — funa",
        ),
        (
            "inventory/assets/host-a",
            {"funa": _without(NODE, "node_name")},
            "inventory/assets/host-a: required key funa.node_name is missing",
        ),
        (
            "inventory/services/funa",
            {**CLUSTER, "surprise": "surprise-value-SECRET"},
            "surprise has no environment variable mapping",
        ),
    ],
)
def test_missing_values_fail_naming_what_is_missing(tmp_path: Path, document: str, data: dict, expect: str) -> None:
    result, d, _ = run(tmp_path, {"host-a": docs(**{document: data})})
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert expect in output
    assert not any(s in output for s in [*SECRETS, "surprise-value-SECRET"])
    assert not (d / "cluster.env").exists()


@pytest.mark.parametrize(
    "document",
    ["secrets/services/funa/vrrp", "secrets/assets/host-a/credentials/cloudflare", "inventory/services/funa"],
)
def test_missing_document_stops_without_changes_naming_the_path(tmp_path: Path, document: str) -> None:
    result, d, _ = run(tmp_path, {"host-a": docs(**{document: None})})
    assert result.returncode != 0
    assert f"필수 문서가 없습니다: {document}" in result.stdout
    assert not d.exists()


def test_only_the_host_missing_a_secret_fails(tmp_path: Path) -> None:
    hosts = {"host-a": docs("host-a"), "host-b": docs("host-b", **{"secrets/services/funa/vrrp": None})}
    result, d, _ = run(tmp_path, hosts)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert re.search(r"host-a\s*:.*failed=0", output), output
    assert re.search(r"host-b\s*:.*failed=1", output), output
    assert "host-b: 필수 문서가 없습니다: secrets/services/funa/vrrp" in output
    assert (d / "proxy.secrets.env").exists(), "문서가 있는 호스트는 끝까지 간다"
    assert not any(s in output for s in SECRETS)


def test_missing_dockermgmt_group_fails_naming_it(tmp_path: Path) -> None:
    result, d, _ = run(tmp_path, extra={"baseline_funa_env_group": "no-such-group-xyz"})
    assert result.returncode != 0
    assert "no-such-group-xyz" in result.stdout
    assert "docker_engine" in result.stdout
    assert not d.exists()


def test_check_mode_without_the_group_renders_no_files(tmp_path: Path) -> None:
    result, d, _ = run(tmp_path, check=True, extra={"baseline_funa_env_group": "no-such-group-xyz"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not d.exists()


# --- 선언과 대응표 ------------------------------------------------------------------------------------------------
def _env_to_key(env: str) -> str:
    return re.sub(r"^FUNA_", "", env).lower()


def test_key_map_follows_the_stored_key_rule_and_has_no_duplicates() -> None:
    key_map = VARS["_baseline_funa_env_key_map"]
    for key, env in key_map.items():
        assert _env_to_key(env) == key, (key, env)
    assert len(set(key_map.values())) == len(key_map)


def test_every_declared_key_has_an_env_name() -> None:
    key_map = VARS["_baseline_funa_env_key_map"]
    declared = {
        k
        for pattern, keys in VARS["_baseline_funa_env_openbao_required"].items()
        if pattern != "inventory/assets/+" and "credentials" not in pattern
        for k in keys
    }
    assert declared <= set(key_map)
    assert set(VARS["_baseline_funa_env_node_required"]) <= set(key_map)


def test_the_cloudflare_token_is_the_node_credential_not_a_service_secret() -> None:
    assert VARS["_baseline_funa_env_credential"] == "cloudflare"
    assert VARS["_baseline_funa_env_credential_env"] == "CLOUDFLARE_API_TOKEN"
    assert "CLOUDFLARE_API_TOKEN" not in VARS["_baseline_funa_env_key_map"].values()


def test_filter_patterns_match_the_declaration() -> None:
    from ansible_collections.ppzxc.baseline.plugins.module_utils import funa_env

    assert {funa_env.ASSET, funa_env.CLUSTER, funa_env.PROXY, funa_env.VRRP, funa_env.CREDENTIAL} == set(
        VARS["_baseline_funa_env_openbao_required"]
    )


def _block() -> list[dict[str, Any]]:
    return yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))[0]["block"]


def test_defaults_match_the_standard() -> None:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert defaults["baseline_funa_env_dir"] == "/etc/funa-cluster"
    assert defaults["baseline_funa_env_owner"] == "root"
    assert defaults["baseline_funa_env_owner_group"] == "root"
    assert "dockermgmt" in defaults["baseline_funa_env_group"]
    assert defaults["baseline_funa_env_docs"] == {}
    tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert "mode: '0640'" in tasks and "mode: '0644'" in tasks


def test_secret_tasks_use_no_log_and_no_diff() -> None:
    by_id = {m.group(1): t for t in _block() if (m := re.match(r"\[(FUNA-\d+)\]", t["name"]))}
    for task_id in ("FUNA-004", "FUNA-005", "FUNA-009"):
        assert by_id[task_id].get("no_log") is True, task_id
    assert by_id["FUNA-009"].get("diff") is False
    assert "baseline_funa_env_group" in str(by_id["FUNA-009"]), "비밀 파일 그룹은 dockermgmt다"


def test_the_assert_walks_the_declaration() -> None:
    task = next(t for t in _block() if t["name"].startswith("[FUNA-017]"))
    assert "_baseline_funa_env_openbao_required" in task["loop"]
    assert task["ansible.builtin.assert"]


def test_apply_runs_funa_env_right_after_docker_engine_with_the_agreed_tags() -> None:
    play = yaml.safe_load((ROOT / "playbooks" / "baseline_apply.yml").read_text(encoding="utf-8"))[0]
    roles = [
        (t["ansible.builtin.import_role"]["name"], t.get("tags"))
        for t in play["tasks"]
        if "ansible.builtin.import_role" in t
    ]
    names = [r for r, _ in roles]
    assert names.index("funa_env") == names.index("docker_engine") + 1
    assert names.index("common") < names.index("docker_engine") and names.index("funa_env") < names.index("security")
    tags = dict(roles)
    assert tags["docker_engine"] == ["docker", "containers"]
    assert tags["funa_env"] == ["funa", "env"]


# --- 부팅 뒤 keepalived 컨테이너 기동 보장 ----------------------------------------------------------------------------
UNIT = "funa-vrrp-ensure.service"


def _exec_start(unit: Path) -> str:
    lines = [ln for ln in unit.read_text().splitlines() if ln.startswith("ExecStart=")]
    assert len(lines) == 1, lines
    return lines[0].removeprefix("ExecStart=")


def test_ensure_unit_runs_once_after_docker_and_is_idempotent(tmp_path: Path) -> None:
    result, _, _ = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    unit = tmp_path / "systemd" / UNIT
    text = unit.read_text()
    for needle in (
        "After=docker.service",
        "Requires=docker.service",
        "PartOf=docker.service",
        "RemainAfterExit=yes",
        "Type=oneshot",
        "WantedBy=multi-user.target",
        "vrrp-keepalived-1",
    ):
        assert needle in text, needle
    assert _mode(unit) == 0o644
    assert _changed_zero(run(tmp_path)[0])


def test_ensure_unit_container_name_is_a_variable(tmp_path: Path) -> None:
    run(tmp_path, extra={"baseline_funa_env_vrrp_container": "other-name-1"})
    assert "other-name-1" in (tmp_path / "systemd" / UNIT).read_text()


def _fake_docker(tmp_path: Path, state: str) -> tuple[Path, Path]:
    """state: absent, stopped, running. docker 호출을 calls.log에 남긴다."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    log.write_text("")
    (bin_dir / "docker").write_text(
        f"""#!/bin/sh
echo "$@" >> {log}
case "$1" in
  inspect)
    [ "{state}" = absent ] && exit 1
    case "$*" in *State.Running*) [ "{state}" = running ] && echo true || echo false;; esac
    exit 0;;
esac
exit 0
"""
    )
    (bin_dir / "docker").chmod(0o755)
    return bin_dir, log


@pytest.mark.parametrize(("state", "starts"), [("stopped", True), ("running", False), ("absent", False)])
def test_ensure_unit_starts_only_a_stopped_existing_container(tmp_path: Path, state: str, starts: bool) -> None:
    run(tmp_path)
    command = _exec_start(tmp_path / "systemd" / UNIT)
    bin_dir, log = _fake_docker(tmp_path, state)
    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert any(ln.startswith("start ") for ln in log.read_text().splitlines()) is starts, log.read_text()


def test_check_mode_skips_enabling_a_unit_that_does_not_exist_yet(tmp_path: Path) -> None:
    result, _, _ = run(tmp_path, check=True, extra={"baseline_funa_env_systemd_manage": True})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp_path / "systemd" / UNIT).exists()
    assert re.search(r"TASK \[funa_env : \[FUNA-016\][^\n]*\n(?:[^\n]*\n){0,2}?skipping: \[host-a\]", result.stdout), (
        result.stdout
    )
