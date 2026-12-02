"""docker_engine 롤: 저장소 정의, check 모드 가드, daemon.json 렌더링."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader

ROLE = Path(__file__).resolve().parent.parent / "roles" / "docker_engine"
TASKS = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
HANDLERS = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))
SERVICE_MODULES = {"ansible.builtin.service", "ansible.builtin.systemd", "ansible.builtin.systemd_service"}


def _task(spec_id: str) -> dict[str, Any]:
    found = [t for t in TASKS if isinstance(t, dict) and f"[{spec_id}]" in t.get("name", "")]
    assert found, f"[{spec_id}] 태스크가 없다"
    return found[0]


def _guarded(entry: dict[str, Any]) -> bool:
    when = entry.get("when")
    conditions = when if isinstance(when, list) else [when]
    if any("ansible_check_mode" in str(c) for c in conditions):
        return True
    return "ansible_check_mode" in str(entry.get("ignore_errors", ""))


def test_repo_uses_the_major_version_and_the_architecture() -> None:
    args = _task("DOC-004")["ansible.builtin.yum_repository"]
    assert "distribution_major_version" in args["baseurl"], "Rocky 10.2 같은 마이너 버전에서 404가 나지 않게 한다"
    assert "architecture" in args["baseurl"], "$basearch 대신 사실 변수를 쓴다"
    assert args["file"] == "docker-ce"


def test_install_refreshes_the_package_index() -> None:
    assert _task("DOC-009")["ansible.builtin.package"]["update_cache"] is True


def test_rpm_key_is_imported_and_the_cache_refresh_is_skipped_under_check() -> None:
    key = _task("DOC-003-GPG")["ansible.builtin.rpm_key"]
    assert "download.docker.com" in key["key"] or "_baseline_docker_engine_rpm_url" in key["key"]
    assert key["state"] == "present"
    cache = _task("DOC-004-CACHE")
    assert "makecache" in str(cache["ansible.builtin.command"])
    assert cache["changed_when"] is False
    assert cache.get("check_mode") is not False, "--check는 패키지 캐시를 건드리지 않는다"
    assert isinstance(cache["when"], list)
    assert any("ansible_check_mode" in str(c) for c in cache["when"])


def test_tasks_that_inspect_real_host_state_skip_under_check() -> None:
    """서비스와 심볼릭 링크 태스크는 앞 태스크가 시뮬레이션만 한 호스트에서 check를 깨뜨리지 않아야 한다."""
    unguarded = []
    for entry in [*TASKS, *HANDLERS]:
        if not isinstance(entry, dict):
            continue
        link = entry.get("ansible.builtin.file", {}).get("state") == "link"
        if (SERVICE_MODULES & entry.keys() or link) and not _guarded(entry):
            unguarded.append(entry.get("name"))
    assert not unguarded, unguarded


def test_docker_group_membership_tasks_skip_under_check() -> None:
    """docker 그룹은 DOC-009 설치가 만든다. check에서는 그룹이 없어 user 모듈이 실패한다."""
    unguarded = []
    for entry in TASKS:
        user = entry.get("ansible.builtin.user") if isinstance(entry, dict) else None
        if not isinstance(user, dict) or "docker" not in str(user.get("group", "")) + str(user.get("groups", "")):
            continue
        if not _guarded(entry):
            unguarded.append(entry["name"])
    assert not unguarded, unguarded


def test_service_start_and_restart_follow_the_live_switch() -> None:
    assert any("baseline_docker_engine_live" in str(c) for c in _task("DOC-012")["when"])
    restart = next(h for h in HANDLERS if h["name"] == "Restart docker")
    assert any("baseline_docker_engine_live" in str(c) for c in restart["when"])


def test_every_task_is_named_with_a_spec_id() -> None:
    names = [t["name"] for t in TASKS]
    assert all(n.startswith("[DOC-") for n in names), names
    assert len(set(names)) == len(names)


def _daemon_json(**overrides: Any) -> dict[str, Any]:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True)
    # Ansible의 bool 필터와 같은 의미만 쓴다. 기본값은 이미 불리언이다.
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).lower() in ("1", "true", "yes")
    return json.loads(env.get_template("daemon.json.j2").render(**{**defaults, **overrides}))


def test_daemon_json_passes_compose_labels_to_json_file_logs() -> None:
    """otelcol이 컨테이너 이름을 만들려면 compose 라벨이 json-file 로그 줄에 실려야 한다."""
    opts = _daemon_json()["log-opts"]
    labels = opts["labels"].split(",")
    for required in (
        "com.docker.compose.project",
        "com.docker.compose.service",
        "com.docker.compose.container-number",
    ):
        assert required in labels
    assert opts["max-size"], "로테이션 옵션이 있어야 디스크가 차지 않는다"
    assert opts["max-file"]
    assert all(isinstance(v, str) for v in opts.values()), "log-opts 값은 문자열이다"


def test_daemon_json_omits_labels_when_empty() -> None:
    assert "labels" not in _daemon_json(baseline_docker_engine_log_labels="")["log-opts"]


def test_daemon_json_defaults_are_the_hardened_ones() -> None:
    daemon = _daemon_json()
    assert daemon["live-restore"] is True
    assert daemon["userland-proxy"] is False
    assert daemon["iptables"] is True
    assert daemon["metrics-addr"] == "127.0.0.1:9323", "메트릭은 루프백에만 연다"
    assert daemon["experimental"] is True


def test_daemon_json_without_metrics_has_no_metrics_keys() -> None:
    daemon = _daemon_json(baseline_docker_engine_metrics_enabled=False)
    assert "metrics-addr" not in daemon
    assert "experimental" not in daemon


@pytest.mark.parametrize("path", ["roles/docker_engine/defaults/main.yml", "roles/docker_engine/tasks/main.yml"])
def test_no_personal_account_or_old_variable_names_remain(path: str) -> None:
    text = (ROLE.parent.parent / path).read_text(encoding="utf-8")
    for old in ("admin_user", "docker_operators", "ppzxc", "\ndocker_", " accounts | "):
        assert old not in text, old
