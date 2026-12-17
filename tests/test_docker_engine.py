"""docker_engine 롤: 저장소 정의, check 모드 가드, daemon.json 렌더링, 정책 태스크."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader

ROLE = Path(__file__).resolve().parent.parent / "roles" / "docker_engine"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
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
    task = _task("DOC-009")
    children = task["block"]
    dnf_task = next(child for child in children if "ansible.builtin.dnf" in child)
    package_task = next(child for child in children if "ansible.builtin.package" in child)
    assert dnf_task["name"].startswith("[DOC-035]")
    assert package_task["name"].startswith("[DOC-036]")
    dnf = dnf_task["ansible.builtin.dnf"]
    package = package_task["ansible.builtin.package"]
    for args in (dnf, package):
        assert args["update_cache"] is True
        assert args["name"] == "{{ _baseline_docker_engine_packages }}"
        assert args["state"] == "{{ _baseline_docker_engine_packages_state }}"
    assert "baseline_docker_engine_package_version_trimmed" in str(dnf["allow_downgrade"])
    assert "| bool" in str(dnf["allow_downgrade"])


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
    assert any("ansible_check_mode" in str(c) for c in restart["when"])
    assert restart["ansible.builtin.systemd_service"]["daemon_reload"] is True


def test_every_task_is_named_with_a_spec_id() -> None:
    names = [t["name"] for t in TASKS]
    assert all(n.startswith("[DOC-") for n in names), names
    assert len(set(names)) == len(names)


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True, trim_blocks=True)
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    env.filters["int"] = int
    env.filters["to_nice_json"] = lambda v: json.dumps(v, indent=2, sort_keys=True)

    def combine(a: dict[str, Any], b: dict[str, Any], recursive: bool = False) -> dict[str, Any]:
        out = dict(a)
        for key, value in b.items():
            if recursive and isinstance(out.get(key), dict) and isinstance(value, dict):
                out[key] = combine(out[key], value, recursive=True)
            else:
                out[key] = value
        return out

    env.filters["combine"] = combine
    return env


def _eval(value: Any, ctx: dict[str, Any], env: Environment) -> Any:
    if not isinstance(value, str) or "{{" not in value:
        return value
    stripped = value.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        return env.compile_expression(stripped[2:-2].strip())(**ctx)
    return env.from_string(value).render(**ctx)


def _defaults(facts: dict[str, Any] | None = None) -> dict[str, Any]:
    env = _env()
    ctx = {**DEFAULTS, "ansible_facts": facts or {"os_family": "RedHat"}}
    for name, value in DEFAULTS.items():
        ctx[name] = _eval(value, ctx, env)
    return ctx


def _role_vars(facts: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    env = _env()
    full_facts = {
        "distribution": "RedHat" if facts.get("os_family") == "RedHat" else "Ubuntu",
        "distribution_major_version": "9" if facts.get("os_family") == "RedHat" else "24",
        **facts,
    }
    ctx = {**_defaults(full_facts), **overrides, "ansible_facts": full_facts, "baseline_raw_path": False}
    for name, value in VARS.items():
        ctx[name] = _eval(value, ctx, env)
    return ctx


def _daemon_json(facts: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
    ctx = {**_defaults(facts), **overrides}
    return json.loads(_env().get_template("daemon.json.j2").render(**ctx))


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


def test_daemon_json_stringifies_numeric_log_options() -> None:
    opts = _daemon_json(baseline_docker_engine_log_max_file=3, baseline_docker_engine_log_max_size=10)["log-opts"]
    assert opts["max-file"] == "3"
    assert opts["max-size"] == "10"
    assert all(isinstance(value, str) for value in opts.values())
    resolved = _daemon_json(
        baseline_docker_engine_log_max_file="3",
        baseline_resolved_settings={"baseline_docker_engine_log_max_file": 7},
    )["log-opts"]
    assert resolved["max-file"] == "7"


def test_daemon_json_defaults_are_the_hardened_ones() -> None:
    daemon = _daemon_json()
    assert daemon["live-restore"] is True
    assert daemon["userland-proxy"] is False
    assert daemon["iptables"] is True
    assert daemon["metrics-addr"] == "127.0.0.1:9323", "메트릭은 루프백에만 연다"
    assert daemon["experimental"] is False
    assert daemon["icc"] is False
    assert daemon["no-new-privileges"] is True
    assert daemon["storage-driver"] == "overlay2"
    assert daemon["selinux-enabled"] is True, "RedHat 계열 기본은 SELinux 활성"
    assert all(isinstance(daemon[key], bool) for key in ("live-restore", "userland-proxy", "iptables", "icc",
                                                         "no-new-privileges", "experimental", "selinux-enabled"))
    for optional in ("userns-remap", "seccomp-profile", "default-ulimits"):
        assert optional not in daemon


def test_daemon_json_selinux_default_follows_the_redhat_family() -> None:
    assert _daemon_json(facts={"os_family": "RedHat"})["selinux-enabled"] is True
    assert _daemon_json(facts={"os_family": "Debian"})["selinux-enabled"] is False
    assert _daemon_json(baseline_docker_engine_selinux_enabled=True)["selinux-enabled"] is True


def test_daemon_json_renders_optional_userns_and_seccomp_keys_when_set() -> None:
    daemon = _daemon_json(
        baseline_docker_engine_userns_remap="default",
        baseline_docker_engine_seccomp_profile="/etc/docker/seccomp.json",
    )
    assert daemon["userns-remap"] == "default"
    assert daemon["seccomp-profile"] == "/etc/docker/seccomp.json"
    assert "userns-remap" not in _daemon_json(baseline_docker_engine_userns_remap="  ")
    assert "seccomp-profile" not in _daemon_json(baseline_docker_engine_seccomp_profile="")


def test_daemon_json_renders_dockerd_compatible_default_ulimits() -> None:
    daemon = _daemon_json(
        baseline_docker_engine_default_ulimits=[
            {"name": "nofile", "soft": 65535, "hard": 65535},
            {"name": "nproc", "soft": 4096, "hard": 8192},
        ]
    )
    assert daemon["default-ulimits"] == {
        "nofile": {"Name": "nofile", "Soft": 65535, "Hard": 65535},
        "nproc": {"Name": "nproc", "Soft": 4096, "Hard": 8192},
    }


def test_daemon_json_extra_is_merged_recursively_and_wins() -> None:
    daemon = _daemon_json(
        baseline_docker_engine_daemon_json_extra={
            "debug": True,
            "icc": True,
            "log-opts": {"max-size": "10m"},
        }
    )
    assert daemon["debug"] is True
    assert daemon["icc"] is True
    assert daemon["log-opts"]["max-size"] == "10m"
    assert daemon["log-opts"]["labels"], "재귀 병합은 기존 log-opts 키를 지우지 않는다"


def test_daemon_json_without_metrics_has_no_metrics_keys_but_keeps_experimental() -> None:
    daemon = _daemon_json(baseline_docker_engine_metrics_enabled=False)
    assert "metrics-addr" not in daemon
    assert daemon["experimental"] is False


def test_package_version_policy_pins_docker_ce_and_defaults_to_latest() -> None:
    default = _role_vars({"os_family": "RedHat"}, baseline_docker_engine_package_version="")
    assert default["_baseline_docker_engine_packages"] == [
        "docker-ce",
        "docker-ce-cli",
        "containerd.io",
        "docker-buildx-plugin",
        "docker-compose-plugin",
        "acl",
    ]
    assert default["_baseline_docker_engine_packages_state"] == "latest"

    deb = _role_vars(
        {"os_family": "Debian"},
        baseline_docker_engine_package_version="5:27.3.1-1~ubuntu.24.04~noble",
    )
    assert "docker-ce=5:27.3.1-1~ubuntu.24.04~noble" in deb["_baseline_docker_engine_packages"]
    assert "docker-ce-cli=5:27.3.1-1~ubuntu.24.04~noble" in deb["_baseline_docker_engine_packages"]
    assert deb["_baseline_docker_engine_packages_state"] == "present"

    rpm = _role_vars({"os_family": "RedHat"}, baseline_docker_engine_package_version="27.3.1-1.el9")
    assert "docker-ce-27.3.1-1.el9" in rpm["_baseline_docker_engine_packages"]
    assert "docker-ce-cli-27.3.1-1.el9" in rpm["_baseline_docker_engine_packages"]
    assert rpm["_baseline_docker_engine_packages_state"] == "present"


def test_debian_gpg_verification_uses_official_fingerprint_and_fails_on_mismatch() -> None:
    """DOC-021: gpg --show-keys --with-colons 지문을 옵션 기본값과 대조한다."""
    assert DEFAULTS["baseline_docker_engine_gpg_fingerprint"] == "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
    task = _task("DOC-021")
    argv = task["ansible.builtin.command"]["argv"]
    assert argv[:4] == ["gpg", "--batch", "--show-keys", "--with-colons"]
    assert argv[-1] == "/etc/apt/keyrings/docker.asc"
    assert task["changed_when"] is False
    assert "baseline_docker_engine_gpg_fingerprint" in task["failed_when"]
    assert "not in" in task["failed_when"]
    assert any("ansible_check_mode" in str(c) for c in task["when"])
    assert any("Debian" in str(c) for c in task["when"])


def test_socket_group_and_systemd_dropins_enforce_root_docker_0660() -> None:
    """DOC-022, DOC-024, DOC-025, DOC-026: socket 그룹·drop-in이 root:docker 0660을 강제한다."""
    group_task = _task("DOC-022")
    assert "baseline_docker_engine_socket_group" in group_task["ansible.builtin.group"]["name"]
    dirs = _task("DOC-024")
    assert dirs["ansible.builtin.file"]["state"] == "directory"
    assert dirs["loop"] == ["/etc/systemd/system/docker.socket.d", "/etc/systemd/system/docker.service.d"]

    socket_dropin = _task("DOC-025")
    assert socket_dropin["ansible.builtin.template"]["src"] == "docker-socket-dropin.conf.j2"
    assert socket_dropin["ansible.builtin.template"]["dest"] == (
        "/etc/systemd/system/docker.socket.d/10-baseline-socket.conf"
    )
    assert socket_dropin["notify"] == "Restart docker"
    service_dropin = _task("DOC-026")
    assert service_dropin["ansible.builtin.template"]["src"] == "docker-service-socket-dropin.conf.j2"
    assert service_dropin["ansible.builtin.template"]["dest"] == (
        "/etc/systemd/system/docker.service.d/10-baseline-socket.conf"
    )
    assert service_dropin["notify"] == "Restart docker"

    env = _env()
    socket_text = env.get_template("docker-socket-dropin.conf.j2").render(**_defaults())
    assert "SocketGroup=docker" in socket_text
    assert "SocketMode=0660" in socket_text
    service_text = env.get_template("docker-service-socket-dropin.conf.j2").render(**_defaults())
    assert "chmod 0660 /run/docker.sock" in service_text
    assert "chgrp docker /run/docker.sock" in service_text


def test_live_socket_permissions_are_stat_gated_and_check_safe() -> None:
    """DOC-027, DOC-028: 기존 socket이 있으면 소유·모드를 맞춘다."""
    stat_task = _task("DOC-027")
    assert stat_task["ansible.builtin.stat"]["path"] == "/var/run/docker.sock"
    enforce = _task("DOC-028")["ansible.builtin.file"]
    assert enforce["path"] == "/var/run/docker.sock"
    assert enforce["owner"] == "root"
    assert "baseline_docker_engine_socket_group" in enforce["group"]
    assert "baseline_docker_engine_socket_mode" in enforce["mode"]
    when = _task("DOC-028")["when"]
    assert any("_baseline_docker_engine_socket_stat.stat.exists" in str(c) for c in when)


def test_policy_validation_rejects_rootless_and_validates_daemon_shapes() -> None:
    """DOC-023: rootless는 별도 핸드오프이고 socket/ulimit/userns 형식을 검증한다."""
    task = _task("DOC-023")
    that = task["ansible.builtin.assert"]["that"]
    assert any("rootless" in str(c) for c in that)
    assert any("socket_mode" in str(c) for c in that)
    assert any("userns_remap" in str(c) for c in that)
    assert any("default_ulimits" in str(c) for c in that)
    assert "docs/docker-handoff.md" in task["ansible.builtin.assert"]["fail_msg"]


def test_explicit_docker_access_and_mgmt_group_separation() -> None:
    """DOC-013, DOC-019: docker 그룹은 명시 계정만, dockermgmt는 별도 그룹만 부여한다."""
    docker_task = _task("DOC-013")
    docker_when = " ".join(str(c) for c in docker_task["when"])
    assert "docker_has_docker_access" in docker_when
    assert "baseline_docker_engine_require_explicit_docker_access" in docker_when
    assert "baseline_docker_engine_svc_user" in docker_when
    assert "baseline_docker_engine_socket_group" in docker_task["ansible.builtin.user"]["groups"]
    assert docker_task["ansible.builtin.user"]["append"] is True

    mgmt_task = _task("DOC-019")
    assert "baseline_docker_engine_mgmt_group" in mgmt_task["ansible.builtin.user"]["groups"]
    assert "docker_has_mgmt_access" in " ".join(str(c) for c in mgmt_task["when"])
    assert "append" not in mgmt_task["ansible.builtin.user"] or mgmt_task["ansible.builtin.user"]["append"] is True


def test_dockersvc_membership_policy_and_explicit_removal_task() -> None:
    """DOC-015, DOC-029, DOC-030: dockersvc는 기본적으로 docker 그룹에 넣지 않고 필요 시 제거한다."""
    user = _task("DOC-015")["ansible.builtin.user"]
    groups = str(user["groups"])
    assert "baseline_docker_engine_dockersvc_in_docker_group" in groups
    assert "baseline_docker_engine_socket_group" in groups
    assert user["append"] is True

    check = _task("DOC-029")
    assert check["ansible.builtin.command"]["argv"][:2] == ["id", "-nG"]
    assert check["changed_when"] is False
    assert any("ansible_check_mode" in str(c) for c in check["when"])

    remove = _task("DOC-030")
    argv = remove["ansible.builtin.command"]["argv"]
    assert argv[:2] == ["gpasswd", "-d"]
    assert "baseline_docker_engine_svc_user" in argv[2]
    assert "baseline_docker_engine_socket_group" in argv[3]
    assert remove["changed_when"] is True
    when = " ".join(str(c) for c in remove["when"])
    assert "baseline_docker_engine_dockersvc_in_docker_group" in when
    assert "ansible_check_mode" in when
    assert "stdout" in when and "split()" in when


def test_group_audit_report_and_optional_prune_tasks() -> None:
    """DOC-031, DOC-032, DOC-033, DOC-034: 그룹 구성원을 감사·보고하고 정책이 켜지면 제거한다."""
    read = _task("DOC-031")["ansible.builtin.getent"]
    assert read["database"] == "group"
    compute = _task("DOC-032")["ansible.builtin.set_fact"]
    assert "docker_group_audit" in compute["_baseline_docker_engine_group_audit"]
    report = _task("DOC-033")["ansible.builtin.debug"]
    assert report["var"] == "_baseline_docker_engine_group_audit"
    prune = _task("DOC-034")
    argv = prune["ansible.builtin.command"]["argv"]
    assert argv[:2] == ["gpasswd", "-d"]
    assert "docker_group_prune_plan" in prune["loop"]
    assert prune["changed_when"] is True
    when = " ".join(str(c) for c in prune["when"])
    assert "baseline_docker_engine_prune_undeclared_docker_members" in when
    assert "ansible_check_mode" in when
    assert "_baseline_docker_engine_group_audit is defined" in when


@pytest.mark.parametrize("path", ["roles/docker_engine/defaults/main.yml", "roles/docker_engine/tasks/main.yml"])
def test_no_personal_account_or_old_variable_names_remain(path: str) -> None:
    text = (ROLE.parent.parent / path).read_text(encoding="utf-8")
    for old in ("admin_user", "docker_operators", "ppzxc", "\ndocker_", " accounts | "):
        assert old not in text, old
