"""보안 롤의 렌더링 golden, 방화벽 제외 그룹, journald 핸들러 순서."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "security"
GOLDEN = Path(__file__).resolve().parent / "golden" / "security"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
HANDLERS = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))
TASKS = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

# 문서용 대역과 가명만 쓴다.
CTX = {
    "baseline_security_ssh_port": 22,
    "baseline_security_fail2ban_maxretry": 5,
    "baseline_security_fail2ban_findtime": "10m",
    "baseline_security_fail2ban_bantime": "1h",
    "baseline_security_fail2ban_banaction": "",
    "baseline_security_fail2ban_backend": "",
    "baseline_security_fail2ban_logpath": "",
    "baseline_security_admin_subnets": ["192.0.2.0/24"],
    "baseline_security_journald_storage": "persistent",
    "baseline_security_journald_system_max_use": "1G",
    "baseline_security_journald_max_retention_sec": "30day",
    "baseline_security_journald_forward_to_syslog": True,
    "baseline_security_ssh_source_allowed": ["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32"],
}
CASES = [
    ("fail2ban-default", "fail2ban-sshd.local.j2", {}),
    ("fail2ban-dummy", "fail2ban-sshd.local.j2", {"baseline_security_fail2ban_banaction": "dummy"}),
    ("journald", "journald-persistent.conf.j2", {}),
    ("sshd-source", "sshd-source-restriction.conf.j2", {}),
]


def _render(template: str, **ctx: object) -> str:
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True, trim_blocks=True)
    return env.get_template(template).render(**{**CTX, **ctx})


@pytest.mark.parametrize(("name", "template", "ctx"), CASES, ids=[case[0] for case in CASES])
def test_render_matches_golden(name: str, template: str, ctx: dict) -> None:
    assert _render(template, **ctx) == (GOLDEN / f"{name}.golden").read_text(encoding="utf-8")


def test_fail2ban_leaves_the_distro_banaction_by_default() -> None:
    assert "banaction" not in _render("fail2ban-sshd.local.j2")


def test_defaults_carry_no_operational_values() -> None:
    for key in (
        "baseline_security_firewall_allowed_services",
        "baseline_security_firewall_internal_subnets",
        "baseline_security_firewall_internal_ports",
        "baseline_security_firewall_dmz_ports",
        "baseline_security_firewall_monitoring_subnets",
        "baseline_security_admin_subnets",
        "baseline_security_ssh_allowed_source_ips",
        "baseline_security_ssh_source_allowed",
    ):
        assert DEFAULTS[key] == [], key


@pytest.mark.parametrize(
    ("groups", "managed"),
    [(["servers"], True), ([], True), (["servers", "firewall_unmanaged"], False)],
)
def test_firewall_unmanaged_group_turns_the_firewall_off(groups: list[str], managed: bool) -> None:
    expression = DEFAULTS["baseline_security_firewall_managed"].strip("{} ")
    assert Environment().compile_expression(expression)(group_names=groups) is managed


def _walk(tasks: list[dict]):
    for task in tasks:
        yield task
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key, []))


def test_every_firewall_task_sits_inside_the_managed_gate() -> None:
    gate = next(task for task in TASKS if str(task.get("name", "")).startswith("[SEC-051]"))
    assert "_baseline_security_opt_firewall_managed" in gate["when"]
    inside = {id(task) for task in _walk(gate["block"])}
    for task in _walk(TASKS):
        modules = {key for key in task if key.startswith(("ansible.posix.firewalld", "community.general.ufw"))}
        shell = "firewall-cmd" in str(task.get("ansible.builtin.shell", ""))
        if modules or shell:
            assert id(task) in inside, task["name"]


CHAIN = [
    "Restart systemd-journald",
    "Restart rsyslog after journald",
    "Restart fail2ban after journald",
    "Verify rsyslog still writes the auth log after journald restart",
]


def _sec054() -> dict:
    return next(task for task in _walk(TASKS) if str(task.get("name", "")).startswith("[SEC-054]"))


def test_journald_dropin_notifies_the_restart_chain_in_order() -> None:
    assert _sec054()["notify"] == CHAIN


def test_handlers_are_defined_in_chain_order() -> None:
    names = [handler["name"] for handler in HANDLERS]
    positions = [names.index(name) for name in CHAIN]
    assert positions == sorted(positions)


@pytest.mark.parametrize(
    ("name", "unit"),
    [("Restart rsyslog after journald", "rsyslog"), ("Restart fail2ban after journald", "fail2ban")],
)
def test_followers_restart_only_running_services_and_tolerate_missing_units(name: str, unit: str) -> None:
    handler = next(handler for handler in HANDLERS if handler["name"] == name)
    assert handler["ansible.builtin.command"] == f"systemctl try-restart {unit}.service"
    assert "rc not in [0, 5]" in handler["failed_when"]
    assert handler["changed_when"] is True


def test_verify_handler_writes_a_probe_line_and_never_deletes_the_imjournal_state() -> None:
    handler = next(handler for handler in HANDLERS if handler["name"] == CHAIN[-1])
    script = handler["ansible.builtin.shell"]
    assert "logger -p authpriv.info" in script
    assert "/var/log/secure" in script
    assert "imjournal.state" not in str(HANDLERS)


def test_firewalld_docker_script_suite_passes() -> None:
    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "test_firewalld_docker.sh")], capture_output=True, text=True, timeout=120, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_resolved_settings_win_over_direct_extra_vars() -> None:
    # resolved map(ENV/OpenBao)가 -e 직접 변수보다 우선한다.
    rendered = _render(
        "fail2ban-sshd.local.j2",
        baseline_security_ssh_port=2200,
        baseline_resolved_settings={"baseline_security_ssh_port": 2222},
    )
    assert "port = 2222" in rendered


def test_firewall_gate_prefers_resolved_setting() -> None:
    from jinja2 import Environment as JinjaEnvironment

    gate = next(task for task in TASKS if str(task.get("name", "")).startswith("[SEC-051]"))
    env = JinjaEnvironment()
    env.filters["bool"] = bool
    alias_expr = str(VARS["_baseline_security_opt_firewall_managed"]).strip().removeprefix("{{").removesuffix("}}")
    result = env.compile_expression(alias_expr)(
        _baseline_security_options={"baseline_security_firewall_managed": False},
        baseline_security_firewall_managed=True,
    )
    assert result is False
    assert "_baseline_security_opt_firewall_managed" in gate["when"]
