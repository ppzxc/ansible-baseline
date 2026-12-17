"""S14 무결성 인벤토리와 AIDE 기준선 계약.

SEC-120 SUID/SGID, SEC-121 world-writable, SEC-122 capabilities, SEC-123 package verify,
SEC-124 report, SEC-125 AIDE install, SEC-126 DB dir, SEC-127 init, SEC-128 schedule,
SEC-129 summary, SEC-130 raw warning.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
TASKS = yaml.safe_load((ROOT / "roles" / "security" / "tasks" / "integrity.yml").read_text(encoding="utf-8"))
RAW = yaml.safe_load((ROOT / "roles" / "security" / "tasks" / "raw.yml").read_text(encoding="utf-8"))
DEFAULTS = yaml.safe_load((ROOT / "roles" / "security" / "defaults" / "main.yml").read_text(encoding="utf-8"))
VARS = yaml.safe_load((ROOT / "roles" / "security" / "vars" / "main.yml").read_text(encoding="utf-8"))
APPLY = (ROOT / "playbooks" / "baseline_apply.yml").read_text(encoding="utf-8")


def _task(spec_id: str) -> dict[str, Any]:
    found = [task for task in TASKS if f"[{spec_id}]" in task.get("name", "")]
    assert found, spec_id
    return found[0]


def _walk(tasks: list[dict[str, Any]]):
    for task in tasks or []:
        yield task
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key, []))


def test_integrity_inventory_checks_are_read_only() -> None:
    for spec_id in ("SEC-120", "SEC-121", "SEC-122", "SEC-123"):
        task = _task(spec_id)
        assert task["changed_when"] is False, spec_id
        assert task.get("check_mode") is False, spec_id


def test_integrity_checks_cover_suid_world_writable_capabilities_and_packages() -> None:
    assert "SUID and SGID" in _task("SEC-120")["name"]
    assert "-perm -0002" in str(_task("SEC-121")["ansible.builtin.shell"])
    assert "getcap" in str(_task("SEC-122")["ansible.builtin.shell"])
    package_shell = str(_task("SEC-123")["ansible.builtin.shell"])
    assert "rpm -Va" in package_shell and "debsums -c" in package_shell


def test_integrity_report_and_summary_are_reported() -> None:
    report = _task("SEC-124")["ansible.builtin.set_fact"]["_baseline_security_integrity_report"]
    for key in (
        "suid_sgid",
        "world_writable",
        "capabilities",
        "package_integrity",
        "capability_query_rc",
        "capability_query_error",
        "package_verify_rc",
        "package_verify_error",
    ):
        assert key in report
    summary = _task("SEC-129")["ansible.builtin.debug"]["msg"]
    assert "SUID/SGID" in summary and "world-writable" in summary
    assert "capability-query-error" in summary and "package-verify-error" in summary


def test_integrity_queries_preserve_exit_status_and_do_not_swallow_errors() -> None:
    getcap_shell = str(_task("SEC-122")["ansible.builtin.shell"])
    package_shell = str(_task("SEC-123")["ansible.builtin.shell"])
    assert "|| true" not in getcap_shell
    assert "|| true" not in package_shell
    assert "__BASELINE_GETCAP_RC__" in getcap_shell
    assert "__BASELINE_PACKAGE_VERIFY_RC__" in package_shell
    assert "__BASELINE_PACKAGE_VERIFY_TOOL__" in package_shell
    assert "__BASELINE_PACKAGE_VERIFY_STDERR__" in package_shell
    report = _task("SEC-124")["ansible.builtin.set_fact"]["_baseline_security_integrity_report"]
    assert "package_verify_error" in report


def test_aide_is_installed_initialized_and_scheduled_idempotently() -> None:
    assert _task("SEC-125")["ansible.builtin.package"]["name"] == "aide"
    init = _task("SEC-127")
    assert init["args"]["creates"] == "{{ _baseline_security_aide_db }}"
    init_shell = init["ansible.builtin.shell"]
    assert "aide --init" in init_shell and '-c "$config"' in init_shell
    assert 'tmp_db="${db}.tmp"' in init_shell and 'mv -f "$tmp_db" "$db"' in init_shell
    from jinja2 import Environment

    env = Environment()
    deb = env.from_string(str(VARS["_baseline_security_aide_db"])).render(ansible_facts={"os_family": "Debian"}).strip()
    rpm = env.from_string(str(VARS["_baseline_security_aide_db"])).render(ansible_facts={"os_family": "RedHat"}).strip()
    assert deb == "/var/lib/aide/aide.db"
    assert rpm == "/var/lib/aide/aide.db.gz"
    schedule = _task("SEC-128")["ansible.builtin.copy"]
    assert schedule["dest"] == "/etc/cron.d/baseline-aide"
    assert "_baseline_security_opt_aide_schedule" in schedule["content"]
    cron_lines = [
        line for line in str(schedule["content"]).splitlines()
        if line
        and not line.startswith(("#", "{%"))
        and not line.startswith(("SHELL=", "PATH="))
    ]
    assert len(cron_lines) == 1
    assert "root /usr/sbin/aide --check -c" in cron_lines[0]
    assert DEFAULTS["baseline_security_aide_enabled"] is True
    assert DEFAULTS["baseline_security_aide_schedule"] in ("daily", "weekly")
    cleanup = next(task for task in TASKS if task.get("ansible.builtin.file", {}).get("path") == "/etc/cron.d/baseline-aide")
    assert cleanup["name"].startswith("[SEC-211]")
    assert cleanup["ansible.builtin.file"]["state"] == "absent"
    assert "_baseline_security_opt_aide_enabled" in str(cleanup["when"])


def test_aide_runs_after_access_security_and_before_compliance() -> None:
    access = APPLY.index("name: access_security")
    integrity = APPLY.index("tasks_from: integrity.yml")
    compliance = APPLY.index("tasks_from: compliance.yml")
    assert access < integrity < compliance


def test_raw_path_warns_about_unsupported_integrity_and_aide() -> None:
    warning = next(task for task in RAW if task["name"].startswith("[SEC-130]"))
    assert "not applied on the raw provisioning path" in warning["ansible.builtin.debug"]["msg"]
    assert "integrity_check=" in warning["ansible.builtin.debug"]["msg"]
    assert "aide=" in warning["ansible.builtin.debug"]["msg"]
    assert " or " in warning["when"]
    assert "_baseline_security_opt_integrity_check_enabled" in warning["when"]
    assert "_baseline_security_opt_aide_enabled" in warning["when"]


def test_raw_auditd_missing_package_required_fails_optional_warns() -> None:
    raw_tasks = list(_walk(RAW))
    warning = next(task for task in raw_tasks if task.get("name", "").startswith("[SEC-205]"))
    assert "_baseline_security_opt_auditd_required" in str(warning["failed_when"])
    assert "ansible_check_mode" in str(warning["failed_when"])
    assert "_baseline_security_opt_auditd_required" not in str(warning["when"])
    install = next(task for task in raw_tasks if task.get("name", "").startswith("[SEC-208]"))
    assert "_baseline_security_opt_auditd_required" in str(install["when"])
    assert "raw_yum_cmd" in str(install["ansible.builtin.raw"])
