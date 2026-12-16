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
APPLY = (ROOT / "playbooks" / "baseline_apply.yml").read_text(encoding="utf-8")


def _task(spec_id: str) -> dict[str, Any]:
    found = [task for task in TASKS if f"[{spec_id}]" in task.get("name", "")]
    assert found, spec_id
    return found[0]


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
    for key in ("suid_sgid", "world_writable", "capabilities", "package_integrity"):
        assert key in report
    summary = _task("SEC-129")["ansible.builtin.debug"]["msg"]
    assert "SUID/SGID" in summary and "world-writable" in summary


def test_aide_is_installed_initialized_and_scheduled_idempotently() -> None:
    assert _task("SEC-125")["ansible.builtin.package"]["name"] == "aide"
    init = _task("SEC-127")
    assert init["args"]["creates"] == "/var/lib/aide/aide.db.gz"
    assert "aide --init" in init["ansible.builtin.shell"]
    schedule = _task("SEC-128")["ansible.builtin.copy"]
    assert schedule["dest"] == "/etc/cron.d/baseline-aide"
    assert "baseline_security_aide_schedule" in schedule["content"]
    assert DEFAULTS["baseline_security_aide_enabled"] is True
    assert DEFAULTS["baseline_security_aide_schedule"] in ("daily", "weekly")


def test_aide_runs_after_access_security_and_before_compliance() -> None:
    access = APPLY.index("name: access_security")
    integrity = APPLY.index("tasks_from: integrity.yml")
    compliance = APPLY.index("tasks_from: compliance.yml")
    assert access < integrity < compliance


def test_raw_path_warns_about_unsupported_integrity_and_aide() -> None:
    warning = next(task for task in RAW if task["name"].startswith("[SEC-130]"))
    assert "not applied on the raw provisioning path" in warning["ansible.builtin.debug"]["msg"]
    assert warning["when"] == [
        "baseline_security_integrity_check_enabled | bool",
        "baseline_security_aide_enabled | bool",
    ]
