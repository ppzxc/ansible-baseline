"""표준 준수 감사 태스크는 호스트를 바꾸지 않고, 예외와 도구 부재를 드러낸다.

SEC-110 예외 검증, SEC-111 도구 탐색, SEC-112 도구 부재 실패, SEC-113 읽기 전용 OSCAP,
SEC-114 결과 요약, SEC-115 컨트롤러 증적, SEC-116 요약 출력.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
TASKS = yaml.safe_load((ROOT / "roles" / "security" / "tasks" / "compliance.yml").read_text(encoding="utf-8"))
CHANGE_MODULES = {
    "ansible.builtin.copy",
    "ansible.builtin.template",
    "ansible.builtin.file",
    "ansible.builtin.lineinfile",
    "ansible.builtin.service",
    "ansible.builtin.systemd",
    "ansible.builtin.package",
    "ansible.builtin.apt",
    "ansible.builtin.dnf",
}


def _task(spec_id: str) -> dict[str, Any]:
    found = [task for task in TASKS if f"[{spec_id}]" in task.get("name", "")]
    assert found, spec_id
    return found[0]


def test_compliance_audit_never_changes_host_configuration() -> None:
    for task in TASKS:
        for module in CHANGE_MODULES & set(task):
            if module in ("ansible.builtin.copy", "ansible.builtin.file"):
                assert task.get("delegate_to") == "localhost", task["name"]
            else:
                raise AssertionError(f"{task['name']} uses {module}")


def test_compliance_audit_runs_read_only_commands_and_reports_missing_tool() -> None:
    probe = _task("SEC-111")
    assert probe["changed_when"] is False
    assert probe.get("check_mode") is False
    scan = _task("SEC-113")
    assert scan["changed_when"] is False
    assert scan.get("check_mode") is False
    assert "[0, 2]" in str(scan["failed_when"])
    missing = _task("SEC-112")
    assert "ansible.builtin.fail" in missing
    assert "DATASTREAM=" in missing["when"][1]


def test_compliance_evidence_is_written_on_the_controller() -> None:
    evidence = _task("SEC-115")
    assert evidence["delegate_to"] == "localhost"
    assert evidence.get("become") is False
    directory = next(task for task in TASKS if task.get("name", "").startswith("[SEC-210]"))
    assert directory["delegate_to"] == "localhost"
    assert directory.get("become") is False
    assert directory["ansible.builtin.file"]["state"] == "directory"
    assert TASKS.index(directory) < TASKS.index(evidence)
    summary = _task("SEC-114")
    proof = summary["ansible.builtin.set_fact"]["_baseline_security_compliance_evidence"]
    assert "policy_deviations" in proof
    assert "exceptions" in proof
    shown = _task("SEC-116")
    assert "expired_exceptions" in shown["ansible.builtin.debug"]["msg"]


def test_compliance_profile_maps_cis_level1_to_the_level1_profile() -> None:
    from jinja2 import Environment

    vars_data = yaml.safe_load((ROOT / "roles" / "security" / "vars" / "main.yml").read_text(encoding="utf-8"))
    expression = vars_data["_baseline_security_compliance_profiles"]["cis_server_l1"]
    env = Environment()
    rendered = {}
    for distro in ("RedHat", "Rocky", "Ubuntu", "Debian"):
        ctx = {"ansible_facts": {"distribution": distro}}
        rendered[distro] = env.from_string(expression).render(**ctx).strip()
    assert rendered["RedHat"] == "xccdf_org.ssgproject.content_profile_cis_server_l1"
    assert rendered["Rocky"] == "xccdf_org.ssgproject.content_profile_cis_server_l1"
    assert rendered["Ubuntu"] == "xccdf_org.ssgproject.content_profile_cis_level1_server"
    assert rendered["Debian"] == "xccdf_org.ssgproject.content_profile_cis"
    scan = _task("SEC-113")
    assert "_baseline_security_compliance_profile_id" in str(scan["ansible.builtin.command"]["argv"])


def test_exception_validation_is_always_reported() -> None:
    validate = _task("SEC-110")
    assert "exceptions_errors" in validate["ansible.builtin.assert"]["that"][0]
    preview = (ROOT / "playbooks" / "baseline_preview.yml").read_text(encoding="utf-8")
    assert "Show the host exceptions and approved policy deviations" in preview
    assert "policy-deviations.yml" in preview
    assert "baseline_resolved_settings" in preview
