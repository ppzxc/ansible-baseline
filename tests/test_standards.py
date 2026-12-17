"""표준 잠금표, 통제 매핑, 정책 편차, 예외 등록부와 준수 감사 집계."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import yaml
from ansible_collections.ppzxc.baseline.plugins.module_utils.compliance import (
    expired_exceptions,
    parse_oscap_results,
    valid_control_reference,
    validate_exceptions,
)

ROOT = Path(__file__).resolve().parent.parent
SPEC_DOCS = {
    "common": "common.md",
    "security": "security.md",
    "docker_engine": "docker-engine.md",
    "access_security": "access-security.md",
}
CONTROL_IDS = re.compile(r"^\|\s*\[([A-Z]+-\d{3}(?:-[A-Z]+)?)\]\s*\|", re.MULTILINE)


def _spec_ids() -> set[str]:
    ids: set[str] = set()
    for name in SPEC_DOCS.values():
        ids |= set(CONTROL_IDS.findall((ROOT / "docs" / "spec" / name).read_text(encoding="utf-8")))
    return ids


def test_standards_lock_has_platform_profiles_and_refresh_procedure() -> None:
    lock = yaml.safe_load((ROOT / "docs" / "standards.lock.yml").read_text(encoding="utf-8"))
    assert lock["default_profile"] == "cis_server_l1"
    assert lock["refresh"]["cadence"] and lock["refresh"]["procedure"]
    distributions = {platform["distribution"] for platform in lock["platforms"]}
    assert {"RedHat", "Rocky", "Ubuntu", "Debian"} <= distributions
    for platform in lock["platforms"]:
        assert platform["versions"]
        assert platform["benchmark_version"]
        assert platform["stig_release"]
        assert {"cis_server_l1", "cis_server_l2", "stig"} <= set(platform["profiles"])
        assert all(platform["profiles"].values())
    by_distro = {platform["distribution"]: platform for platform in lock["platforms"]}
    for distro in ("RedHat", "Rocky"):
        profiles = by_distro[distro]["profiles"]
        assert profiles["cis_server_l1"] != profiles["cis_server_l2"]
        assert profiles["cis_server_l1"].endswith("_cis_server_l1")


def test_stig_references_exist_in_the_locked_stig_release() -> None:
    lock = yaml.safe_load((ROOT / "docs" / "standards.lock.yml").read_text(encoding="utf-8"))
    rule_ids = set(lock["stig_rules"]["RHEL-09"]["rule_ids"])
    assert lock["stig_rules"]["RHEL-09"]["release"] == "V2R4"
    for controller in sorted((ROOT / "docs" / "controls").glob("*.yml")):
        data = yaml.safe_load(controller.read_text(encoding="utf-8"))
        for spec_id, refs in data["controls"].items():
            for ref in refs:
                if not ref.startswith("STIG "):
                    continue
                ids = re.findall(r"RHEL-09-\d{6}", ref)
                assert ids, (spec_id, ref)
                for rule_id in ids:
                    assert rule_id in rule_ids, (spec_id, rule_id)


def test_every_spec_id_has_a_standard_control_mapping_and_no_unknown_reference() -> None:
    mapped: set[str] = set()
    for controller in sorted((ROOT / "docs" / "controls").glob("*.yml")):
        data = yaml.safe_load(controller.read_text(encoding="utf-8"))
        assert data["controls"], controller.name
        for spec_id, refs in data["controls"].items():
            assert isinstance(refs, list) and refs, spec_id
            assert all(valid_control_reference(ref) for ref in refs), (spec_id, refs)
            mapped.add(spec_id)
    assert mapped == _spec_ids()


def test_policy_deviations_record_the_selinux_permissive_default() -> None:
    data = yaml.safe_load((ROOT / "docs" / "policy-deviations.yml").read_text(encoding="utf-8"))
    deviations = data["policy_deviations"]
    selinux = [item for item in deviations if item["option"] == "baseline_security_selinux_mode"]
    assert len(selinux) == 1
    assert selinux[0]["approved_value"] == "permissive"
    assert selinux[0]["standard_control"] and selinux[0]["owner"] and selinux[0]["expires"]


def test_exception_registry_validation_detects_missing_fields_and_expiry() -> None:
    today = date(2026, 12, 16)
    ok = [{"control": "CIS 5.2.1", "reason": "legacy", "owner": "ops", "expires": "2027-01-31"}]
    assert validate_exceptions(ok, today) == []
    bad = [{"control": "CIS 5.2.1", "reason": "", "expires": "2026-12-01"}]
    errors = validate_exceptions(bad, today)
    assert any("필수 필드" in item for item in errors)
    assert len(expired_exceptions(ok + bad, today)) == 1


def test_exception_registry_rejects_null_fields_and_invalid_expiry() -> None:
    today = date(2026, 12, 16)
    for entry in (
        {"control": "CIS 5.2.1", "reason": "legacy", "owner": "ops", "expires": None},
        {"control": "CIS 5.2.1", "reason": "legacy", "owner": "ops", "expires": False},
        {"control": "CIS 5.2.1", "reason": "legacy", "owner": "ops", "expires": 0},
        {"control": "CIS 5.2.1", "reason": "legacy", "owner": "ops", "expires": "not-a-date"},
        {"control": None, "reason": "legacy", "owner": "ops", "expires": "2027-01-31"},
        {"control": "CIS 5.2.1", "reason": None, "owner": "ops", "expires": "2027-01-31"},
        {"control": "CIS 5.2.1", "reason": "legacy", "owner": None, "expires": "2027-01-31"},
    ):
        assert validate_exceptions([entry], today), entry


def test_parse_oscap_results_computes_pass_rate() -> None:
    output = """
Title  Check enabled
Result pass rule_1001
Result fail rule_1002
Result pass rule_1003
Result notapplicable rule_1004
"""
    parsed = parse_oscap_results(output)
    assert parsed["total"] == 4
    assert parsed["passed"] == 2
    assert parsed["failed"] == 1
    assert parsed["other"] == 1
    assert parsed["pass_percentage"] == 50.0


def test_parse_oscap_results_supports_rule_and_result_on_separate_lines() -> None:
    output = """
Title   Ensure SELinux is not disabled
Rule    xccdf_org.ssgproject.content_rule_selinux_state
Result  pass

Title   Ensure root login is disabled
Rule    xccdf_org.ssgproject.content_rule_sshd_disable_root_login
Result  fail

Title   Some other rule
Rule    xccdf_org.ssgproject.content_rule_other
Result  notapplicable
"""
    parsed = parse_oscap_results(output)
    assert parsed["total"] == 3
    assert parsed["passed"] == 1
    assert parsed["failed"] == 1
    assert parsed["other"] == 1
    assert parsed["results"]["xccdf_org.ssgproject.content_rule_selinux_state"] == "pass"
