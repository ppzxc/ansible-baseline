"""자동화 SSH 호스트 키 검증 정책과 접근 제어 롤 계약.

ACC-010 정책 검증 태스크.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible_collections.ppzxc.baseline.plugins.module_utils.access import host_key_args
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "access_security"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
TASKS = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
PLAYBOOK = (ROOT / "playbooks" / "baseline.yml").read_text(encoding="utf-8")


def test_default_policy_is_strict_known_hosts() -> None:
    result = host_key_args()
    assert result["args"] == "-o StrictHostKeyChecking=yes"
    assert result["unverified"] is False
    assert result["write_known_hosts"] is False


def test_known_hosts_content_uses_a_temporary_file() -> None:
    result = host_key_args("known_hosts", known_hosts="host-a ssh-ed25519 AAAA", known_hosts_path="/tmp/kh")
    assert result["args"].endswith("-o UserKnownHostsFile=/tmp/kh")
    assert result["write_known_hosts"] is True
    assert result["unverified"] is False


def test_ssh_ca_requires_a_cert_authority_line() -> None:
    with pytest.raises(SelectError, match="cert-authority"):
        host_key_args("ssh_ca", known_hosts="host-a ssh-ed25519 AAAA", known_hosts_path="/tmp/kh")
    result = host_key_args(
        "ssh_ca",
        known_hosts="@cert-authority *.example.com ssh-ed25519 AAAA",
        known_hosts_path="/tmp/kh",
    )
    assert result["args"].startswith("-o StrictHostKeyChecking=yes")


def test_bootstrap_unverified_requires_an_explicit_exception() -> None:
    with pytest.raises(SelectError, match="bootstrap_allow_unverified"):
        host_key_args("bootstrap_unverified")
    result = host_key_args("bootstrap_unverified", bootstrap_unverified=True)
    assert result["unverified"] is True
    assert "StrictHostKeyChecking=no" in result["args"]


def test_unknown_policy_fails() -> None:
    with pytest.raises(SelectError, match="known_hosts"):
        host_key_args("anything")


def test_playbook_has_no_default_insecure_host_key_flags() -> None:
    assert "StrictHostKeyChecking=no" not in PLAYBOOK
    assert "UserKnownHostsFile=/dev/null" not in PLAYBOOK
    assert "host_key_args" in PLAYBOOK
    assert "baseline_resolved_settings" in PLAYBOOK
    assert "baseline_access_security_host_key_verification" in PLAYBOOK
    assert "Write the temporary known_hosts file on the controller" in PLAYBOOK
    assert "baseline_controller_dir" in PLAYBOOK
    assert "baseline-run-" in PLAYBOOK


def test_access_role_validates_the_host_key_policy() -> None:
    task = next(task for task in TASKS if task["name"].startswith("[ACC-010]"))
    conditions = task["ansible.builtin.assert"]["that"]
    assert any("['known_hosts', 'ssh_ca', 'bootstrap_unverified']" in condition for condition in conditions)
    assert any("@cert-authority" in condition for condition in conditions)
    assert any("bootstrap_allow_unverified_host_key" in condition for condition in conditions)


def test_defaults_keep_host_key_policy_explicit_and_no_operational_keys() -> None:
    assert DEFAULTS["baseline_access_security_host_key_verification"] == "known_hosts"
    assert DEFAULTS["baseline_access_security_known_hosts"] == ""
    assert DEFAULTS["baseline_access_security_bootstrap_allow_unverified_host_key"] is False
    assert DEFAULTS["baseline_access_security_ssh_ca_public_key"] == ""


def test_access_policy_documents_ca_ttl_break_glass_and_bootstrap() -> None:
    doc = (ROOT / "docs" / "access-policy.md").read_text(encoding="utf-8")
    for term in ("TTL", "break-glass", "bootstrap_unverified", "@cert-authority", "CentOS 6"):
        assert term in doc
