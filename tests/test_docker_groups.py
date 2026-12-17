"""Docker 그룹 정책 헬퍼와 핸드오프 문서 계약."""

from __future__ import annotations

from pathlib import Path

from ansible_collections.ppzxc.baseline.plugins.module_utils.docker_groups import (
    account_present,
    audit_group_membership,
    declared_docker_members,
    declared_mgmt_members,
    explicit_docker_access,
    group_members_from_getent,
    group_members_from_line,
    has_effective_docker_access,
    has_mgmt_access,
    prune_plan,
)

ROOT = Path(__file__).resolve().parent.parent

ACCOUNTS = [
    {"name": "admin-explicit", "tier": "admin", "docker": True},
    {"name": "admin-no-flag", "tier": "admin"},
    {"name": "ops-no-flag", "tier": "operator"},
    {"name": "user-explicit", "tier": "user", "docker": True},
    {"name": "user-false", "tier": "user", "docker": False},
    {"name": "admin-false", "tier": "admin", "docker": False},
    {"name": "absent", "tier": "admin", "docker": True, "state": "absent"},
    {"name": "user-plain", "tier": "user"},
]


def test_account_presence_and_explicit_docker_access() -> None:
    assert account_present({"name": "a"}) is True
    assert account_present({"name": "a", "state": "absent"}) is False
    assert account_present({}) is False
    assert explicit_docker_access({"name": "a", "docker": True}) is True
    assert explicit_docker_access({"name": "a", "docker": "true"}) is True
    assert explicit_docker_access({"name": "a", "tier": "admin"}) is False
    assert explicit_docker_access({"name": "a", "docker": True, "state": "absent"}) is False


def test_explicit_only_docker_membership_does_not_use_tier() -> None:
    assert declared_docker_members(ACCOUNTS) == ["admin-explicit", "user-explicit"]
    assert has_effective_docker_access({"name": "admin-no-flag", "tier": "admin"}) is False
    assert has_effective_docker_access({"name": "admin-false", "tier": "admin", "docker": False}) is False
    assert has_effective_docker_access({"name": "user-explicit", "tier": "user", "docker": True}) is True
    assert has_effective_docker_access({"name": "absent", "docker": True, "state": "absent"}) is False


def test_legacy_fallback_is_opt_in_and_keeps_explicit_false() -> None:
    assert declared_docker_members(ACCOUNTS, require_explicit=False) == [
        "admin-explicit",
        "admin-no-flag",
        "ops-no-flag",
        "user-explicit",
    ]
    assert has_effective_docker_access({"name": "admin-false", "tier": "admin", "docker": False}, False) is False
    assert has_effective_docker_access({"name": "ops-no-flag", "tier": "operator"}, False) is True
    assert has_effective_docker_access({"name": "user-plain", "tier": "user"}, False) is False


def test_docker_and_mgmt_groups_are_separate() -> None:
    assert has_mgmt_access({"name": "admin-no-flag", "tier": "admin"}) is True
    assert has_mgmt_access({"name": "ops-no-flag", "tier": "operator"}) is True
    assert has_mgmt_access({"name": "user-explicit", "tier": "user", "docker": True}) is True
    assert has_mgmt_access({"name": "user-plain", "tier": "user"}) is False
    assert has_mgmt_access({"name": "user-false", "tier": "user", "docker": False}) is False
    assert declared_mgmt_members(ACCOUNTS) == [
        "admin-explicit",
        "admin-false",
        "admin-no-flag",
        "ops-no-flag",
        "user-explicit",
    ]


def test_service_account_docker_membership_is_opt_in() -> None:
    assert "dockersvc" not in declared_docker_members(ACCOUNTS)
    assert "dockersvc" in declared_docker_members(ACCOUNTS, svc_in_docker=True)
    assert "dockersvc" not in declared_docker_members(ACCOUNTS, svc_in_docker=False)
    conflict = [{"name": "dockersvc", "docker": True, "tier": "admin"}]
    assert "dockersvc" not in declared_docker_members(conflict, svc_in_docker=False)
    assert "dockersvc" in declared_docker_members(conflict, svc_in_docker=True)


def test_getent_group_parsing_and_missing_groups() -> None:
    getent = {
        "docker": ["docker", "x", "999", "bob,alice"],
        "dockermgmt": ["dockermgmt", "x", "2000", ""],
        "raw": "docker:x:999:carol,alice",
        "members": ["group", "x", "2000", ["dave", "erin"]],
        "short": ["x", "2000", ["dave", "erin"]],
    }
    assert group_members_from_getent(getent, "docker") == ["alice", "bob"]
    assert group_members_from_getent(getent, "dockermgmt") == []
    assert group_members_from_getent(getent, "raw") == ["alice", "carol"]
    assert group_members_from_getent(getent, "members") == ["dave", "erin"]
    assert group_members_from_getent(getent, "short") == ["dave", "erin"]
    assert group_members_from_getent(getent, "missing") == []
    assert group_members_from_getent({}, "docker") == []
    assert group_members_from_getent(None, "docker") == []
    assert group_members_from_line("docker:x:999:zoe,amy") == ["amy", "zoe"]
    assert group_members_from_line("") == []


def test_audit_reports_actual_declared_missing_and_undeclared() -> None:
    getent = {
        "docker": ["x", "999", "stranger,admin-explicit,root"],
        "dockermgmt": ["x", "2000", "admin-explicit,user-explicit,baseline-ops,baseline-admin"],
    }
    audit = audit_group_membership(
        getent,
        [
            {"name": "admin-explicit", "tier": "admin", "docker": True},
            {"name": "user-explicit", "tier": "user", "docker": True},
            {"name": "baseline-ops", "tier": "operator"},
            {"name": "baseline-admin", "tier": "admin"},
        ],
        docker_group="docker",
        mgmt_group="dockermgmt",
    )
    assert audit["require_explicit_docker_access"] is True
    assert audit["docker"] == {
        "group": "docker",
        "actual": ["admin-explicit", "root", "stranger"],
        "declared": ["admin-explicit", "user-explicit"],
        "missing": ["user-explicit"],
        "undeclared": ["root", "stranger"],
    }
    assert audit["dockermgmt"]["missing"] == []
    assert audit["dockermgmt"]["undeclared"] == []
    assert audit["dockermgmt"]["declared"] == ["admin-explicit", "baseline-admin", "baseline-ops", "user-explicit"]


def test_prune_plan_is_report_only_by_default_and_protects_root() -> None:
    audit = audit_group_membership(
        {"docker": ["x", "999", "root,stranger,admin-explicit"]},
        [{"name": "admin-explicit", "tier": "admin", "docker": True}],
    )
    assert audit["docker"]["undeclared"] == ["root", "stranger"]
    assert prune_plan(audit) == []
    assert prune_plan(audit, enabled=False) == []
    assert prune_plan(audit, enabled=True) == ["stranger"]
    assert prune_plan(audit, enabled=True, protected=("root", "stranger")) == []
    assert prune_plan({}, enabled=True) == []


def test_handoff_documents_group_policy_audit_paths_and_image_trust() -> None:
    """이미지 서명·스캔·레지스트리 신뢰와 감사 경로 확장은 docs/docker-handoff.md에 있다."""
    doc = (ROOT / "docs" / "docker-handoff.md").read_text(encoding="utf-8")
    for needle in (
        "baseline_docker_engine_require_explicit_docker_access",
        "dockermgmt",
        "dockersvc",
        "baseline_docker_engine_dockersvc_in_docker_group",
        "baseline_docker_engine_prune_undeclared_docker_members",
        "baseline_docker_engine_socket_mode",
        "baseline_docker_engine_rootless",
        "baseline_docker_engine_package_version",
        "9DC858229FC7DD38854AE2D88D81803C0EBFCD88",
        "baseline_security_audit_container_config_paths",
        "/etc/docker/",
        "/var/lib/docker/",
        "/run/docker.sock",
        "/etc/containerd/config.toml",
        "AUDIT-005",
        "cosign",
        "Trivy",
        "baseline_raw_path",
    ):
        assert needle in doc, needle


def test_default_container_audit_key_contract_is_not_modified_by_docker_role() -> None:
    watch_table = (ROOT / "docs" / "spec" / "audit-watch-keys.md").read_text(encoding="utf-8")
    assert "| [AUDIT-005] | `container_config` |" in watch_table
    assert "baseline_security_audit_container_config_paths" in watch_table
    docker_defaults = (ROOT / "roles" / "docker_engine" / "defaults" / "main.yml").read_text(encoding="utf-8")
    assert "baseline_security_audit_container_config_paths" not in docker_defaults
