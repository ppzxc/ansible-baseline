"""기본 OS 렌더링 golden과 노드 환경 필터, 지울 계정 해석."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from ansible_collections.ppzxc.baseline.plugins.module_utils.common import node_role_from_groups, parse_removed_users
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "roles" / "common" / "templates"
GOLDEN = Path(__file__).resolve().parent / "golden" / "common"
DEFAULTS = {
    "baseline_common_ntp_pools": ["pool.example.com"],
    "baseline_common_ntp_servers": ["time-a.example.com", "time-b.example.com"],
    "baseline_common_aliases": [{"name": "dpa", "cmd": "docker ps -a"}],
    "baseline_common_accounts": [{"name": "admin-a", "tier": "admin"}, {"name": "user-a", "tier": "user"}],
    "baseline_common_node": {"primary_ipv4": "192.0.2.10", "interface": "eth0", "gateway": "192.0.2.1"},
    "baseline_common_custom_environment": {"FOO": "bar"},
    "inventory_hostname": "host-a.dc.example.com",
    "group_names": ["provision_allowed", "servers"],
    "ansible_facts": {},
}


def _render(template: str, **ctx: object) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), keep_trailing_newline=True, trim_blocks=True)
    env.filters["ppzxc.baseline.node_role_from_groups"] = node_role_from_groups
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes", "on")
    return env.get_template(template).render(**{**DEFAULTS, **ctx})


@pytest.mark.parametrize(
    ("name", "template", "ctx"),
    [
        ("chrony.conf", "chrony.conf.j2", {}),
        ("aliases.sh", "aliases.sh.j2", {}),
        ("node-env.sh", "node-env.j2", {"baseline_common_export": "export "}),
        ("environment", "node-env.j2", {"baseline_common_export": ""}),
    ],
)
def test_render_matches_golden(name: str, template: str, ctx: dict) -> None:
    assert _render(template, **ctx) == (GOLDEN / f"{name}.golden").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        (["host_agents_backup_only", "servers"], "servers"),
        (["host_audit_excluded", "host_agents_excluded", "servers"], "servers"),
        (["all", "loadbalancers"], "loadbalancers"),
        (["baseline_targets", "servers"], "servers"),
        (["baseline_targets"], "server"),
        (["firewall_unmanaged", "servers"], "servers"),
        (["agents_only", "provision_excluded", "servers", "setup_partial"], "servers"),
        (["host_agents_excluded"], "server"),
        ([], "server"),
        (None, "server"),
    ],
)
def test_node_role_skips_selection_groups(groups: list[str] | None, expected: str) -> None:
    assert node_role_from_groups(groups) == expected


def test_explicit_node_role_wins() -> None:
    out = _render("node-env.j2", baseline_common_export="", baseline_common_node={"role": "db"})
    assert 'NODE_ROLE="db"' in out


def test_templates_prefer_resolved_gate_settings_over_direct_variables() -> None:
    out = _render(
        "chrony.conf.j2",
        baseline_common_ntp_pools=["direct-pool.example.com"],
        baseline_common_ntp_servers=["direct-server.example.com"],
        baseline_common_ntp_nts_enabled=False,
        baseline_resolved_settings={
            "baseline_common_ntp_pools": ["resolved-pool.example.com"],
            "baseline_common_ntp_servers": ["resolved-server.example.com"],
            "baseline_common_ntp_nts_enabled": True,
        },
    )
    assert "pool resolved-pool.example.com iburst nts" in out
    assert "server resolved-server.example.com iburst nts" in out
    assert "direct-" not in out


def test_node_environment_has_no_otlp_endpoint() -> None:
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" not in _render("node-env.j2", baseline_common_export="export ")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, []),
        ("", []),
        ("  ", []),
        ([], []),
        ([""], []),
        ("legacy1, legacy2", ["legacy1", "legacy2"]),
        ("legacy1 legacy2", ["legacy1", "legacy2"]),
        (["legacy1", "legacy1"], ["legacy1"]),
    ],
)
def test_removed_users_parse(value: object, expected: list[str]) -> None:
    assert parse_removed_users(value) == expected


@pytest.mark.parametrize("value", [{"legacy": 1}, 3, "bad name!", ["Upper"], "root", ["root"], "a;b"])
def test_removed_users_reject(value: object) -> None:
    with pytest.raises(SelectError):
        parse_removed_users(value)


def test_removed_users_never_delete_a_managed_account() -> None:
    with pytest.raises(SelectError):
        parse_removed_users("admin-a", protected=["admin-a"])


def test_golden_files_carry_no_trailing_secrets() -> None:
    text = "".join(path.read_text(encoding="utf-8") for path in GOLDEN.iterdir())
    assert not re.search(r"password|secret|token", text, re.IGNORECASE)
