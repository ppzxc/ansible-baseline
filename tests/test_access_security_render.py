"""access_security 롤: principals와 Boundary 메타데이터 golden, CA 줄 생성 조건, 가짜 OpenBao 입력."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "access_security"
GOLDEN = Path(__file__).resolve().parent / "golden" / "access_security"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
TASKS = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))

# 픽스처 공개키. 실제 CA 키가 아니다.
CA_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleCaKey openbao-ssh-ca"


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True, trim_blocks=True)
    env.filters["to_json"] = json.dumps
    return env


def _render(template: str, **ctx: object) -> str:
    base = {"inventory_hostname": "host-a", "ansible_facts": {"default_ipv4": {"address": "192.0.2.10"}}}
    for key in DEFAULTS:
        if key != "baseline_access_security_boundary_target_port":
            base[key] = DEFAULTS[key]
    base["baseline_access_security_boundary_target_port"] = 22
    return _env().get_template(template).render(**{**base, **ctx})


def test_principals_default_to_the_allowed_list() -> None:
    text = _render("auth-principals.j2", _baseline_access_security_principals=DEFAULTS["baseline_access_security_allowed_principals"])
    assert text == (GOLDEN / "principals-default.golden").read_text(encoding="utf-8")


def test_principals_follow_the_account_override() -> None:
    text = _render("auth-principals.j2", _baseline_access_security_principals=["admin", "ops"])
    assert text == (GOLDEN / "principals-override.golden").read_text(encoding="utf-8")


def test_boundary_metadata_matches_golden_and_is_json() -> None:
    tags = ["datacenter=dc-a", "env=test"]
    text = _render(
        "boundary-node-metadata.json.j2",
        baseline_access_security_boundary_worker_tags=tags,
        _baseline_access_security_provisioned_at="2026-01-02 03:04:05",
    )
    assert text == (GOLDEN / "boundary-metadata.golden").read_text(encoding="utf-8")
    assert json.loads(text)["tags"] == tags


def test_boundary_worker_tags_default_to_empty_and_render_an_empty_list() -> None:
    assert DEFAULTS["baseline_access_security_boundary_worker_tags"] == []
    text = _render("boundary-node-metadata.json.j2", _baseline_access_security_provisioned_at="t")
    assert json.loads(text)["tags"] == []


def test_boundary_metadata_falls_back_to_ansible_host_without_a_default_route() -> None:
    text = _render(
        "boundary-node-metadata.json.j2",
        ansible_facts={},
        ansible_host="198.51.100.5",
        _baseline_access_security_provisioned_at="t",
    )
    assert json.loads(text)["ip"] == "198.51.100.5"


def _resolve_aliases(ctx: dict[str, object]) -> dict[str, object]:
    out = dict(ctx)
    resolved = out.get("_baseline_access_security_options") or out.get("baseline_resolved_settings") or {}
    for alias, definition in VARS.items():
        if not isinstance(alias, str) or not alias.startswith("_baseline_access_security_opt_"):
            continue
        match = re.search(r"\.get\('([^']+)'", str(definition))
        if not match:
            continue
        key = match.group(1)
        if key in resolved:
            out[alias] = resolved[key]
        elif key in out:
            out[alias] = out[key]
    return out


def _derived(name: str, facts: dict, **overrides: object) -> bool:
    ctx = {**DEFAULTS, **overrides, "ansible_facts": facts}
    ctx["baseline_access_security_boundary_target_port"] = 22
    ctx = _resolve_aliases(ctx)
    env = Environment()
    env.filters["bool"] = bool
    for derived in ("_baseline_access_security_legacy_ssh", "_baseline_access_security_ca_active"):
        ctx[derived] = env.compile_expression(VARS[derived].strip().removeprefix("{{").removesuffix("}}"))(**ctx)
    return ctx[name]


ROCKY9 = {"distribution": "Rocky", "distribution_major_version": "9"}
CENTOS7 = {"distribution": "CentOS", "distribution_major_version": "7"}
CENTOS6 = {"distribution": "CentOS", "distribution_major_version": "6"}


@pytest.mark.parametrize(
    ("facts", "key", "active"),
    [
        (ROCKY9, CA_KEY, True),
        (CENTOS7, CA_KEY, True),
        (CENTOS6, CA_KEY, False),
        (ROCKY9, "", False),
    ],
    ids=["rocky9", "centos7", "centos6-no-ca-line", "no-key"],
)
def test_the_ca_trust_is_active_only_for_a_key_on_a_modern_openssh(facts: dict, key: str, active: bool) -> None:
    assert _derived("_baseline_access_security_ca_active", facts, baseline_access_security_ssh_ca_public_key=key) is active


def test_the_master_switch_turns_the_ca_trust_off() -> None:
    assert not _derived(
        "_baseline_access_security_ca_active",
        ROCKY9,
        baseline_access_security_ssh_ca_public_key=CA_KEY,
        baseline_access_security_enabled=False,
    )


def _walk(tasks: list[dict]):
    for task in tasks:
        yield task
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key, []))


def test_every_ca_task_is_gated_on_the_derived_switch() -> None:
    ca_tasks = [t for t in _walk(TASKS) if t["name"].startswith(("[ACC-003]", "[ACC-004]", "[ACC-005]", "[ACC-006]", "[ACC-007]"))]
    assert len(ca_tasks) == 5
    for task in ca_tasks:
        when = task["when"] if isinstance(task["when"], list) else [task["when"]]
        assert "_baseline_access_security_ca_active | bool" in when, task["name"]


def test_the_ca_key_file_content_is_the_key_with_a_newline() -> None:
    task = next(t for t in TASKS if t["name"].startswith("[ACC-004]"))
    ctx = _resolve_aliases({"baseline_access_security_ssh_ca_public_key": CA_KEY})
    content = Environment(keep_trailing_newline=True).from_string(task["ansible.builtin.copy"]["content"]).render(**ctx)
    assert content == CA_KEY + "\n"


def test_the_ca_lines_go_before_the_source_restriction_block() -> None:
    """TrustedUserCAKeys는 Match 블록 안에서 쓸 수 없다."""
    task = next(t for t in TASKS if t["name"].startswith("[ACC-007]"))
    assert task["ansible.builtin.lineinfile"]["insertbefore"] == "^# BEGIN ANSIBLE MANAGED sshd source restriction"


def test_defaults_carry_no_key_and_no_account_names() -> None:
    assert DEFAULTS["baseline_access_security_ssh_ca_public_key"] == ""
    assert DEFAULTS["baseline_access_security_allowed_principals"] == ["admin"]


def test_access_derived_settings_prefer_resolved_options() -> None:
    from jinja2 import Environment as JinjaEnvironment

    env = JinjaEnvironment()
    env.filters["bool"] = bool
    ctx = {
        **DEFAULTS,
        "baseline_access_security_enabled": True,
        "baseline_access_security_ssh_ca_enabled": True,
        "baseline_access_security_ssh_ca_public_key": CA_KEY,
        "baseline_resolved_settings": {"baseline_access_security_enabled": False},
        "ansible_facts": ROCKY9,
    }
    expression = VARS["_baseline_access_security_ca_active"].strip().removeprefix("{{").removesuffix("}}")
    assert env.compile_expression(expression)(**_resolve_aliases(ctx)) is False
    alias_expr = str(VARS["_baseline_access_security_opt_ssh_ca_public_key"]).strip().removeprefix("{{").removesuffix("}}")
    alias_value = env.compile_expression(alias_expr)(
        _baseline_access_security_options={"baseline_access_security_ssh_ca_public_key": "resolved-key"},
        baseline_access_security_ssh_ca_public_key=CA_KEY,
    )
    assert alias_value == "resolved-key"
    task = next(t for t in TASKS if t["name"].startswith("[ACC-004]"))
    content = env.from_string(task["ansible.builtin.copy"]["content"]).render(_baseline_access_security_opt_ssh_ca_public_key=alias_value)
    assert content.strip() == "resolved-key"
