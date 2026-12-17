"""S05b/S07-S12 보안 하드닝 계약: sudo, SSH, 방화벽 reconcile, fail2ban, MAC, 로깅, auditd.

새 Spec ID: SEC-140..146, SEC-150..158, SEC-160..166, SEC-170..176,
SEC-180..187, SEC-190..198, SEC-200..208.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader
from ansible_collections.ppzxc.baseline.plugins.module_utils.security_firewall import (
    desired_firewall_state,
    firewalld_stale_rules,
    merge_firewalld_zones,
    parse_firewalld_zone_dump,
    parse_firewalld_zone_xml,
    parse_ufw_added,
    ufw_stale_rules,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.security_hardening import (
    audit_kernel_enabled,
    audit_lock_drift,
    audit_probe_rules,
    sshd_apply_directives,
    sshd_effective_drift,
    sshd_expected_from_directives,
    sshd_match_auth_conflicts,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings_security import OPTIONS

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "security"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
MAIN = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
AUDIT = yaml.safe_load((ROLE / "tasks" / "audit.yml").read_text(encoding="utf-8"))
RAW = yaml.safe_load((ROLE / "tasks" / "raw.yml").read_text(encoding="utf-8"))
HANDLERS = yaml.safe_load((ROLE / "handlers" / "main.yml").read_text(encoding="utf-8"))


def _walk(tasks: list[dict]):
    for task in tasks or []:
        yield task
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key, []))


ALL_TASKS = list(_walk(MAIN)) + list(_walk(AUDIT)) + list(_walk(RAW))


def _task(spec_id: str) -> dict[str, Any]:
    for task in ALL_TASKS:
        if str(task.get("name", "")).startswith(f"[{spec_id}]"):
            return task
    raise AssertionError(f"task not found: {spec_id}")


def _render(template: str, **ctx: object) -> str:
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True, trim_blocks=True)
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes", "on")
    return env.get_template(template).render(**ctx)


def _resolve_aliases(ctx: dict[str, Any]) -> dict[str, Any]:
    """역할 vars/main.yml의 _baseline_security_opt_* 별칭을 테스트 컨텍스트에서 같은 규칙으로 채운다."""
    out = dict(ctx)
    resolved = out.get("baseline_resolved_settings") or {}
    for alias, definition in VARS.items():
        if not isinstance(alias, str) or not alias.startswith("_baseline_security_opt_"):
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


# --- S05b sudo ---------------------------------------------------------------


SUDO_CTX = {
    "baseline_security_sudo_require_password": True,
    "baseline_security_sudo_use_pty": True,
    "baseline_security_sudo_passwd_tries": 3,
    "baseline_security_sudo_timestamp_timeout": 15,
    "baseline_security_sudo_log_file": "/var/log/sudo.log",
    "baseline_security_sudo_log_input": False,
    "baseline_security_sudo_log_output": False,
}


def test_sudo_defaults_require_password_and_only_explicit_nopasswd_accounts() -> None:
    assert DEFAULTS["baseline_security_sudo_require_password"] is True
    assert DEFAULTS["baseline_security_sudo_nopasswd_accounts"] == []
    assert DEFAULTS["baseline_security_sudo_use_pty"] is True
    assert DEFAULTS["baseline_security_sudo_passwd_tries"] == 3
    assert DEFAULTS["baseline_security_sudo_restrict_su"] is True
    assert DEFAULTS["baseline_security_sudo_log_file"] == "/var/log/sudo.log"


def test_sudoers_policy_renders_hardening_defaults_and_optional_logging() -> None:
    text = _render("sudoers-policy.j2", **SUDO_CTX)
    for expected in (
        "Defaults use_pty",
        "Defaults passwd_tries=3",
        "Defaults env_reset",
        "Defaults secure_path=",
        "Defaults timestamp_timeout=15",
        'Defaults logfile="/var/log/sudo.log"',
    ):
        assert expected in text
    assert "log_input" not in text and "log_output" not in text
    logged = _render(
        "sudoers-policy.j2",
        **{**SUDO_CTX, "baseline_security_sudo_log_input": True, "baseline_security_sudo_log_output": True},
    )
    assert "Defaults log_input" in logged and "Defaults log_output" in logged
    string_false = _render(
        "sudoers-policy.j2",
        **{
            **SUDO_CTX,
            "baseline_security_sudo_use_pty": "false",
            "baseline_security_sudo_log_input": "false",
            "baseline_security_sudo_log_output": "false",
        },
    )
    assert "use_pty" not in string_false.split("\n", 2)[-1] or "Defaults use_pty" not in string_false
    assert "Defaults log_input" not in string_false and "Defaults log_output" not in string_false
    string_true = _render(
        "sudoers-policy.j2",
        **{
            **SUDO_CTX,
            "baseline_security_sudo_use_pty": "true",
            "baseline_security_sudo_log_input": "true",
            "baseline_security_sudo_log_output": "true",
        },
    )
    assert "Defaults use_pty" in string_true
    assert "Defaults log_input" in string_true and "Defaults log_output" in string_true


def test_sudo_tasks_validate_visudo_permissions_and_su_restriction() -> None:
    policy = _task("SEC-014")["ansible.builtin.template"]
    assert policy["src"] == "sudoers-policy.j2"
    assert policy["mode"] == "0440"
    assert policy["validate"] == "visudo -cf %s"
    assert _task("SEC-140")["ansible.builtin.assert"]
    assert _task("SEC-142")["ansible.builtin.file"]["mode"] == "0440"
    assert _task("SEC-143")["ansible.builtin.file"]["mode"] == "0440"
    su = _task("SEC-145")["ansible.builtin.lineinfile"]
    assert su["path"] == "/etc/pam.d/su"
    assert "pam_wheel.so use_uid group=" in su["line"]
    assert _task("SEC-146")["when"]
    assert "baseline_security_sudo_restrict_su" in str(_task("SEC-144")) or _task("SEC-144")["ansible.builtin.stat"]
    raw_sudo = _task("SEC-027")
    assert "sudoers-policy.j2" in str(raw_sudo["vars"])
    assert "visudo -cf %s" in raw_sudo["ansible.builtin.raw"]


# --- S07 SSH -----------------------------------------------------------------


def _ssh_directives(**overrides: Any) -> list[dict[str, str]]:
    defaults = {**DEFAULTS, "baseline_security_ssh_port": 22, **overrides}
    env = Environment()
    ctx = dict(defaults)
    ctx["ansible_facts"] = {"os_family": "RedHat"}
    ctx.setdefault("baseline_common_banner_enabled", True)
    ctx = _resolve_aliases(ctx)
    base = []
    for item in VARS["_baseline_security_ssh_base_directives"]:
        rendered = {}
        for key, value in item.items():
            rendered[key] = env.from_string(value).render(**ctx).strip() if isinstance(value, str) else value
        base.append(rendered)
    ctx["_baseline_security_ssh_base_directives"] = base
    expression = VARS["_baseline_security_ssh_directives"]
    return ast.literal_eval(env.from_string(expression).render(**ctx))


def test_ssh_defaults_are_hardened_and_password_authentication_defaults_to_no() -> None:
    assert DEFAULTS["baseline_security_ssh_password_authentication"] == "no"
    directives = {item["line"].split()[0]: item["line"] for item in _ssh_directives()}
    assert directives["PasswordAuthentication"] == "PasswordAuthentication no"
    assert directives["PermitEmptyPasswords"] == "PermitEmptyPasswords no"
    assert directives["KbdInteractiveAuthentication"] == "KbdInteractiveAuthentication no"
    assert directives["UsePAM"] == "UsePAM yes"
    assert directives["X11Forwarding"] == "X11Forwarding no"
    assert directives["AllowAgentForwarding"] == "AllowAgentForwarding no"
    assert directives["AllowTcpForwarding"] == "AllowTcpForwarding no"
    assert directives["PermitTunnel"] == "PermitTunnel no"
    assert directives["GatewayPorts"] == "GatewayPorts no"
    assert directives["PermitUserEnvironment"] == "PermitUserEnvironment no"
    assert directives["LoginGraceTime"] == "LoginGraceTime 60"
    assert directives["MaxStartups"] == "MaxStartups 10:30:60"
    assert directives["MaxSessions"] == "MaxSessions 10"
    assert directives["LogLevel"] == "LogLevel VERBOSE"
    assert directives["Banner"] == "Banner /etc/issue.net"
    assert directives["IgnoreRhosts"] == "IgnoreRhosts no"
    assert directives["HostbasedAuthentication"] == "HostbasedAuthentication no"
    assert "AllowGroups" not in directives


def test_ssh_optional_algorithms_allow_groups_and_banner_toggle_render() -> None:
    assert _ssh_directives(baseline_security_ssh_ciphers="aes256-gcm@openssh.com")[-1]["line"].startswith("Ciphers ")
    ctx = {
        **DEFAULTS,
        "baseline_security_ssh_port": 22,
        "ansible_facts": {"os_family": "RedHat"},
        "baseline_common_banner_enabled": False,
    }
    env = Environment()
    ctx["baseline_security_ssh_allow_groups"] = ["admins", "wheel"]
    ctx = _resolve_aliases(ctx)
    base = []
    for item in VARS["_baseline_security_ssh_base_directives"]:
        base.append({k: env.from_string(v).render(**ctx).strip() if isinstance(v, str) else v for k, v in item.items()})
    ctx["_baseline_security_ssh_base_directives"] = base
    directives = {item["line"].split()[0]: item["line"] for item in ast.literal_eval(
        env.from_string(VARS["_baseline_security_ssh_directives"]).render(**ctx)
    )}
    assert directives["Banner"] == "Banner none"
    assert directives["AllowGroups"] == "AllowGroups admins wheel"
    banner_off = _ssh_directives(baseline_security_banner_enabled=False)
    assert next(item["line"] for item in banner_off if "Banner" in item["line"]) == "Banner none"


def test_sshd_effective_policy_helper_detects_drift() -> None:
    directives = _ssh_directives()
    expected = sshd_expected_from_directives(directives)
    output = "\n".join(f"{key} {value}" for key, value in expected.items())
    assert sshd_effective_drift(output, directives) == []
    drifted = output.replace("passwordauthentication no", "passwordauthentication yes")
    assert any("passwordauthentication" in item for item in sshd_effective_drift(drifted, directives))


def test_sshd_algorithm_expressions_and_repeated_allowgroups_compare_semantically() -> None:
    directives = [
        {"regexp": "^#?Ciphers", "line": "Ciphers -aes128-cbc"},
        {"regexp": "^#?MACs", "line": "MACs +hmac-sha2-512-etm@openssh.com"},
        {"regexp": "^#?KexAlgorithms", "line": "KexAlgorithms ^curve25519-sha256"},
        {"regexp": "^#?HostKeyAlgorithms", "line": "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512"},
        {"regexp": "^#?PubkeyAcceptedAlgorithms", "line": "PubkeyAcceptedAlgorithms -ssh-dss"},
        {"regexp": "^#?AllowGroups", "line": "AllowGroups ops deploy"},
    ]
    output = "\n".join(
        [
            "ciphers aes256-ctr,aes192-ctr",
            "macs hmac-sha2-256,hmac-sha2-512-etm@openssh.com",
            "kexalgorithms curve25519-sha256,diffie-hellman-group14-sha256",
            "hostkeyalgorithms ssh-ed25519,rsa-sha2-512",
            "pubkeyacceptedalgorithms ssh-ed25519",
            "allowgroups deploy",
            "allowgroups ops",
            "__BASELINE_SSHD_DEFAULTS__",
            "ciphers aes256-ctr,aes128-cbc,aes192-ctr",
            "macs hmac-sha2-256",
            "kexalgorithms diffie-hellman-group14-sha256,curve25519-sha256",
            "pubkeyacceptedalgorithms ssh-ed25519,ssh-dss",
        ]
    )
    assert sshd_effective_drift(output, directives) == []
    incomplete = (
        "ciphers aes256-cbc\n__BASELINE_SSHD_DEFAULTS__\nciphers aes256-ctr,aes256-cbc\n"
    )
    assert sshd_effective_drift(incomplete, [{"regexp": "^#?Ciphers", "line": "Ciphers +aes256-cbc"}])
    missing_defaults = "ciphers aes256-cbc\n"
    drift = sshd_effective_drift(missing_defaults, [{"regexp": "^#?Ciphers", "line": "Ciphers +aes256-cbc"}])
    assert drift and "cannot be verified" in drift[0]
    preserved = (
        "ciphers aes192-ctr,aes256-ctr,aes128-ctr\n__BASELINE_SSHD_DEFAULTS__\n"
        "ciphers aes192-ctr,aes256-ctr,aes128-ctr\n"
    )
    assert sshd_effective_drift(
        preserved, [{"regexp": "^#?Ciphers", "line": "Ciphers +aes256-ctr"}]
    ) == []
    assert sshd_effective_drift(output.replace("aes256-ctr,aes192-ctr", "aes256-ctr,aes128-cbc,aes192-ctr"), directives)
    assert sshd_effective_drift(
        output.replace("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"), directives
    )


def test_sshd_match_auth_overrides_are_reported_against_global_policy() -> None:
    probe = "\n".join(
        [
            "passwordauthentication no",
            "permitrootlogin no",
            "pubkeyauthentication yes",
            "__BASELINE_SSHD_CONFIG_FILES__",
            "__BASELINE_SSHD_FILE__ /etc/ssh/sshd_config",
            "PermitRootLogin no",
            "Match Address 203.0.113.0/24",
            "    PasswordAuthentication yes",
            "    PubkeyAuthentication yes",
            "    DenyUsers *",
            "Match User ops",
            "    PasswordAuthentication no",
        ]
    )
    conflicts = sshd_match_auth_conflicts(probe)
    lowered = [item.lower() for item in conflicts]
    assert any("passwordauthentication yes" in item for item in lowered)
    assert not any("pubkeyauthentication yes" in item for item in lowered)
    assert not any("denyusers" in item for item in lowered)
    assert not any("passwordauthentication no" in item for item in lowered)
    equality = "\n".join(
        [
            "passwordauthentication no",
            "__BASELINE_SSHD_CONFIG_FILES__",
            "__BASELINE_SSHD_FILE__ /etc/ssh/sshd_config",
            "Match User ops",
            " Include /etc/ssh/site.conf",
            "__BASELINE_SSHD_FILE__ /etc/ssh/site.conf",
            "__BASELINE_SSHD_PARENT_MATCH__ Match User ops",
            "PasswordAuthentication=yes",
        ]
    )
    assert any("passwordauthentication yes" in item.lower() for item in sshd_match_auth_conflicts(equality))
    safe = equality.replace("PasswordAuthentication=yes", "PasswordAuthentication=no")
    assert sshd_match_auth_conflicts(safe) == []


def test_sshd_apply_directives_inserts_new_globals_before_match_blocks() -> None:
    current = "Port 22\nMatch Address 203.0.113.0/24\n    DenyUsers *\n"
    result = sshd_apply_directives(
        current,
        [
            {"regexp": "^#?UsePAM", "line": "UsePAM yes"},
            {"regexp": "^#?MaxAuthTries", "line": "MaxAuthTries 3"},
        ],
    )
    assert result.index("UsePAM yes") < result.index("Match Address")
    assert result.index("MaxAuthTries 3") < result.index("Match Address")
    assert result.endswith("DenyUsers *\n")


def test_ssh_tasks_manage_dropins_permissions_crypto_and_effective_validation() -> None:
    find_dropins = _task("SEC-150")["ansible.builtin.find"]
    assert find_dropins["patterns"] == "*.conf"
    assert "contains" in find_dropins and "_baseline_security_sshd_managed_keys" in str(find_dropins["contains"])
    assert "baseline_security_sshd_dropin_files" in str(_task("SEC-001-DROPIN"))
    assert "Match" in _task("SEC-001")["ansible.builtin.lineinfile"]["insertbefore"]
    assert _task("SEC-001")["ansible.builtin.lineinfile"]["firstmatch"] is True
    dropin_edit = _task("SEC-001-DROPIN")["ansible.builtin.replace"]
    assert "_baseline_security_sshd_managed_keys" in str(dropin_edit["regexp"])
    assert dropin_edit["replace"] == ""
    assert "sshd_config" in str(_task("SEC-217"))
    assert "restored" in str(_task("SEC-218"))
    assert _task("SEC-219")["ansible.builtin.file"]["state"] == "absent"
    mode = _task("SEC-151")["ansible.builtin.file"]["mode"]
    assert "_baseline_security_opt_ssh_config_mode" in mode
    assert _task("SEC-153")["ansible.builtin.file"]["mode"] == "0600"
    assert _task("SEC-154")["ansible.builtin.file"]["mode"] == "0644"
    ssh_probe = str(_task("SEC-155")["ansible.builtin.shell"])
    assert "sshd -T" in ssh_probe and "__BASELINE_SSHD_DEFAULTS__" in ssh_probe
    assert "__BASELINE_SSHD_CONFIG_FILES__" in ssh_probe
    assert "security_sshd_effective_drift" in str(_task("SEC-156"))
    assert "security_sshd_match_auth_conflicts" in str(_task("SEC-156"))
    assert "--set" in str(_task("SEC-158")["ansible.builtin.command"]["argv"])
    assert "DEFAULT:NO-SHA1" == DEFAULTS["baseline_security_ssh_crypto_policy"]


# --- S08/S09 firewall and fail2ban ------------------------------------------


FIREWALL_CFG = {
    "interface_zone": "public",
    "source_zone": "work",
    "ssh_port": 22,
    "ssh_allowed_source_ips": ["198.51.100.0/24"],
    "allowed_tcp_ports": ["22", "8080"],
    "allowed_services": ["http"],
    "ingress_rules": [{"port": 53, "proto": "udp", "sources": ["203.0.113.0/24"]}],
    "monitoring_subnets": [],
    "dmz_ports": ["9100/tcp"],
    "internal_subnets": ["192.0.2.0/24"],
    "internal_ports": [],
}


def test_ufw_parser_and_reconcile_prune_only_undeclared_rules() -> None:
    shown = "\n".join(
        [
            "Added user rules (see 'ufw status' for running firewall):",
            "ufw allow 22/tcp",
            "ufw allow 8080/tcp",
            "ufw allow 9999/tcp",
            "ufw allow http",
            "ufw allow telnet",
            "ufw allow from 203.0.113.0/24 to any port 53 proto udp",
            "ufw allow from 192.0.2.0/24 to any port 53 proto udp",
        ]
    )
    parsed = parse_ufw_added(shown)
    assert {"port": "9999", "proto": "tcp"} in parsed
    stale = ufw_stale_rules(shown, FIREWALL_CFG)
    assert {"kind": "port", "port": "9999", "proto": "tcp"} in stale
    assert {"kind": "service", "name": "telnet"} in stale
    assert any(item["kind"] == "ingress" and item["from_ip"] == "192.0.2.0/24" for item in stale)
    assert not any(item.get("port") == "8080" for item in stale)
    assert not any(item.get("name") == "http" for item in stale)


def test_ufw_omitted_protocol_expands_to_tcp_and_udp_and_preserves_original_rule() -> None:
    cfg = {
        **FIREWALL_CFG,
        "ssh_allowed_source_ips": [],
        "allowed_tcp_ports": ["53"],
        "ingress_rules": [{"port": 53, "proto": "tcp", "sources": ["203.0.113.0/24"]}],
        "allowed_outgoing_tcp_ports": ["443", "8443"],
    }
    shown = "\n".join(
        [
            "ufw allow 53/tcp",
            "ufw allow 53",
            "ufw allow from 203.0.113.0/24 to any port 53 proto tcp",
            "ufw allow from 203.0.113.0/24 to any port 53",
            "ufw allow out 443/tcp",
            "ufw allow out to 203.0.113.5 port 8443 proto tcp",
            "ufw allow out 9443/tcp",
            "ufw allow out to any port 9444 proto tcp",
        ]
    )
    parsed = parse_ufw_added(shown)
    assert {"port": "53", "proto": "tcp", "proto_omitted": True} in parsed
    assert {"port": "53", "proto": "udp", "proto_omitted": True} in parsed
    stale = ufw_stale_rules(shown, cfg)
    # 원래 프로토콜 생략 규칙은 proto 없이 한 번만 삭제 대상으로 낸다.
    assert [item for item in stale if item.get("port") == "53" and "from_ip" not in item] == [
        {"kind": "port", "port": "53"}
    ]
    assert [item for item in stale if item.get("from_ip") == "203.0.113.0/24"] == [
        {"kind": "ingress", "port": "53", "from_ip": "203.0.113.0/24"}
    ]
    assert {"kind": "port", "port": "8443", "proto": "tcp", "direction": "out", "to_ip": "203.0.113.5"} in stale
    assert {"kind": "port", "port": "9443", "proto": "tcp", "direction": "out"} in stale
    assert {"kind": "port", "port": "9444", "proto": "tcp", "direction": "out"} in stale
    assert not any(item.get("port") == "443" for item in stale)


def test_ufw_omitted_protocol_is_not_removed_without_declared_specific_rule() -> None:
    cfg = {**FIREWALL_CFG, "ssh_allowed_source_ips": [], "allowed_tcp_ports": ["53"], "ingress_rules": []}
    shown = "ufw allow 53"
    assert ufw_stale_rules(shown, cfg) == []


def test_firewalld_live_reconcile_includes_permanent_only_entries() -> None:
    runtime = {
        "work": parse_firewalld_zone_xml(
            "work",
            """<zone><service name="ssh"/><port port="8080" protocol="tcp"/></zone>""",
        ),
        "public": parse_firewalld_zone_xml("public", """<zone><service name="http"/></zone>"""),
    }
    permanent = parse_firewalld_zone_dump(
        "__BASELINE_ZONEFILE__ /etc/firewalld/zones/work.xml\n"
        """<zone><service name="ssh"/><port port="8080" protocol="tcp"/><port port="9999" protocol="tcp"/></zone>"""
    )
    stale = firewalld_stale_rules(merge_firewalld_zones(runtime, permanent), FIREWALL_CFG)
    assert {"zone": "work", "kind": "port", "value": "9999/tcp"} in stale


def test_firewalld_xml_and_info_reconcile_ports_services_sources_and_rich_rules() -> None:
    xml = """<zone>
  <short>Work</short>
  <service name="http"/>
  <service name="telnet"/>
  <port port="8080" protocol="tcp"/>
  <port port="9999" protocol="tcp"/>
  <source address="198.51.100.0/24"/>
  <source address="192.0.2.0/24"/>
  <rule family="ipv4"><source address="203.0.113.0/24"/><port port="53" protocol="udp"/><accept/></rule>
  <rule family="ipv4"><source address="203.0.113.9/32"/><port port="53" protocol="udp"/><accept/></rule>
</zone>"""
    parsed = parse_firewalld_zone_xml("work", xml)
    assert "8080/tcp" in parsed["ports"] and "9999/tcp" in parsed["ports"]
    dump = "__BASELINE_ZONEFILE__ /etc/firewalld/zones/work.xml\n" + xml
    zones = parse_firewalld_zone_dump(dump)
    stale = firewalld_stale_rules(zones, FIREWALL_CFG)
    assert {"zone": "work", "kind": "service", "value": "telnet"} in stale
    assert {"zone": "work", "kind": "port", "value": "9999/tcp"} in stale
    assert any(item["kind"] == "source" and item["value"] == "192.0.2.0/24" for item in stale)
    assert any(item["kind"] == "rich_rule" and "203.0.113.9" in item["value"] for item in stale)
    assert not any(item.get("value") == "8080/tcp" for item in stale)
    # An already reconciled zone yields no stale entries (second run changed=0 contract).
    clean_xml = """<zone>
  <service name="ssh"/>
  <port port="8080" protocol="tcp"/>
  <source address="198.51.100.0/24"/>
  <rule family="ipv4"><source address="203.0.113.0/24"/><port port="53" protocol="udp"/><accept/></rule>
</zone>"""
    clean = parse_firewalld_zone_xml("work", clean_xml)
    clean_public = parse_firewalld_zone_xml("public", '<zone><service name="http"/></zone>')
    assert firewalld_stale_rules({"work": clean, "public": clean_public}, FIREWALL_CFG) == []


def test_firewall_policy_defaults_tasks_and_shell_reporting() -> None:
    assert DEFAULTS["baseline_security_firewall_prune_stale"] is True
    assert DEFAULTS["baseline_security_firewall_zone_target"] == "DROP"
    assert DEFAULTS["baseline_security_firewall_logging"] == "low"
    assert DEFAULTS["baseline_security_firewall_log_denied"] is True
    assert DEFAULTS["baseline_security_firewall_ipv6_enabled"] is True
    assert DEFAULTS["baseline_security_firewall_default_outgoing"] == "allow"
    assert DEFAULTS["baseline_security_firewall_allowed_outgoing_tcp_ports"] == []
    for spec_id in ("SEC-006-MASQ", "SEC-018"):
        task = _task(spec_id)
        assert task.get("failed_when") != False  # noqa: E712
        assert task.get("changed_when") != False  # noqa: E712
        assert "__BASELINE_" in str(task["ansible.builtin.shell"])
        assert "__BASELINE_" in str(task["changed_when"])
    assert _task("SEC-166")["community.general.ufw"]["delete"] is True
    assert "direction" in _task("SEC-166")["community.general.ufw"]
    assert "to_ip" in _task("SEC-166")["community.general.ufw"]
    services = _task("SEC-003-SERVICES")["community.general.ufw"]
    assert services["rule"] == "allow" and services["name"] == "{{ item }}"
    assert _task("SEC-176")["ansible.posix.firewalld"]["state"] == "disabled"
    assert _task("SEC-161")["ansible.builtin.lineinfile"]["path"] == "/etc/default/ufw"
    assert _task("SEC-170")["ansible.builtin.lineinfile"]["regexp"] == "^LogDenied="
    target = _task("SEC-172")["ansible.posix.firewalld"]["target"]
    assert "_baseline_security_opt_firewall_zone_target" in target
    assert _task("SEC-172")["notify"] == "Reload firewalld"
    assert any(
        str(task.get("name", "")).startswith("[SEC-212] Report stale UFW allow rules")
        for task in ALL_TASKS
    )
    assert any(
        str(task.get("name", "")).startswith("[SEC-213] Report stale firewalld rules")
        for task in ALL_TASKS
    )
    docker_shell = str(_task("SEC-018")["ansible.builtin.shell"])
    assert "runtime_drift" in docker_shell and "--get-policies | tr" in docker_shell
    assert "--policy=docker-to-ext --list-all" in docker_shell
    assert "runtime_policy_present" in docker_shell
    assert "returned no target" in docker_shell
    assert "firewall-cmd --policy=docker-to-ext --get-target" not in docker_shell
    assert "--permanent --policy=docker-to-ext --get-target" in docker_shell
    stale_expr = str(_task("SEC-175")["ansible.builtin.set_fact"]["_baseline_security_firewalld_stale"])
    assert "security_firewall_firewalld_merge" in stale_expr


def test_fail2ban_required_mode_reports_failures_and_template_has_backend_logpath() -> None:
    assert DEFAULTS["baseline_security_fail2ban_required"] is True
    assert DEFAULTS["baseline_security_fail2ban_backend"] == ""
    assert DEFAULTS["baseline_security_fail2ban_logpath"] == ""
    install = _task("SEC-009")
    assert "_baseline_security_opt_fail2ban_required" in str(install["failed_when"])
    service = _task("SEC-010")
    assert "_baseline_security_opt_fail2ban_required" in str(service["failed_when"])
    jail = _task("SEC-015")
    assert "_baseline_security_opt_fail2ban_required" in str(jail["failed_when"])
    raw_install = _task("SEC-028")
    assert "_baseline_security_opt_fail2ban_required" in str(raw_install["failed_when"])
    rendered = _render(
        "fail2ban-sshd.local.j2",
        **{
            "baseline_security_ssh_port": 22,
            "baseline_security_fail2ban_maxretry": 5,
            "baseline_security_fail2ban_findtime": "10m",
            "baseline_security_fail2ban_bantime": "1h",
            "baseline_security_fail2ban_banaction": "",
            "baseline_security_fail2ban_backend": "systemd",
            "baseline_security_fail2ban_logpath": "/var/log/auth.log",
            "baseline_security_admin_subnets": [],
        },
    )
    assert "backend = systemd" in rendered
    assert "logpath = /var/log/auth.log" in rendered


# --- S10 MAC -----------------------------------------------------------------


def test_mac_defaults_validate_modes_and_document_selinux_deviation() -> None:
    assert DEFAULTS["baseline_security_selinux_mode"] == "permissive"
    assert DEFAULTS["baseline_security_selinux_policy"] == "targeted"
    assert DEFAULTS["baseline_security_apparmor_mode"] == "enforce"
    validate = _task("SEC-180")["ansible.builtin.assert"]["that"]
    assert any("_baseline_security_opt_selinux_mode" in str(item) for item in validate)
    assert any("_baseline_security_opt_apparmor_mode" in str(item) for item in validate)
    assert _task("SEC-216")["ansible.builtin.fail"]
    assert "enforce" in str(_task("SEC-185")["ansible.builtin.shell"])
    assert "aa-status" in str(_task("SEC-187")["ansible.builtin.shell"])
    assert "AppArmor kernel interface is not available" in str(_task("SEC-182")["ansible.builtin.debug"]["msg"])
    apparmor_shell = str(_task("SEC-187")["ansible.builtin.shell"])
    assert '[ "$count" -gt 0 ]' in apparmor_shell
    assert "case \"$out\" in" in apparmor_shell
    assert _task("SEC-183")["ansible.builtin.package"]["name"] == ["apparmor", "apparmor-utils"]
    for spec_id in ("SEC-182", "SEC-183", "SEC-184", "SEC-185", "SEC-186", "SEC-187"):
        assert "_baseline_security_apparmor_available" in str(_task(spec_id)["when"])
    assert "VARS" in globals()
    assert "_baseline_security_apparmor_available" in str(VARS)
    selinux_warning = _task("SEC-215")
    assert "baseline_security_selinux_result is failed" in str(selinux_warning["when"])
    assert "'available' in" not in str(MAIN)
    ops = (ROOT / "docs" / "security-operations.md").read_text(encoding="utf-8")
    assert "DEV-001" in ops and "policy-deviations.yml" in ops and "standards.lock.yml" in ops


# --- S11 logging -------------------------------------------------------------


def test_journald_template_renders_retention_and_forwarding() -> None:
    rendered = _render(
        "journald-persistent.conf.j2",
        **{
            "baseline_security_journald_storage": "persistent",
            "baseline_security_journald_system_max_use": "2G",
            "baseline_security_journald_max_retention_sec": "7day",
            "baseline_security_journald_forward_to_syslog": False,
        },
    )
    assert "SystemMaxUse=2G" in rendered
    assert "MaxRetentionSec=7day" in rendered
    assert "ForwardToSyslog=no" in rendered
    rendered_env = _render(
        "journald-persistent.conf.j2",
        **{
            "baseline_security_journald_storage": "persistent",
            "baseline_security_journald_system_max_use": "1G",
            "baseline_security_journald_max_retention_sec": "30day",
            "baseline_security_journald_forward_to_syslog": "false",
        },
    )
    assert "ForwardToSyslog=no" in rendered_env


def test_rsyslog_remote_tls_render_secret_handling_and_validation() -> None:
    base = {
        "baseline_security_rsyslog_remote_address": "logs.example.com",
        "baseline_security_rsyslog_remote_port": 6514,
        "baseline_security_rsyslog_remote_tls": True,
        "baseline_security_rsyslog_remote_ca_cert": "/etc/pki/tls/certs/ca-bundle.crt",
        "baseline_security_rsyslog_remote_client_cert": "",
        "baseline_security_rsyslog_remote_client_key": "",
    }
    tls = _render("rsyslog-remote.conf.j2", **base)
    assert "$DefaultNetstreamDriver gtls" in tls
    assert "$DefaultNetstreamDriverCAFile /etc/pki/tls/certs/ca-bundle.crt" in tls
    assert "*.* @@(o)logs.example.com:6514" in tls
    mtls = _render(
        "rsyslog-remote.conf.j2",
        **{
            **base,
            "baseline_security_rsyslog_remote_client_cert": "/etc/pki/tls/certs/client.crt",
            "baseline_security_rsyslog_remote_client_key": "/etc/pki/tls/private/client.key",
        },
    )
    assert "$DefaultNetstreamDriverCertFile /etc/pki/tls/certs/client.crt" in mtls
    assert "$DefaultNetstreamDriverKeyFile /etc/pki/tls/private/client.key" in mtls
    plain = _render(
        "rsyslog-remote.conf.j2",
        **{**base, "baseline_security_rsyslog_remote_tls": False},
    )
    assert "gtls" not in plain and "*.* @@logs.example.com:6514" in plain
    assert OPTIONS["baseline_security_rsyslog_remote_client_key"] == "S"
    assert _task("SEC-190").get("no_log") is True
    assert "rsyslogd -N1" in str(_task("SEC-190")["ansible.builtin.template"]["validate"])
    string_false = _render(
        "rsyslog-remote.conf.j2",
        **{**base, "baseline_security_rsyslog_remote_tls": "false"},
    )
    assert "gtls" not in string_false and "*.* @@logs.example.com:6514" in string_false
    template = (ROLE / "templates" / "rsyslog-remote.conf.j2").read_text(encoding="utf-8")
    assert "baseline_security_rsyslog_remote_client_key" in template
    assert _task("SEC-191")["ansible.builtin.file"]["state"] == "absent"
    assert "rsyslogd -N1" in str(_task("SEC-193")["ansible.builtin.shell"])
    assert "_baseline_security_opt_rsyslog_remote_enabled" in str(_task("SEC-192"))
    gnutls_task = next(
        task for task in ALL_TASKS
        if task.get("ansible.builtin.package", {}).get("name") == "rsyslog-gnutls"
    )
    assert gnutls_task["name"].startswith("[SEC-214]")
    assert "_baseline_security_opt_rsyslog_remote_tls" in str(gnutls_task["when"])
    assert "__BASELINE_RSYSLOG_RESTART_REQUIRED__" in str(_task("SEC-193")["changed_when"])
    assert _task("SEC-193")["notify"] == "Restart rsyslog"
    restart = next(item for item in HANDLERS if item["name"] == "Restart rsyslog")
    assert "baseline-security-rsyslog-restart-required" in str(restart["ansible.builtin.shell"])
    assert "!= \"true\"" in str(restart["ansible.builtin.shell"])
    assert restart.get("when") == "not (ansible_check_mode | default(false))"


def test_logging_permissions_and_logrotate_tasks_cover_required_paths() -> None:
    assert DEFAULTS["baseline_security_log_file_permissions_enforce"] is True
    assert DEFAULTS["baseline_security_logrotate_enabled"] is True
    script = str(_task("SEC-194")["ansible.builtin.shell"])
    for path in (
        "/var/log/audit",
        "/var/log/wtmp",
        "/var/log/btmp",
        "/var/log/lastlog",
        "/var/run/utmp",
    ):
        assert path in script
    assert "0600" in script and "0750" in script and "utmp" in script
    assert _task("SEC-195")["ansible.builtin.copy"]["dest"] == "/etc/logrotate.d/baseline-audit"
    logrotate = str(_task("SEC-195")["ansible.builtin.copy"]["content"])
    assert "/var/log/audit/audit.log " in logrotate
    assert "copytruncate" in logrotate
    assert "*.log*" not in logrotate
    assert _task("SEC-197")["ansible.builtin.assert"]
    assert "logging" in _task("SEC-053")["tags"]
    assert _task("SEC-198")["ansible.builtin.file"]["state"] == "absent"
    assert "SEC-206" in str(_task("SEC-206").get("name"))


# --- S12 auditd --------------------------------------------------------------


def test_auditd_required_config_policy_and_immutable_option() -> None:
    assert DEFAULTS["baseline_security_auditd_required"] is True
    assert DEFAULTS["baseline_security_audit_immutable"] is False
    assert DEFAULTS["baseline_security_audit_space_left_action"] == "syslog"
    assert DEFAULTS["baseline_security_audit_disk_full_action"] == "halt"
    assert DEFAULTS["baseline_security_audit_max_log_file_action"] == "rotate"
    assert _task("SEC-200")["ansible.builtin.package"]["name"] == "{{ _baseline_security_audit_package }}"
    assert "_baseline_security_opt_auditd_required" in str(_task("SEC-200")["when"])
    policy = _task("SEC-204")["loop"]
    keys = {item["key"] for item in policy}
    assert {
        "space_left_action",
        "admin_space_left_action",
        "max_log_file_action",
        "disk_full_action",
        "disk_error_action",
        "flush",
        "freq",
        "log_format",
    } <= keys
    assert "local_events" not in keys
    local_events = next(task for task in AUDIT if task.get("register") == "baseline_security_auditd_local_events_result")
    assert local_events["name"].startswith("[SEC-209]")
    assert local_events["notify"] == "Warn that auditd local_events requires restart or reboot"
    assert "Reload auditd" not in str(local_events["notify"])
    local_handler = next(item for item in HANDLERS if item["name"] == "Warn that auditd local_events requires restart or reboot")
    assert "restart" in local_handler["ansible.builtin.debug"]["msg"].lower() or "reboot" in local_handler["ansible.builtin.debug"]["msg"].lower()
    assert "_baseline_security_opt_auditd_required" in str(_task("SEC-203")["when"])
    assert "_baseline_security_opt_auditd_required" in str(_task("SEC-013")["failed_when"])
    assert _task("SEC-205")["ansible.builtin.debug"]["msg"]
    assert _task("SEC-207")["ansible.builtin.debug"]["msg"]
    reload_handler = next(item for item in HANDLERS if item["name"] == "Reload auditd")
    assert "_baseline_security_opt_auditd_required" in str(reload_handler["failed_when"])
    assert "kill -HUP" in reload_handler["ansible.builtin.shell"]


NEW_SPEC_IDS = (
    "SEC-140 SEC-141 SEC-142 SEC-143 SEC-144 SEC-145 SEC-146 "
    "SEC-150 SEC-151 SEC-152 SEC-153 SEC-154 SEC-155 SEC-156 SEC-157 SEC-158 "
    "SEC-160 SEC-161 SEC-162 SEC-163 SEC-164 SEC-165 SEC-166 "
    "SEC-170 SEC-171 SEC-172 SEC-173 SEC-174 SEC-175 SEC-176 "
    "SEC-180 SEC-181 SEC-182 SEC-183 SEC-184 SEC-185 SEC-186 SEC-187 "
    "SEC-190 SEC-191 SEC-192 SEC-193 SEC-194 SEC-195 SEC-196 SEC-197 SEC-198 "
    "SEC-200 SEC-201 SEC-202 SEC-203 SEC-204 SEC-205 SEC-206 SEC-207"
)


def test_all_new_spec_ids_are_documented() -> None:
    doc = (ROOT / "docs" / "spec" / "security.md").read_text(encoding="utf-8")
    assert all(f"[{spec_id}]" in doc for spec_id in NEW_SPEC_IDS.split())


def test_raw_auditd_install_runs_when_required() -> None:
    task = _task("SEC-208")
    assert "raw_yum_cmd" in str(task["ansible.builtin.raw"])
    assert "_baseline_security_opt_auditd_required" in str(task["when"])


def test_audit_probe_separates_kernel_lock_state_from_rule_list() -> None:
    probe = "-w /etc/passwd -p wa -k identity\n__BASELINE_AUDIT_STATE__\nenabled 1\n"
    assert audit_probe_rules(probe) == "-w /etc/passwd -p wa -k identity\n"
    assert audit_kernel_enabled(probe) == "1"
    assert audit_lock_drift(probe, True) is True
    assert audit_lock_drift(probe, False) is False
    locked = probe.replace("enabled 1", "enabled 2")
    assert audit_lock_drift(locked, True) is False
    assert _task("SEC-220")["ansible.builtin.debug"]
    probe_cmd = str(VARS["_baseline_security_audit_loaded_probe_cmd"])
    assert "__BASELINE_AUDIT_STATE__" in probe_cmd
    assert "auditctl -s" in probe_cmd
    assert "security_audit_lock_drift" in str(_task("SEC-083")["changed_when"])
    assert "security_audit_lock_drift" in str(
        next(item for item in HANDLERS if item["name"] == "Fail when the loaded audit rules still differ from the declared rules")["ansible.builtin.assert"]
    )


def test_compliance_datastream_glob_is_restricted_to_target_distro_and_version() -> None:
    expression = VARS["_baseline_security_compliance_datastream_globs"].strip()
    assert expression.startswith("{{") and expression.endswith("}}")
    env = Environment()
    for facts, expected in (
        ({"distribution": "RedHat", "distribution_major_version": "9", "os_family": "RedHat"}, "/usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml"),
        ({"distribution": "Ubuntu", "distribution_major_version": "22", "distribution_version": "22.04", "os_family": "Debian"}, "/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml"),
        ({"distribution": "Debian", "distribution_major_version": "12", "distribution_version": "12.5", "os_family": "Debian"}, "/usr/share/xml/scap/ssg/content/ssg-debian12-ds.xml"),
    ):
        value = env.from_string(expression).render(ansible_facts=facts)
        assert eval(value, {"__builtins__": {}}) == [expected]


def test_docs_cover_crypto_policy_selinux_sudo_and_mtls_key_path() -> None:
    ops = (ROOT / "docs" / "security-operations.md").read_text(encoding="utf-8")
    assert "정책 적용도 경고도 없고" in ops
    assert "SEC-215" in ops and "경고를 남겨" in ops
    assert "baseline_security_sudo_require_password=false" in ops
    assert "키 파일의 경로" in ops and "rsyslog-gnutls" in ops
