"""Role filters for security firewall reconciliation and sshd policy validation."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.security_firewall import (
    firewalld_stale_rules,
    merge_firewalld_zones,
    parse_firewalld_zone_dump,
    ufw_stale_rules,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.security_hardening import (
    audit_kernel_locked,
    audit_lock_drift,
    audit_probe_rules,
    sshd_apply_directives,
    sshd_directive_names,
    sshd_effective_drift,
    sshd_match_auth_conflicts,
)


class FilterModule:
    def filters(self):
        return {
            "security_firewall_ufw_stale": ufw_stale_rules,
            "security_firewall_firewalld_zones": lambda stdout: parse_firewalld_zone_dump(stdout or ""),
            "security_firewall_firewalld_merge": merge_firewalld_zones,
            "security_firewall_firewalld_stale": firewalld_stale_rules,
            "security_sshd_effective_drift": sshd_effective_drift,
            "security_sshd_match_auth_conflicts": sshd_match_auth_conflicts,
            "security_sshd_set_directives": sshd_apply_directives,
            "security_sshd_directive_names": sshd_directive_names,
            "security_audit_lock_drift": audit_lock_drift,
            "security_audit_kernel_locked": audit_kernel_locked,
            "security_audit_probe_rules": audit_probe_rules,
        }
