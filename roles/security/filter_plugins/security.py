"""Role filters for security firewall reconciliation and sshd policy validation."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.security_firewall import (
    firewalld_stale_rules,
    parse_firewalld_zone_dump,
    ufw_stale_rules,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.security_hardening import sshd_effective_drift


class FilterModule:
    def filters(self):
        return {
            "security_firewall_ufw_stale": ufw_stale_rules,
            "security_firewall_firewalld_zones": lambda stdout: parse_firewalld_zone_dump(stdout or ""),
            "security_firewall_firewalld_stale": firewalld_stale_rules,
            "security_sshd_effective_drift": sshd_effective_drift,
        }
