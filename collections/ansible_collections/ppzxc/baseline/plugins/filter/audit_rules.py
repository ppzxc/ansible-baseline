"""보안 롤의 감사 규칙 비교 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.audit_rules import (
    audit_rules_drift,
    audit_rules_drift_summary,
    audit_rules_probe_drift,
)


class FilterModule:
    def filters(self):
        return {
            "audit_rules_drift": audit_rules_drift,
            "audit_rules_probe_drift": audit_rules_probe_drift,
            "audit_rules_drift_summary": audit_rules_drift_summary,
        }
