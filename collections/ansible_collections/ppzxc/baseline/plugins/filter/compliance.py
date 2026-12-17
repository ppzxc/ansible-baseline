"""표준 준수 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.compliance import (
    exceptions_errors,
    exceptions_expired,
    parse_oscap_results,
    valid_control_reference,
)


class FilterModule:
    def filters(self):
        return {
            "exceptions_errors": exceptions_errors,
            "exceptions_expired": exceptions_expired,
            "oscap_results": parse_oscap_results,
            "valid_control_reference": valid_control_reference,
        }
