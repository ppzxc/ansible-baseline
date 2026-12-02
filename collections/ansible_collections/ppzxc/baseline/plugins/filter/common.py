"""기본 OS 롤의 필터."""

from __future__ import annotations

from ansible.errors import AnsibleFilterError
from ansible_collections.ppzxc.baseline.plugins.module_utils.common import node_role_from_groups, parse_removed_users
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError


def _removed_users(value, protected=()):
    try:
        return parse_removed_users(value, protected)
    except SelectError as error:
        raise AnsibleFilterError(str(error)) from error


class FilterModule:
    def filters(self):
        return {"node_role_from_groups": node_role_from_groups, "removed_users": _removed_users}
