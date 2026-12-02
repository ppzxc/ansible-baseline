"""Raw Provisioning Path(CentOS 6/7) 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.raw_provisioning import FILTERS


class FilterModule:
    def filters(self):
        return dict(FILTERS)
