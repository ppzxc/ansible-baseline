"""기본 OS 롤 설치 기준선·하드닝 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.common_hardening import FILTERS


class FilterModule:
    def filters(self):
        return dict(FILTERS)
