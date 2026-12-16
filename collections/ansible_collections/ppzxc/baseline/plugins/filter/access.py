"""SSH 접근 제어 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.access import host_key_args as _host_key_args


class FilterModule:
    def filters(self):
        return {"host_key_args": _host_key_args}
