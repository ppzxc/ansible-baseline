"""funa_env 롤의 환경 파일 필터."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.funa_env import funa_env_doc_path, funa_env_resolve


class FilterModule:
    def filters(self):
        return {"funa_env_doc_path": funa_env_doc_path, "funa_env_resolve": funa_env_resolve}
