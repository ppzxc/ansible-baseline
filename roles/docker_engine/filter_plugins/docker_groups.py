"""Role filters for Docker group policy and membership audit."""

from __future__ import annotations

from ansible_collections.ppzxc.baseline.plugins.module_utils.docker_groups import (
    audit_group_membership,
    has_effective_docker_access,
    has_mgmt_access,
    prune_plan,
)


def _has_docker(account, require_explicit=True):
    return has_effective_docker_access(account, bool(require_explicit))


def _audit(accounts, getent_group, docker_group="docker", mgmt_group="dockermgmt",
           require_explicit=True, svc_user="dockersvc", svc_in_docker=False):
    return audit_group_membership(
        getent_group,
        accounts,
        docker_group=docker_group,
        mgmt_group=mgmt_group,
        require_explicit=bool(require_explicit),
        svc_user=svc_user,
        svc_in_docker=bool(svc_in_docker),
    )


class FilterModule:
    def filters(self):
        return {
            "docker_has_docker_access": _has_docker,
            "docker_has_mgmt_access": has_mgmt_access,
            "docker_group_audit": _audit,
            "docker_group_prune_plan": prune_plan,
        }
