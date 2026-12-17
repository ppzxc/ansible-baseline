"""Docker user/group policy helpers: declared membership, audit, and prune plans.

The functions are pure so the role filters and unit tests share one implementation.
A missing or absent account is never a member. The `docker` group is root-equivalent:
when `require_explicit` is true only an account with explicit `docker: true` is declared.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def account_present(account: Any) -> bool:
    if not isinstance(account, Mapping):
        return False
    if not str(account.get("name", "")).strip():
        return False
    return str(account.get("state", "present")) != "absent"


def explicit_docker_access(account: Any) -> bool:
    return account_present(account) and _truthy(account.get("docker", False))


def has_effective_docker_access(account: Any, require_explicit: bool = True) -> bool:
    """Whether the account is declared for the root-equivalent `docker` group."""
    if not account_present(account):
        return False
    if _truthy(require_explicit):
        return _truthy(account.get("docker", False))
    if "docker" in account:
        return _truthy(account.get("docker"))
    return str(account.get("tier", "user")) in ("admin", "operator")


def has_mgmt_access(account: Any) -> bool:
    """Compose/data management (`dockermgmt`): admin/operator or explicit docker."""
    if not account_present(account):
        return False
    return str(account.get("tier", "user")) in ("admin", "operator") or explicit_docker_access(account)


def declared_docker_members(
    accounts: Iterable[Any] | None,
    require_explicit: bool = True,
    svc_user: str = "dockersvc",
    svc_in_docker: bool = False,
) -> list[str]:
    svc = str(svc_user).strip()
    names = {
        str(account["name"])
        for account in accounts or []
        if isinstance(account, Mapping)
        and str(account.get("name", "")) != svc
        and has_effective_docker_access(account, require_explicit)
    }
    if _truthy(svc_in_docker) and svc:
        names.add(svc)
    return sorted(names)


def declared_mgmt_members(accounts: Iterable[Any] | None) -> list[str]:
    return sorted(
        str(account["name"])
        for account in accounts or []
        if isinstance(account, Mapping) and has_mgmt_access(account)
    )


def group_members_from_line(line: str) -> list[str]:
    """Parse a `getent group` / `/etc/group` line's comma-separated member field."""
    if not isinstance(line, str) or not line.strip():
        return []
    parts = line.strip().split(":")
    if len(parts) < 4:
        return []
    return sorted({member.strip() for member in parts[3].split(",") if member.strip()})


def group_members_from_getent(getent_group: Any, group_name: str) -> list[str]:
    """Read members from Ansible's `ansible_facts.getent_group` or raw `getent group` lines."""
    if not isinstance(getent_group, Mapping):
        return []
    entry = getent_group.get(group_name)
    if entry is None:
        return []
    if isinstance(entry, str):
        if ":" in entry:
            return group_members_from_line(entry)
        members = entry
    elif isinstance(entry, (list, tuple)):
        # `getent group` returns name, password, gid, members. Older tests/fixtures
        # also pass a 3-field tuple where the third field is the member list/string.
        if len(entry) >= 4:
            members = entry[3]
        elif len(entry) == 3:
            members = entry[2]
        else:
            return []
    else:
        return []
    if isinstance(members, (list, tuple)):
        return sorted({str(member).strip() for member in members if str(member).strip()})
    return sorted({member.strip() for member in str(members).split(",") if member.strip()})


def audit_group_membership(
    getent_group: Any,
    accounts: Iterable[Any] | None,
    docker_group: str = "docker",
    mgmt_group: str = "dockermgmt",
    require_explicit: bool = True,
    svc_user: str = "dockersvc",
    svc_in_docker: bool = False,
) -> dict[str, Any]:
    """Compare actual group members with declared membership for the audit report."""
    docker_declared = declared_docker_members(accounts, require_explicit, svc_user, svc_in_docker)
    mgmt_declared = declared_mgmt_members(accounts)
    docker_actual = group_members_from_getent(getent_group, docker_group)
    mgmt_actual = group_members_from_getent(getent_group, mgmt_group)

    def _part(actual: list[str], declared: list[str], group: str) -> dict[str, Any]:
        return {
            "group": group,
            "actual": actual,
            "declared": declared,
            "missing": sorted(set(declared) - set(actual)),
            "undeclared": sorted(set(actual) - set(declared)),
        }

    return {
        "require_explicit_docker_access": bool(require_explicit),
        "docker": _part(docker_actual, docker_declared, docker_group),
        "dockermgmt": _part(mgmt_actual, mgmt_declared, mgmt_group),
    }


def prune_plan(
    audit: Any,
    enabled: bool = False,
    protected: Iterable[str] | None = ("root",),
) -> list[str]:
    """Undeclared docker members to remove only when pruning is enabled. Report-only otherwise."""
    if not _truthy(enabled) or not isinstance(audit, Mapping):
        return []
    docker = audit.get("docker")
    if not isinstance(docker, Mapping):
        return []
    undeclared = docker.get("undeclared") or []
    guards = {str(name) for name in (protected or ()) if str(name)}
    return sorted(str(name) for name in undeclared if str(name) not in guards)
