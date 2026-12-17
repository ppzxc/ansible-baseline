"""기본 OS 롤의 설치 기준선·하드닝 판정 헬퍼.

사실(fact)과 읽기 전용 명령 출력만 받아 위반 목록을 돌려준다. 파일을 쓰거나
명령을 실행하지 않는다. 커널·펌웨어·블록 장치가 없는 컨테이너에서는 해당
검사를 건너뛸 수 있게 ``container`` 인자를 받는다.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable, Mapping
from typing import Any

ALLOWED_SHELLS = {
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/dash",
    "/usr/bin/dash",
    "/bin/zsh",
    "/usr/bin/zsh",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/sync",
    "/usr/bin/sync",
    "/sbin/halt",
    "/usr/sbin/halt",
    "/sbin/shutdown",
    "/usr/sbin/shutdown",
}
SYSTEM_LOCK_EXEMPT = {"root", "sync", "shutdown", "halt"}
PAM_TYPES = {"auth", "account", "password", "session"}


def _finding(check: str, message: str, severity: str = "fail") -> dict[str, str]:
    return {"check": check, "severity": severity, "message": message}


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on", "y")


def _version_matches(version: str, allowed: str) -> bool:
    version, allowed = str(version).strip(), str(allowed).strip()
    if not version or not allowed:
        return False
    if version == allowed or version.startswith(allowed + "."):
        return True
    return "." not in allowed and version.split(".")[0] == allowed


def os_support_findings(
    facts: Mapping[str, Any],
    matrix: Mapping[str, Iterable[str]] | None,
    allow_legacy_os: bool = False,
) -> list[dict[str, str]]:
    """지원 OS 매트릭스 밖의 배포판/버전을 찾는다. CentOS/RHEL 6/7은 명시 예외만 경고로 통과한다."""
    facts = facts or {}
    distro = str(facts.get("distribution") or facts.get("ansible_distribution") or "")
    version = str(
        facts.get("distribution_version")
        or facts.get("ansible_distribution_version")
        or facts.get("distribution_major_version")
        or facts.get("ansible_distribution_major_version")
        or ""
    )
    major = str(facts.get("distribution_major_version") or version.split(".")[0])
    if not distro or not version:
        return [_finding("os", "cannot determine the OS distribution/version")]
    if _bool(allow_legacy_os) and distro in ("CentOS", "RedHat", "RedHatEnterprise") and major in ("6", "7"):
        return [
            _finding(
                "os",
                f"legacy OS exception allowed: {distro} {version} (raw path only, expires by policy)",
                "warn",
            )
        ]
    matrix = dict(matrix or {})
    allowed = matrix.get(distro)
    if allowed is None and distro in ("AlmaLinux", "OracleLinux"):
        allowed = matrix.get("RedHat")
    if allowed is None:
        return [_finding("os", f"unsupported OS distribution: {distro} {version}")]
    if not any(_version_matches(version, item) for item in allowed):
        return [_finding("os", f"unsupported OS version: {distro} {version} (supported: {', '.join(map(str, allowed))})")]
    return []


def _parse_kv_lines(text: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").replace("\r", "").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            out[key] = value.strip()
    return out


def root_encryption_findings(probe_text: str | None, container: bool = False) -> list[dict[str, str]]:
    """루트 파일시스템이 LUKS/crypt 위인지 본다. 컨테이너는 커널/블록 장치가 없어 건너뛴다."""
    if _bool(container):
        return []
    kv = _parse_kv_lines(probe_text)
    source = kv.get("SOURCE", "")
    fstype = kv.get("FSTYPE", "")
    types = {part.strip().lower() for part in kv.get("TYPES", "").split(",") if part.strip()}
    dm_uuid = kv.get("DM_UUID", "")
    if source in ("", "overlay", "tmpfs") or fstype in ("overlay", "tmpfs"):
        return [_finding("encryption", f"root filesystem is not a block filesystem (source={source or '?'}, fstype={fstype or '?'})")]
    encrypted = (
        "crypt" in types
        or "crypto_luks" in types
        or fstype.lower() in ("crypto_luks", "crypt")
        or dm_uuid.upper().startswith("CRYPT-")
    )
    if not encrypted:
        return [_finding("encryption", f"root filesystem is not encrypted with LUKS/TPM ({source})")]
    return []


def secure_boot_findings(probe_text: str | None, container: bool = False) -> list[dict[str, str]]:
    """UEFI Secure Boot 상태를 본다. ``secureboot-enabled``만 통과다."""
    if _bool(container):
        return []
    state = (probe_text or "").strip().splitlines()
    value = state[-1].strip().lower() if state else ""
    if value == "secureboot-enabled":
        return []
    if value == "legacy-bios":
        return [_finding("secure_boot", "host is booted in legacy BIOS mode, not UEFI Secure Boot")]
    if value == "secureboot-disabled":
        return [_finding("secure_boot", "UEFI Secure Boot is disabled")]
    return [_finding("secure_boot", "cannot determine UEFI Secure Boot state")]


def _parse_findmnt(text: str | None) -> dict[str, dict[str, str]]:
    mounts: dict[str, dict[str, str]] = {}
    for line in (text or "").replace("\r", "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        target = parts[0].replace("\\040", " ")
        source = parts[1]
        fstype = parts[2] if len(parts) > 2 else ""
        options = parts[3] if len(parts) > 3 else ""
        mounts[target] = {"source": source, "fstype": fstype, "options": options}
    return mounts


def partition_findings(
    findmnt_text: str | None,
    required_partitions: Iterable[str] | None,
    container: bool = False,
) -> list[dict[str, str]]:
    """필수 마운트 지점이 별도 파일시스템으로 마운트돼 있는지 본다."""
    if _bool(container):
        return []
    mounts = _parse_findmnt(findmnt_text)
    findings: list[dict[str, str]] = []
    for mount in required_partitions or []:
        mount = str(mount).strip()
        if not mount:
            continue
        if mount not in mounts:
            findings.append(_finding("partitions", f"required separate filesystem is not mounted: {mount}"))
    return findings


def mount_option_findings(
    findmnt_text: str | None,
    mount_options: Mapping[str, str] | None,
    container: bool = False,
) -> list[dict[str, str]]:
    """설정한 마운트 지점의 옵션(nodev, nosuid, noexec 등)이 모두 붙었는지 본다."""
    if _bool(container):
        return []
    mounts = _parse_findmnt(findmnt_text)
    findings: list[dict[str, str]] = []
    for mount, required in (mount_options or {}).items():
        if mount not in mounts:
            findings.append(_finding("mount_options", f"mount point is missing: {mount}"))
            continue
        actual = set(mounts[mount]["options"].split(","))
        wanted = [item.strip() for item in str(required).split(",") if item.strip()]
        missing = [item for item in wanted if item not in actual]
        if missing:
            findings.append(
                _finding("mount_options", f"{mount} is missing mount options: {', '.join(missing)} (actual: {mounts[mount]['options']})")
            )
    return findings


def bootloader_mode_findings(
    stat_output: str | None,
    required_mode: str,
    container: bool = False,
) -> list[dict[str, str]]:
    """부트로더 설정 파일 권한을 요구 모드와 비교한다. 파일이 없으면 실패다."""
    if _bool(container):
        return []
    required = int(str(required_mode).lstrip("0") or "0", 8)
    entries: list[tuple[str, str]] = []
    for line in (stat_output or "").replace("\r", "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            entries.append((parts[0], parts[1]))
    if not entries:
        return [_finding("bootloader", "no bootloader configuration file was found")]
    findings: list[dict[str, str]] = []
    for path, mode in entries:
        try:
            actual = int(mode, 8)
        except ValueError:
            findings.append(_finding("bootloader", f"cannot parse mode of {path}: {mode}"))
            continue
        if actual != required:
            findings.append(
                _finding("bootloader", f"{path} mode is {mode}, expected {required_mode}")
            )
    return findings


def merge_sysctl_settings(
    performance: Mapping[str, Any] | None,
    hardening: Mapping[str, Any] | None = None,
    ipv6: Mapping[str, Any] | None = None,
    ipv6_enabled: bool = False,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """성능 < 하드닝 < IPv6(비활성일 때) < 호스트 예외 순서로 합친다.

    ``ipv6_enabled``가 참이면 IPv6 비활성 설정을 넣는다. 호스트 예외가 마지막이라
    컨테이너 호스트의 ``net.ipv4.ip_forward=1`` 같은 값이 하드닝을 덮어쓴다.
    """
    merged: dict[str, Any] = dict(performance or {})
    merged.update(hardening or {})
    if _bool(ipv6_enabled):
        merged.update(ipv6 or {})
    merged.update(extra or {})
    return merged


def sysctl_probe_cmd(settings: Mapping[str, Any] | None) -> str:
    """모든 키의 현재 커널 값을 ``KEY=value`` 줄로 읽는 읽기 전용 셸 명령."""
    keys = [str(key) for key in (settings or {})]
    for key in keys:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            raise ValueError(f"unsafe sysctl key: {key!r}")
    quoted = " ".join(shlex.quote(key) for key in keys)
    return (
        f"for k in {quoted}; do "
        'v=$(sysctl -n "$k" 2>/dev/null || cat "/proc/sys/$(printf \'%s\' "$k" | tr . /)" 2>/dev/null); '
        'printf \'%s=%s\\n\' "$k" "$v"; done'
    )


def _norm_value(value: Any) -> str:
    return " ".join(str(value).split())


def sysctl_verify_findings(settings: Mapping[str, Any] | None, output: str | None) -> list[dict[str, str]]:
    """선언한 sysctl 값과 읽어 온 라이브 값을 비교한다."""
    actual: dict[str, str] = {}
    for line in (output or "").replace("\r", "").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        actual[key.strip()] = _norm_value(value)
    findings: list[dict[str, str]] = []
    for key, want in (settings or {}).items():
        expected = _norm_value(want)
        if key not in actual:
            findings.append(_finding("sysctl", f"live value missing for {key} (expected {expected})"))
        elif actual[key] != expected:
            findings.append(_finding("sysctl", f"live {key}={actual[key]!r}, expected {expected!r}"))
    return findings


def kernel_blacklist_content(modules: Iterable[str] | None) -> str:
    lines = ["# Managed by Ansible - baseline common"]
    for module in modules or []:
        name = str(module).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ValueError(f"unsafe kernel module name: {module!r}")
        lines.append(f"install {name} /bin/true")
        lines.append(f"blacklist {name}")
    return "\n".join(lines) + "\n"


def _passwd_entries(passwd: Mapping[str, Any] | None) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for name, fields in (passwd or {}).items():
        if isinstance(fields, str):
            fields = fields.split(":")
        if not isinstance(fields, (list, tuple)) or len(fields) < 6:
            continue
        out[str(name)] = {
            "password": str(fields[0]),
            "uid": str(fields[1]),
            "gid": str(fields[2]),
            "gecos": str(fields[3]),
            "home": str(fields[4]),
            "shell": str(fields[5]),
        }
    return out


def _shadow_passwords(shadow: Mapping[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, fields in (shadow or {}).items():
        if isinstance(fields, str):
            fields = fields.split(":")
        if isinstance(fields, (list, tuple)) and fields:
            out[str(name)] = str(fields[0])
    return out


def _locked(hash_value: str | None) -> bool:
    value = str(hash_value or "")
    return value.startswith("!") or value.startswith("*")


def system_accounts_to_lock(
    passwd: Mapping[str, Any] | None,
    shadow: Mapping[str, Any] | None = None,
) -> list[str]:
    """UID<1000 시스템 계정 중 실제 비밀번호 해시가 있어 아직 잠기지 않은 계정."""
    shadow_map = _shadow_passwords(shadow)
    out: list[str] = []
    for name, entry in sorted(_passwd_entries(passwd).items()):
        if name in SYSTEM_LOCK_EXEMPT:
            continue
        try:
            uid = int(entry["uid"])
        except ValueError:
            continue
        if uid >= 1000:
            continue
        if shadow:
            hash_value = shadow_map.get(name, "")
            if not hash_value or _locked(hash_value):
                continue
        out.append(name)
    return out


def account_security_findings(
    passwd: Mapping[str, Any] | None,
    shadow: Mapping[str, Any] | None = None,
    lock_root_account: bool = True,
    lock_system_accounts: bool = True,
) -> list[dict[str, str]]:
    """빈 비밀번호, 중복 UID 0, 비정상 셸, 잠기지 않은 root/시스템 계정을 찾는다."""
    entries = _passwd_entries(passwd)
    shadow_map = _shadow_passwords(shadow)
    findings: list[dict[str, str]] = []
    if not entries:
        return [_finding("accounts", "cannot read the local passwd database")]

    uid_zero = [name for name, entry in entries.items() if entry["uid"] == "0"]
    for name in sorted(uid_zero):
        if name != "root":
            findings.append(_finding("accounts", f"duplicate UID 0 account: {name}"))

    for name, entry in sorted(entries.items()):
        shadow_hash = shadow_map.get(name)
        if shadow_hash is not None:
            if shadow_hash.strip() == "":
                findings.append(_finding("accounts", f"empty password hash for {name}"))
        elif entry["password"].strip() == "":
            findings.append(_finding("accounts", f"empty password field for {name}"))
        if entry["shell"] not in ALLOWED_SHELLS:
            findings.append(_finding("accounts", f"abnormal shell for {name}: {entry['shell'] or '(empty)'}"))

    if _bool(lock_root_account):
        root_hash = shadow_map.get("root")
        if root_hash is not None and not _locked(root_hash):
            findings.append(_finding("accounts", "root password is not locked"))
    if _bool(lock_system_accounts):
        for name, entry in sorted(entries.items()):
            if name in SYSTEM_LOCK_EXEMPT:
                continue
            try:
                uid = int(entry["uid"])
            except ValueError:
                continue
            if uid >= 1000:
                continue
            hash_value = shadow_map.get(name)
            if hash_value is not None and hash_value != "" and not _locked(hash_value):
                findings.append(_finding("accounts", f"system account password is not locked: {name}"))
    return findings


def managed_account_homes(
    passwd: Mapping[str, Any] | None,
    accounts: Iterable[Mapping[str, Any]] | None,
) -> list[dict[str, str]]:
    entries = _passwd_entries(passwd)
    out: list[dict[str, str]] = []
    for account in accounts or []:
        if not isinstance(account, Mapping):
            continue
        if str(account.get("state", "present")) == "absent":
            continue
        name = str(account.get("name", ""))
        entry = entries.get(name)
        if entry and entry["home"]:
            out.append({"name": name, "home": entry["home"]})
    return out


def sudo_lockout_required(
    actor: Any,
    accounts: Iterable[Mapping[str, Any]] | None,
    nopasswd_accounts: Iterable[Any] | None = None,
    require_password: bool = True,
    become_password_present: bool = False,
) -> bool:
    """Return whether applying password-required sudo would lock out the current actor."""
    if not _bool(require_password) or _bool(become_password_present):
        return False
    actor_name = str(actor or "").strip()
    if actor_name in ("", "root"):
        return False
    if actor_name in {str(item).strip() for item in (nopasswd_accounts or [])}:
        return False
    for account in accounts or []:
        if not isinstance(account, Mapping) or str(account.get("name", "")) != actor_name:
            continue
        if str(account.get("state", "present")) == "absent":
            return False
        sudo = account.get("sudo")
        if sudo is None:
            return str(account.get("tier", "user")) == "admin"
        return _bool(sudo)
    return False


def validate_pam_text(text: str | None) -> list[str]:
    """PAM 서비스 파일의 기본 문법(type, control, module)을 검사한다."""
    errors: list[str] = []
    for number, raw in enumerate((text or "").replace("\r", "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("@include"):
            continue
        if "\x00" in line:
            errors.append(f"line {number}: NUL byte")
            continue
        first = line.split(None, 1)
        pam_type = first[0][1:] if first and first[0].startswith("-") else (first[0] if first else "")
        if len(first) < 2 or pam_type not in PAM_TYPES:
            errors.append(f"line {number}: invalid PAM type")
            continue
        rest = first[1].lstrip()
        if rest.startswith("["):
            end = rest.find("]")
            if end == -1:
                errors.append(f"line {number}: unterminated control bracket")
                continue
            control, tail = rest[: end + 1], rest[end + 1 :].strip()
        else:
            parts = rest.split(None, 1)
            if len(parts) < 2:
                errors.append(f"line {number}: missing PAM control or module")
                continue
            control, tail = parts[0], parts[1].strip()
        if not control or not tail:
            errors.append(f"line {number}: empty PAM control or module")
    return errors


_PAM_PREAUTH = re.compile(r"^\s*auth\s+required\s+pam_faillock\.so\s+preauth\b")
_PAM_AUTHFAIL = re.compile(r"^\s*auth\s+\[default=die\]\s+pam_faillock\.so\s+authfail\b")
_PAM_UNIX_AUTH = re.compile(r"^\s*auth\s+.*pam_unix\.so\b")


def _pam_auth_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    token = stripped.split(None, 1)[0]
    return (token[1:] if token.startswith("-") else token) == "auth"


def pam_faillock_auth_text(
    text: str | None,
    preauth_line: str = "auth required pam_faillock.so preauth",
    authfail_line: str = "auth [default=die] pam_faillock.so authfail",
) -> str:
    """Debian common-auth에 faillock preauth/authfail을 넣고 pam_unix 성공 점프를 보정한다."""
    raw = (text or "").replace("\r", "")
    lines = raw.splitlines()
    original = [[index, line] for index, line in enumerate(lines)]
    auth_objects = [item for item in original if _pam_auth_line(item[1])]
    unix_object = next((item for item in auth_objects if _PAM_UNIX_AUTH.search(item[1])), None)
    if unix_object is None:
        return text or ""
    unix_line_index = unix_object[0]
    if any(
        re.match(r"^\s*@?include(?:\s|=)", line, re.IGNORECASE)
        for line in lines[unix_line_index + 1 :]
    ):
        raise ValueError("cannot safely adjust pam_unix success jump across include/@include after pam_unix")
    unix_ord = auth_objects.index(unix_object)
    success_match = re.search(r"\bsuccess=(\d+)", unix_object[1])
    if success_match is None:
        raise ValueError("pam_unix auth line has no success= jump to preserve")
    original_n = int(success_match.group(1))
    target_ord = unix_ord + 1 + original_n
    target_object = auth_objects[target_ord] if target_ord < len(auth_objects) else None

    clean = [
        item
        for item in original
        if not _PAM_PREAUTH.search(item[1]) and not _PAM_AUTHFAIL.search(item[1])
    ]
    clean_unix_ord = clean.index(unix_object)
    new_preauth = [-1, preauth_line]
    new_authfail = [-2, authfail_line]
    merged = clean[:clean_unix_ord] + [new_preauth, unix_object, new_authfail] + clean[clean_unix_ord + 1 :]

    if target_object is None:
        removed_after_unix = sum(
            1
            for item in original
            if item[0] > unix_line_index
            and (_PAM_PREAUTH.search(item[1]) or _PAM_AUTHFAIL.search(item[1]))
        )
        new_n = max(0, original_n + 1 - removed_after_unix)
    else:
        if _PAM_AUTHFAIL.search(target_object[1]):
            target_new = new_authfail
        elif _PAM_PREAUTH.search(target_object[1]):
            target_new = new_preauth
        else:
            target_new = target_object
        merged_auth = [item for item in merged if _pam_auth_line(item[1])]
        merged_unix_ord = merged_auth.index(unix_object)
        if target_new not in merged_auth:
            raise ValueError("cannot determine the pam_unix success jump target")
        new_n = max(0, merged_auth.index(target_new) - merged_unix_ord - 1)

    unix_object[1] = re.sub(r"(\bsuccess=)\d+", rf"\g<1>{new_n}", unix_object[1], count=1)
    return "\n".join(item[1] for item in merged) + "\n"

def preflight_issues(findings: Iterable[Mapping[str, Any]] | None, strict: bool = True) -> tuple[list[str], list[str]]:
    """``(failures, warnings)``. strict가 false면 실패 항목도 경고로 내려간다."""
    failures: list[str] = []
    warnings: list[str] = []
    for item in findings or []:
        message = str(item.get("message", "")) if isinstance(item, Mapping) else str(item)
        severity = str(item.get("severity", "fail")) if isinstance(item, Mapping) else "fail"
        if severity == "warn":
            warnings.append(message)
        elif _bool(strict):
            failures.append(message)
        else:
            warnings.append(message)
    return failures, warnings


def check_preflight_filter(
    findings: Iterable[Mapping[str, Any]] | None,
    strict: bool = True,
) -> list[dict[str, Any]]:
    """검사 결과를 strict에 따라 fail/warn 항목으로 정규화한다 (태스크용)."""
    failures, warnings = preflight_issues(findings, strict)
    return [*[_finding("preflight", message, "fail") for message in failures], *[_finding("preflight", message, "warn") for message in warnings]]


FILTERS = {
    name: fn
    for name, fn in {
        "os_support_findings": os_support_findings,
        "root_encryption_findings": root_encryption_findings,
        "luks_root_findings": root_encryption_findings,
        "secure_boot_findings": secure_boot_findings,
        "partition_findings": partition_findings,
        "mount_option_findings": mount_option_findings,
        "bootloader_mode_findings": bootloader_mode_findings,
        "merge_sysctl_settings": merge_sysctl_settings,
        "sysctl_probe_cmd": sysctl_probe_cmd,
        "sysctl_verify_findings": sysctl_verify_findings,
        "kernel_blacklist_content": kernel_blacklist_content,
        "system_accounts_to_lock": system_accounts_to_lock,
        "account_security_findings": account_security_findings,
        "sudo_lockout_required": sudo_lockout_required,
        "managed_account_homes": managed_account_homes,
        "validate_pam_text": validate_pam_text,
        "pam_faillock_auth_text": pam_faillock_auth_text,
        "preflight_issues": preflight_issues,
        "check_preflight_filter": check_preflight_filter,
    }.items()
}
