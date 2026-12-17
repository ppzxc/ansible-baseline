"""기본 OS 롤 S01~S05a 기준선·하드닝 순수 판정과 렌더/task 계약."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from ansible_collections.ppzxc.baseline.plugins.module_utils.common_hardening import (
    account_security_findings,
    bootloader_mode_findings,
    check_preflight_filter,
    kernel_blacklist_content,
    managed_account_homes,
    merge_sysctl_settings,
    mount_option_findings,
    os_support_findings,
    pam_faillock_auth_text,
    partition_findings,
    preflight_issues,
    root_encryption_findings,
    secure_boot_findings,
    sysctl_probe_cmd,
    sysctl_verify_findings,
    sudo_lockout_required,
    system_accounts_to_lock,
    validate_pam_text,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.raw_provisioning import (
    raw_chrony_nts_guard_cmd,
    raw_remove_lines,
    raw_service_disabled_cmd,
    raw_sudoers_line,
    raw_yum_remove_cmd,
)
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "roles" / "common" / "templates"
TASKS = ROOT / "roles" / "common" / "tasks"

# 이 파일이 단위 검증하는 새 명세 ID. docs/spec/common.md의 unit 행과 맞물린다.
NEW_IDS = (
    "COMMON-060", "COMMON-061", "COMMON-062", "COMMON-063", "COMMON-064", "COMMON-065",
    "COMMON-066", "COMMON-067", "COMMON-068", "COMMON-069", "COMMON-070", "COMMON-071",
    "COMMON-076", "COMMON-077", "COMMON-078",
    "COMMON-080", "COMMON-081", "COMMON-082", "COMMON-083", "COMMON-084", "COMMON-085",
    "COMMON-086", "COMMON-087", "COMMON-088", "COMMON-089", "COMMON-090",
    "COMMON-091", "COMMON-092", "COMMON-093", "COMMON-094",
    "COMMON-095", "COMMON-096", "COMMON-097", "COMMON-098", "COMMON-099",
    "COMMON-100", "COMMON-101", "COMMON-102", "COMMON-103",
)  # fmt: skip

MATRIX = {"RedHat": ["9", "10"], "Rocky": ["9", "10"], "Ubuntu": ["22.04", "24.04"], "Debian": ["12", "13"]}


def _render(template: str, **ctx: object) -> str:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), keep_trailing_newline=True, trim_blocks=True)
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes", "on")
    return env.get_template(template).render(**ctx)


def _walk(tasks):
    for task in tasks or []:
        yield task
        for key in ("block", "rescue", "always"):
            yield from _walk(task.get(key))


# --- S01 preflight -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("facts", "expected"),
    [
        ({"distribution": "Rocky", "distribution_version": "9.5"}, []),
        ({"distribution": "Ubuntu", "distribution_version": "24.04"}, []),
        ({"distribution": "Debian", "distribution_version": "12.7"}, []),
        ({"distribution": "Ubuntu", "distribution_version": "20.04"}, ["unsupported OS version"]),
        ({"distribution": "Alpine", "distribution_version": "3.20"}, ["unsupported OS distribution"]),
        ({}, ["cannot determine"]),
    ],
)
def test_os_support_matrix_detects_supported_and_unsupported(facts, expected):
    findings = os_support_findings(facts, MATRIX, False)
    if not expected:
        assert findings == []
    else:
        assert findings and any(expected[0] in item["message"] for item in findings)


def test_legacy_os_is_only_a_warning_with_explicit_host_option():
    facts = {"distribution": "CentOS", "distribution_version": "7.9.2009"}
    denied = os_support_findings(facts, MATRIX, False)
    assert denied and denied[0]["severity"] == "fail"
    allowed = os_support_findings(facts, MATRIX, True)
    assert allowed and allowed[0]["severity"] == "warn"
    # Ubuntu 20.04는 legacy 예외 대상이 아니다.
    other = os_support_findings({"distribution": "Ubuntu", "distribution_version": "20.04"}, MATRIX, True)
    assert other and other[0]["severity"] == "fail"


def test_strict_flag_downgrades_failures_to_warnings():
    findings = [{"check": "os", "severity": "fail", "message": "bad os"}]
    failures, warnings = preflight_issues(findings, strict=True)
    assert failures == ["bad os"] and warnings == []
    failures, warnings = preflight_issues(findings, strict=False)
    assert failures == [] and warnings == ["bad os"]
    normalized = check_preflight_filter(findings, strict=False)
    assert normalized == [{"check": "preflight", "severity": "warn", "message": "bad os"}]


def test_root_encryption_findings():
    encrypted = "SOURCE=/dev/mapper/root\nFSTYPE=xfs\nTYPES=lvm,crypt\nDM_UUID=CRYPT-LUKS2-abc\n"
    assert root_encryption_findings(encrypted) == []
    plain = "SOURCE=/dev/sda2\nFSTYPE=xfs\nTYPES=part\nDM_UUID=\n"
    assert root_encryption_findings(plain)
    fake_name = "SOURCE=/dev/mapper/vg-luksroot\nFSTYPE=xfs\nTYPES=lvm,part,disk\nDM_UUID=LVM-abc\n"
    assert root_encryption_findings(fake_name)
    overlay = "SOURCE=overlay\nFSTYPE=overlay\nTYPES=\nDM_UUID=\n"
    assert root_encryption_findings(overlay)
    assert root_encryption_findings(plain, container=True) == []


def test_secure_boot_findings():
    assert secure_boot_findings("secureboot-enabled\n") == []
    assert secure_boot_findings("secureboot-disabled\n")
    assert secure_boot_findings("legacy-bios\n")
    assert secure_boot_findings("unknown\n")
    assert secure_boot_findings("legacy-bios\n", container=True) == []


def test_partition_and_mount_option_findings():
    findmnt = (
        "/ /dev/sda2 xfs rw,relatime\n"
        "/var /dev/sda3 xfs rw\n"
        "/tmp /dev/sda4 xfs rw,nodev,nosuid,noexec\n"
        "/home /dev/sda5 xfs rw,nodev,nosuid,noexec\n"
    )
    assert partition_findings(findmnt, ["/", "/var", "/tmp"]) == []
    missing = partition_findings(findmnt, ["/", "/var/log/audit"])
    assert missing and "/var/log/audit" in missing[0]["message"]
    assert partition_findings("", ["/"], container=True) == []
    options = {"/tmp": "nodev,nosuid,noexec", "/home": "nodev,nosuid"}
    assert mount_option_findings(findmnt, options) == []
    bad = mount_option_findings(findmnt, {"/var": "nodev,nosuid"})
    assert bad and "nodev" in bad[0]["message"]
    assert mount_option_findings(findmnt, {"/srv": "nodev"})
    assert mount_option_findings("", options, container=True) == []


def test_bootloader_mode_findings():
    assert bootloader_mode_findings("/boot/grub2/grub.cfg 400\n", "0400") == []
    wrong = bootloader_mode_findings("/boot/grub2/grub.cfg 644\n", "0400")
    assert wrong and "644" in wrong[0]["message"]
    assert bootloader_mode_findings("", "0400")
    assert bootloader_mode_findings("", "0400", container=True) == []


def test_preflight_tasks_are_read_only_and_present():
    tasks = list(_walk(yaml.safe_load((TASKS / "preflight.yml").read_text(encoding="utf-8"))))
    names = " ".join(str(task.get("name", "")) for task in tasks)
    for spec_id in ("COMMON-060", "COMMON-061", "COMMON-062", "COMMON-063", "COMMON-064", "COMMON-065"):
        assert spec_id in names
    forbidden = {
        "ansible.builtin.copy", "ansible.builtin.template", "ansible.builtin.file",
        "ansible.builtin.user", "ansible.builtin.service", "ansible.builtin.package",
        "ansible.posix.sysctl", "community.general.pam_limits",
    }
    for task in tasks:
        assert not (forbidden & set(task)), task.get("name")
        if "ansible.builtin.command" in task:
            assert task.get("changed_when") is False


# --- S02/S03/S04 -------------------------------------------------------------------


def test_merge_sysctl_order_and_container_ip_forward_exception():
    perf = {"vm.swappiness": 10, "net.ipv4.ip_forward": 0}
    hardening = {"vm.swappiness": 20, "kernel.kptr_restrict": 2}
    ipv6 = {"net.ipv6.conf.all.disable_ipv6": 1}
    merged = merge_sysctl_settings(perf, hardening, ipv6, False, {"net.ipv4.ip_forward": 1})
    assert merged["vm.swappiness"] == 20
    assert merged["kernel.kptr_restrict"] == 2
    assert "net.ipv6.conf.all.disable_ipv6" not in merged
    assert merged["net.ipv4.ip_forward"] == 1
    with_v6 = merge_sysctl_settings(perf, hardening, ipv6, True)
    assert with_v6["net.ipv6.conf.all.disable_ipv6"] == 1


def test_sysctl_verify_findings_match_and_report_drift():
    settings = {"vm.swappiness": 10, "net.ipv4.tcp_rmem": "4096 87380 16777216"}
    good = "vm.swappiness=10\nnet.ipv4.tcp_rmem=4096\t87380 16777216\n"
    assert sysctl_verify_findings(settings, good) == []
    bad = sysctl_verify_findings(settings, "vm.swappiness=60\n")
    messages = [item["message"] for item in bad]
    assert any("vm.swappiness" in item for item in messages)
    assert any("tcp_rmem" in item for item in messages)


def test_sysctl_probe_cmd_quotes_keys_and_rejects_unsafe():
    cmd = sysctl_probe_cmd({"vm.swappiness": 10, "kernel.kptr_restrict": 2})
    assert "vm.swappiness" in cmd and "kernel.kptr_restrict" in cmd
    with pytest.raises(ValueError):
        sysctl_probe_cmd({"vm.swappiness; reboot": 1})


def test_kernel_blacklist_matches_template():
    modules = ["cramfs", "udf"]
    expected = kernel_blacklist_content(modules)
    rendered = _render("modprobe-blacklist.conf.j2", baseline_common_kernel_modules_blacklist=modules)
    assert rendered == expected
    assert "install cramfs /bin/true" in rendered and "blacklist udf" in rendered
    with pytest.raises(ValueError):
        kernel_blacklist_content(["udf; reboot"])


def test_chrony_and_ntpd_templates_render_nts_without_changing_defaults():
    base = {
        "baseline_common_ntp_pools": ["pool.example.com"],
        "baseline_common_ntp_servers": ["time-a.example.com"],
    }
    old_chrony = _render("chrony.conf.j2", **base)
    nts_chrony = _render("chrony.conf.j2", **base, baseline_common_ntp_nts_enabled=True)
    assert "pool pool.example.com iburst\n" in old_chrony
    assert "pool pool.example.com iburst nts\n" in nts_chrony
    assert "server time-a.example.com iburst nts\n" in nts_chrony
    old_ntp = _render("ntp.conf.j2", **base)
    nts_ntp = _render("ntp.conf.j2", **base, baseline_common_ntp_nts_enabled=True)
    assert "NTS is enabled" not in old_ntp
    assert "NTS is enabled" in nts_ntp


# --- S05a accounts / PAM ------------------------------------------------------------


PASSWD = {
    "root": ["x", "0", "0", "root", "/root", "/bin/bash"],
    "daemon": ["x", "2", "2", "daemon", "/sbin", "/sbin/nologin"],
    "alice": ["x", "1000", "1000", "Alice", "/home/alice", "/bin/bash"],
}
SHADOW = {
    "root": ["!", "20000", "0", "99999", "7", "", "", ""],
    "daemon": ["!", "20000", "0", "99999", "7", "", "", ""],
    "alice": ["$6$hash", "20000", "0", "99999", "7", "", "", ""],
}


def test_account_security_findings_detect_failures():
    clean = account_security_findings(PASSWD, SHADOW, True, True)
    assert clean == []
    empty = dict(SHADOW, alice=["", "20000", "0", "99999", "7", "", "", ""])
    assert any("empty password" in item["message"] for item in account_security_findings(PASSWD, empty))
    dup_passwd = dict(PASSWD, evil=["x", "0", "0", "evil", "/root", "/bin/bash"])
    assert any("duplicate UID 0" in item["message"] for item in account_security_findings(dup_passwd, SHADOW))
    bad_shell = dict(PASSWD, alice=["x", "1000", "1000", "Alice", "/home/alice", "/tmp/evil"])
    assert any("abnormal shell" in item["message"] for item in account_security_findings(bad_shell, SHADOW))
    unlocked_root = dict(SHADOW, root=["$6$hash", "20000", "0", "99999", "7", "", "", ""])
    assert any("root password is not locked" in item["message"] for item in account_security_findings(PASSWD, unlocked_root))
    unlocked_system = dict(SHADOW, daemon=["$6$hash", "20000", "0", "99999", "7", "", "", ""])
    assert any("system account password is not locked" in item["message"] for item in account_security_findings(PASSWD, unlocked_system))
    # 옵션을 끄면 잠금 검사는 건너뛴다.
    assert account_security_findings(PASSWD, unlocked_root, False, True) == []


def test_system_accounts_to_lock_only_unlocked_system_with_hash():
    shadow = dict(SHADOW, daemon=["$6$hash", "20000", "0", "99999", "7", "", "", ""])
    assert system_accounts_to_lock(PASSWD, shadow) == ["daemon"]
    # 이미 잠겼거나 비밀번호 해시가 없으면 건드리지 않는다.
    assert system_accounts_to_lock(PASSWD, SHADOW) == []


def test_managed_account_homes_skips_absent_and_unknown():
    accounts = [
        {"name": "alice", "state": "present"},
        {"name": "daemon", "state": "present"},
        {"name": "ghost", "state": "present"},
        {"name": "alice-old", "state": "absent"},
    ]
    assert managed_account_homes(PASSWD, accounts) == [
        {"name": "alice", "home": "/home/alice"},
        {"name": "daemon", "home": "/sbin"},
    ]


def test_pam_text_validator_and_templates():
    valid = "# comment\nauth required pam_faillock.so preauth\npassword requisite pam_pwhistory.so remember=5\n"
    assert validate_pam_text(valid) == []
    assert validate_pam_text("-password optional pam_gnome_keyring.so\n") == []
    assert validate_pam_text("bogus required pam_unix.so\n")
    assert validate_pam_text("auth required\n")
    assert validate_pam_text("auth [default=die pam_faillock.so\n")
    policy = {
        "baseline_common_pam_password_min_length": 14,
        "baseline_common_pam_password_min_class": 3,
        "baseline_common_pam_password_remember": 5,
        "baseline_common_pam_faillock_deny": 5,
        "baseline_common_pam_faillock_unlock_time": 900,
        "baseline_common_pam_faillock_fail_interval": 900,
    }
    pwq = _render("pwquality.conf.j2", **policy)
    assert "minlen = 14" in pwq and "minclass = 3" in pwq
    assert "remember = 5" in _render("pwhistory.conf.j2", **policy)
    flk = _render("faillock.conf.j2", **policy)
    assert "deny = 5" in flk and "unlock_time = 900" in flk


def test_pam_faillock_auth_adjusts_pam_unix_success_jump_idempotently():
    original = (
        "@include common-auth\n"
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_permit.so\n"
    )
    merged = pam_faillock_auth_text(original)
    lines = merged.splitlines()
    unix = next(i for i, line in enumerate(lines) if "pam_unix.so" in line)
    assert "success=2" in lines[unix]
    assert "pam_faillock.so preauth" in lines[unix - 1]
    assert "pam_faillock.so authfail" in lines[unix + 1]
    assert pam_faillock_auth_text(merged) == merged
    broken = original.replace("auth requisite pam_deny.so", "auth [default=die] pam_faillock.so authfail\n"
                                                             "auth requisite pam_deny.so")
    repaired = pam_faillock_auth_text(broken)
    assert "success=1" in repaired
    lines = repaired.splitlines()
    unix = next(i for i, line in enumerate(lines) if "pam_unix.so" in line)
    assert "pam_faillock.so authfail" in lines[unix + 1]
    assert pam_faillock_auth_text(repaired) == repaired


def test_pam_faillock_preserves_mfa_target_and_jump_semantics():
    def target_module(text: str) -> str:
        auth_lines = [
            line for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "@"))
            and line.split(None, 1)[0].lstrip("-") == "auth"
        ]
        unix_index = next(i for i, line in enumerate(auth_lines) if "pam_unix.so" in line)
        success = re.search(r"\bsuccess=(\d+)", auth_lines[unix_index])
        assert success
        return auth_lines[unix_index + 1 + int(success.group(1))].split()[2]

    mfa = (
        "auth required pam_faillock.so preauth\n"
        "auth [success=3 default=ignore] pam_unix.so\n"
        "auth [success=2 default=ignore] pam_sss.so\n"
        "auth [default=die] pam_faillock.so authfail\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_exec.so /bin/false\n"
        "auth required pam_permit.so\n"
    )
    merged = pam_faillock_auth_text(mfa)
    unix = next(line for line in merged.splitlines() if "pam_unix.so" in line)
    assert "success=3" in unix
    assert target_module(mfa) == target_module(merged) == "pam_exec.so"
    assert pam_faillock_auth_text(merged) == merged

    single = (
        "auth [success=1 default=ignore] pam_unix.so nullok\n"
        "auth requisite pam_deny.so\n"
        "auth required pam_exec.so /bin/false\n"
        "auth required pam_permit.so\n"
    )
    bundled = pam_faillock_auth_text(single)
    assert "success=2" in next(line for line in bundled.splitlines() if "pam_unix.so" in line)
    assert target_module(single) == target_module(bundled) == "pam_exec.so"
    assert pam_faillock_auth_text(bundled) == bundled


def test_pam_faillock_preserves_success_jump_when_target_is_outside_file():
    outside = (
        "auth [success=2 default=ignore] pam_unix.so nullok\n"
        "auth requisite pam_deny.so\n"
    )
    merged = pam_faillock_auth_text(outside)
    assert "success=3" in next(line for line in merged.splitlines() if "pam_unix.so" in line)
    assert "pam_faillock.so authfail" in [line for line in merged.splitlines() if "pam_faillock.so authfail" in line][0]
    with pytest.raises(ValueError):
        pam_faillock_auth_text(
            "auth [success=1 default=ignore] pam_unix.so nullok\n"
            "@include common-extra\n"
            "auth requisite pam_deny.so\n"
        )


def test_raw_helpers_cover_service_runlevels_core_cleanup_and_chrony_nts():
    disabled = raw_service_disabled_cmd("cups")
    assert "[0-6]:on" in disabled
    cleaned = raw_remove_lines("# keep\n*\thard\tcore\t0\nroot\tsoft\tnofile\t1\n", [r"^\s*\*\s+hard\s+core\s+"])
    assert "core" not in cleaned and "keep" in cleaned and "nofile" in cleaned
    guard = raw_chrony_nts_guard_cmd()
    assert "chronyd --version" in guard and "4" in guard and "NTS" in guard


def test_common_tasks_wire_new_options_and_sudo_default():
    main_text = (TASKS / "main.yml").read_text(encoding="utf-8")
    raw_text = (TASKS / "raw.yml").read_text(encoding="utf-8")
    main = list(_walk(yaml.safe_load(main_text)))
    preflight = list(_walk(yaml.safe_load((TASKS / "preflight.yml").read_text(encoding="utf-8"))))
    names = " ".join(str(task.get("name", "")) for task in [*main, *preflight])
    for spec_id in NEW_IDS:
        if spec_id in (
            "COMMON-091", "COMMON-092", "COMMON-093", "COMMON-094",
            "COMMON-100", "COMMON-101", "COMMON-102", "COMMON-103",
        ):
            continue
        assert spec_id in names, spec_id
    assert "import_tasks: preflight.yml" in main_text
    assert main_text.index("import_tasks: preflight.yml") < main_text.index("[COMMON-003]")
    sudo = next(task for task in main if str(task.get("name", "")).startswith("[COMMON-014]"))
    assert "baseline_security_sudo_nopasswd_accounts" in str(sudo["vars"])
    assert "baseline_security_sudo_require_password" in str(sudo["ansible.builtin.copy"]["content"])
    assert "NOPASSWD:ALL" in sudo["ansible.builtin.copy"]["content"]
    assert "'ALL'" in sudo["ansible.builtin.copy"]["content"]
    assert "baseline_security_sudo_nopasswd_accounts" in raw_text
    raw_tasks = list(_walk(yaml.safe_load(raw_text)))
    raw_names = " ".join(str(task.get("name", "")) for task in raw_tasks)
    for spec_id in (
        "COMMON-091", "COMMON-094", "COMMON-100", "COMMON-101",
        "COMMON-102", "COMMON-103",
    ):
        assert spec_id in raw_names, spec_id
    assert "baseline_common_epel_enabled" in raw_text
    assert "libpam-pwquality" in main_text
    assert "pam_faillock_auth_text" in main_text
    assert "/etc/security/limits.d/99-core.conf" in raw_text
    assert "raw_chrony_nts_guard_cmd" in raw_text
    assert "ansible_become_method" in main_text and "baseline_security_sudo_nopasswd_accounts" in main_text


def test_automatic_update_services_are_guarded_in_check_mode():
    tasks = list(_walk(yaml.safe_load((TASKS / "main.yml").read_text(encoding="utf-8"))))
    for service_name, probe_name in (
        ("Enable the dnf-automatic timer (RedHat)", "Find the dnf-automatic timer unit (RedHat, read-only)"),
        ("Enable unattended-upgrades (Debian)", "Find the unattended-upgrades service unit (Debian, read-only)"),
    ):
        service = next(task for task in tasks if task.get("name") == service_name)
        probe = next(task for task in tasks if task.get("name") == probe_name)
        when = service.get("when")
        assert probe.get("ansible.builtin.find"), probe_name
        assert "ansible_check_mode" in str(when), service_name
        assert probe.get("register") in str(when), service_name


def test_sudo_lockout_guard_requires_password_exception_for_current_admin():
    accounts = [{"name": "automation", "tier": "admin"}]
    assert sudo_lockout_required("automation", accounts, [], True, False)
    assert not sudo_lockout_required("automation", accounts, ["automation"], True, False)
    assert not sudo_lockout_required("automation", accounts, [], False, False)
    assert not sudo_lockout_required("automation", accounts, [], True, True)
    assert not sudo_lockout_required("root", accounts, [], True, False)
    assert not sudo_lockout_required("other", accounts, [], True, False)


# --- raw helpers --------------------------------------------------------------------


def test_raw_helpers_for_sudo_packages_services():
    assert raw_sudoers_line("baseline-admin") == "baseline-admin ALL=(ALL) NOPASSWD:ALL\n"
    assert raw_sudoers_line("baseline-admin", False) == "baseline-admin ALL=(ALL) ALL\n"
    assert raw_sudoers_line("baseline-admin", "False") == "baseline-admin ALL=(ALL) ALL\n"
    with pytest.raises(ValueError):
        raw_sudoers_line("bad name")
    remove = raw_yum_remove_cmd(["xinetd", "ypserv"])
    assert "rpm -q" in remove and "yum -y remove" in remove
    assert raw_yum_remove_cmd([]) == "true"
    disabled = raw_service_disabled_cmd("cups")
    assert "stop" in disabled and "disable" in disabled
