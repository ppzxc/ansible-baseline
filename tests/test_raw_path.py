"""Raw Provisioning Path(CentOS 6/7, ADR-0005): 헬퍼 계약, sentinel, 판별 분기, --check, 감사 키 집합.

헬퍼가 만든 셸 명령은 임시 디렉터리에서 로컬 ``sh``로 실제로 돌리고, 파일·모드·종료 코드만 본다.
바깥 명령(getent, yum, systemctl 등)은 PATH 앞의 가짜 스크립트로 바꾼다.
"""

from __future__ import annotations

import getpass
import grp
import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from ansible_collections.ppzxc.baseline.plugins.filter.raw_provisioning import FilterModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.raw_provisioning import (
    raw_authorized_key_cmd,
    raw_changed,
    raw_classify_os_path,
    raw_default_route_cmd,
    raw_exists_cmd,
    raw_exists_found,
    raw_firewalld_absent,
    raw_firewalld_cmd,
    raw_firewalld_failed,
    raw_firewalld_masquerade_off_cmd,
    raw_firewalld_plan,
    raw_firewalld_present,
    raw_group_cmd,
    raw_iptables_absent,
    raw_iptables_cmd,
    raw_limits_directives,
    raw_parse_default_route,
    raw_parse_os_release,
    raw_probe_cmd,
    raw_push_changed,
    raw_push_cmd,
    raw_read_cmd,
    raw_read_extract,
    raw_rm_cmd,
    raw_selinux_cmd,
    raw_service_cmd,
    raw_set_directives,
    raw_ssh_key_exists_cmd,
    raw_sudoers_line,
    raw_sysctl_directives,
    raw_sysctl_live_cmd,
    raw_timezone_cmd,
    raw_user_cmd,
    raw_yum_cmd,
)
from jinja2 import Environment, FileSystemLoader
from test_audit_rules import _shapes, _table

ROOT = Path(__file__).resolve().parent.parent
DETECT = ROOT / "playbooks" / "common" / "detect_raw_path.yml"
APPLY = ROOT / "playbooks" / "baseline_apply.yml"
OWNER = getpass.getuser()
GROUP = grp.getgrgid(os.getgid()).gr_name
CONTENT = "Port 22\nPermitRootLogin no\n"


def sh(cmd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, check=False)


def push(dest: Path, content: str = CONTENT, mode: str = "0640", validate: str = "true"):
    return sh(raw_push_cmd(content, str(dest), OWNER, GROUP, mode, validate))


def probe(dest: Path) -> str:
    return sh(raw_probe_cmd(str(dest))).stdout


def _stub_bin(tmp_path: Path, scripts: dict[str, str]) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in scripts.items():
        f = bindir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return bindir


def _run(bindir: Path, cmd: str) -> subprocess.CompletedProcess[str]:
    return sh(f"PATH={bindir}:$PATH; {cmd}")


# --- write-temp/validate/move ---------------------------------------------------


def test_failed_validation_preserves_original_and_removes_temp(tmp_path):
    dest = tmp_path / "sshd_config"
    dest.write_bytes(b"original\n")
    r = push(dest, validate="false")
    assert r.returncode != 0
    assert dest.read_bytes() == b"original\n"
    assert list(tmp_path.iterdir()) == [dest]


def test_successful_validation_replaces_content_and_mode(tmp_path):
    dest = tmp_path / "sshd_config"
    dest.write_bytes(b"original\n")
    r = push(dest, mode="0640")
    assert r.returncode == 0, r.stderr
    assert dest.read_text() == CONTENT
    assert stat.S_IMODE(dest.stat().st_mode) == 0o640
    assert list(tmp_path.iterdir()) == [dest]


def test_creates_missing_dest(tmp_path):
    dest = tmp_path / "new"
    assert push(dest).returncode == 0
    assert dest.read_text() == CONTENT


def test_temp_file_is_0600_when_validated(tmp_path):
    dest = tmp_path / "sshd_config"
    record = tmp_path / "mode.txt"
    r = push(dest, mode="0644", validate=f"stat -c %a %s > {record}")
    assert r.returncode == 0, r.stderr
    assert record.read_text().strip() == "600"


def test_validator_receives_the_pushed_content(tmp_path):
    dest = tmp_path / "sshd_config"
    seen = tmp_path / "seen.txt"
    assert push(dest, validate=f"cp %s {seen}").returncode == 0
    assert seen.read_text() == CONTENT


def test_content_with_shell_metacharacters_is_preserved(tmp_path):
    nasty = "a'b\"c $(echo x) `id` \\ ; | &\n\n  trailing  \n"
    dest = tmp_path / "f"
    assert push(dest, content=nasty).returncode == 0
    assert dest.read_text() == nasty


def test_restorecon_absent_or_failing_does_not_fail_task(tmp_path):
    dest = tmp_path / "f"
    bindir = _stub_bin(tmp_path, {"restorecon": "exit 1"})
    assert _run(bindir, raw_push_cmd(CONTENT, str(dest), OWNER, GROUP, "0600", "true")).returncode == 0
    assert dest.read_text() == CONTENT
    dest2 = tmp_path / "g"
    assert (
        sh("PATH=/usr/bin:/bin; {}".format(raw_push_cmd(CONTENT, str(dest2), OWNER, GROUP, "0600", "true"))).returncode
        == 0
    )


def test_sudoers_validation_failure_preserves_existing_file(tmp_path):
    dest = tmp_path / "90-baseline-admin"
    dest.write_bytes(b"old\n")
    r = sh(raw_push_cmd(raw_sudoers_line("baseline-admin"), str(dest), OWNER, GROUP, "0440", "false"))
    assert r.returncode != 0
    assert dest.read_bytes() == b"old\n"
    assert list(tmp_path.iterdir()) == [dest]


def test_sudoers_policy_rejected_by_visudo_keeps_existing_file(tmp_path):
    bindir = _stub_bin(tmp_path, {"visudo": "exit 1"})
    dest = tmp_path / "99-security-policy"
    dest.write_bytes(b"Defaults timestamp_timeout=15\n")
    r = _run(bindir, raw_push_cmd("Defaults bogus\n", str(dest), OWNER, GROUP, "0440", "visudo -cf %s"))
    assert r.returncode != 0
    assert dest.read_bytes() == b"Defaults timestamp_timeout=15\n"
    assert set(tmp_path.iterdir()) == {dest, bindir}


# --- changed/unchanged sentinel -----------------------------------------------------


def test_sentinel_unchanged_when_content_and_mode_match(tmp_path):
    dest = tmp_path / "f"
    push(dest, mode="0640")
    assert raw_push_changed(probe(dest), CONTENT, "0640") is False


def test_sentinel_changed_on_content_mismatch(tmp_path):
    dest = tmp_path / "f"
    push(dest, mode="0640")
    assert raw_push_changed(probe(dest), CONTENT + "x\n", "0640") is True


def test_sentinel_changed_on_mode_mismatch(tmp_path):
    dest = tmp_path / "f"
    push(dest, mode="0640")
    assert raw_push_changed(probe(dest), CONTENT, "0600") is True


def test_sentinel_changed_when_dest_absent_without_error(tmp_path):
    r = sh(raw_probe_cmd(str(tmp_path / "missing")))
    assert r.returncode == 0
    assert raw_push_changed(r.stdout, CONTENT, "0640") is True
    assert raw_push_changed(None, CONTENT, "0640") is True


def test_sentinel_detects_owner_group_drift(tmp_path):
    dest = tmp_path / "f"
    push(dest, mode="0640")
    p = probe(dest)
    assert raw_push_changed(p, CONTENT, "0640", OWNER, GROUP) is False
    assert raw_push_changed(p, CONTENT, "0640", "someone-else", GROUP) is True
    assert raw_push_changed(p, CONTENT, "0640", OWNER, "other-group") is True


def test_sentinel_ignores_banner_noise_around_probe(tmp_path):
    dest = tmp_path / "f"
    push(dest, mode="0640")
    noisy = "Welcome to legacy host\r\n" + probe(dest).replace("\n", "\r\n") + "motd\r\n"
    assert raw_push_changed(noisy, CONTENT, "0640") is False


def test_raw_changed_reads_marker_line_only():
    assert raw_changed("banner\r\n__RAW_CHANGED__\r\n") is True
    assert raw_changed("nothing\n") is False
    assert raw_changed(None) is False
    assert raw_changed("echo __RAW_CHANGED__ in banner text\n") is False


def test_read_roundtrips_content_despite_banner_noise(tmp_path):
    src = tmp_path / "sshd_config"
    src.write_text(CONTENT)
    out = sh(raw_read_cmd(str(src))).stdout
    noisy = "banner\r\n" + out.replace("\n", "\r\n") + "trailer\r\n"
    assert raw_read_extract(noisy).strip() == CONTENT.strip()


def test_read_of_missing_or_empty_file_is_none(tmp_path):
    assert raw_read_extract(sh(raw_read_cmd(str(tmp_path / "nope"))).stdout) is None
    empty = tmp_path / "empty"
    empty.write_text("")
    assert raw_read_extract(sh(raw_read_cmd(str(empty))).stdout) is None
    assert raw_read_extract(None) is None


def test_read_allow_empty_treats_missing_and_empty_file_as_first_provisioning(tmp_path):
    missing = sh(raw_read_cmd(str(tmp_path / "nope"))).stdout
    assert raw_read_extract(missing) is None
    assert raw_read_extract(missing, True) == ""
    assert raw_read_extract(None, True) is None


# --- lineinfile / sysctl / pam_limits equivalents --------------------------------------


def test_set_directives_replaces_or_appends_like_lineinfile():
    current = "#Port 22\nUsePAM yes\nPermitRootLogin yes\n"
    directives = [
        {"regexp": "^#?Port", "line": "Port 2222"},
        {"regexp": "^#?PermitRootLogin", "line": "PermitRootLogin no"},
        {"regexp": "^#?MaxAuthTries", "line": "MaxAuthTries 3"},
    ]
    out = raw_set_directives(current, directives)
    assert out == "Port 2222\nUsePAM yes\nPermitRootLogin no\nMaxAuthTries 3\n"
    assert raw_set_directives(out, directives) == out


def test_sysctl_directives_replace_or_append_in_sysctl_conf():
    current = "kernel.sysrq = 0\nvm.swappiness = 60\n# net.core.rmem_max = 1\n"
    directives = raw_sysctl_directives(
        {"vm.swappiness": 10, "net.core.rmem_max": 16777216, "net.ipv4.tcp_rmem": "4096 87380 16777216"}
    )
    out = raw_set_directives(current, directives)
    assert out == (
        "kernel.sysrq = 0\nvm.swappiness = 10\n# net.core.rmem_max = 1\n"
        "net.core.rmem_max = 16777216\nnet.ipv4.tcp_rmem = 4096 87380 16777216\n"
    )
    assert raw_set_directives(out, directives) == out


def test_limits_preserve_foreign_lines_and_are_a_fixed_point():
    limits = [
        {"domain": "*", "limit_type": "soft", "limit_item": "nofile", "value": 65535},
        {"domain": "*", "limit_type": "hard", "limit_item": "nproc", "value": "65535"},
    ]
    directives = raw_limits_directives(limits)
    current = "# custom\nbob\tsoft\tcore\t0\n*\tsoft\tnofile\t1024\n"
    out = raw_set_directives(current, directives)
    assert out == "# custom\nbob\tsoft\tcore\t0\n*\tsoft\tnofile\t65535\n*\thard\tnproc\t65535\n"
    assert raw_set_directives(out, directives) == out


def test_sudoers_line_is_newline_terminated_and_rejects_unsafe_names():
    assert raw_sudoers_line("baseline-admin") == "baseline-admin ALL=(ALL) NOPASSWD:ALL\n"
    with pytest.raises(ValueError):
        raw_sudoers_line("bad name\nroot")


def test_sysctl_live_values_are_aligned_when_drifted(tmp_path):
    log = tmp_path / "calls"
    (tmp_path / "state_vm.swappiness").write_text("60\n")
    (tmp_path / "state_net.ipv4.tcp_rmem").write_text("4096\t87380\t16777216\n")
    bindir = _stub_bin(
        tmp_path,
        {
            "sysctl": (
                f'case "$1" in -n) cat {tmp_path}/state_$2 2>/dev/null || exit 255;; '
                f'-w) echo "$2" >> {log}; k=${{2%%=*}}; echo "${{2#*=}}" > {tmp_path}/state_$k;; esac'
            ),
        },
    )
    settings = {"vm.swappiness": 10, "net.ipv4.tcp_rmem": "4096 87380 16777216", "net.ipv6.x": 1}
    r = _run(bindir, raw_sysctl_live_cmd(settings))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert log.read_text().splitlines() == ["vm.swappiness=10"]
    r = _run(bindir, raw_sysctl_live_cmd(settings))
    assert r.returncode == 0 and not raw_changed(r.stdout)


# --- accounts, keys, files ----------------------------------------------------------


def test_group_created_only_when_missing(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"getent": "exit 2", "groupadd": f'echo "groupadd $*" >> {log}'})
    r = _run(bindir, raw_group_cmd("ops", 1500))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert log.read_text().strip() == "groupadd -g 1500 ops"
    bindir = _stub_bin(tmp_path, {"getent": "echo ops:x:1500:"})
    r = _run(bindir, raw_group_cmd("ops", 1500))
    assert r.returncode == 0 and not raw_changed(r.stdout)


def test_group_gid_drift_is_corrected(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"getent": "echo ops:x:999:", "groupmod": f'echo "groupmod $*" >> {log}'})
    r = _run(bindir, raw_group_cmd("ops", 1500))
    assert raw_changed(r.stdout)
    assert log.read_text().strip() == "groupmod -g 1500 ops"


def test_group_failure_is_propagated(tmp_path):
    bindir = _stub_bin(tmp_path, {"getent": "exit 2", "groupadd": "exit 9"})
    r = _run(bindir, raw_group_cmd("ops", None))
    assert r.returncode != 0 and not raw_changed(r.stdout)


USER_STUBS = {"id": 'case "$1" in -u) echo 1000;; -gn) echo dev;; -nG) echo "dev wheel";; esac'}


def test_user_created_with_tier_options(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"getent": "exit 2", "useradd": f'echo "useradd $*" >> {log}'})
    r = _run(bindir, raw_user_cmd("ops", ["wheel", "docker"], "/bin/bash", "Ops", 1001, "present"))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert log.read_text().strip() == "useradd -m -g ops -G wheel,docker -s /bin/bash -c Ops -u 1001 ops"


def test_user_in_sync_is_unchanged(tmp_path):
    bindir = _stub_bin(
        tmp_path, dict(USER_STUBS, getent="echo dev:x:1000:1000:Ops:/home/dev:/bin/bash", usermod="exit 9")
    )
    r = _run(bindir, raw_user_cmd("dev", ["wheel"], "/bin/bash", "Ops", 1000, "present"))
    assert r.returncode == 0, r.stderr
    assert not raw_changed(r.stdout)


def test_user_drift_is_fixed_with_a_single_usermod(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(
        tmp_path,
        dict(USER_STUBS, getent="echo dev:x:1000:1000:Ops:/home/dev:/bin/sh", usermod=f'echo "usermod $*" >> {log}'),
    )
    r = _run(bindir, raw_user_cmd("dev", ["wheel", "docker"], "/bin/bash", None, None, "present"))
    assert raw_changed(r.stdout)
    assert log.read_text().splitlines() == ["usermod -s /bin/bash -a -G docker dev"]


def test_absent_user_is_removed_only_if_present(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"getent": "echo x:x:1:1::/h:/s", "userdel": f'echo "userdel $*" >> {log}'})
    r = _run(bindir, raw_user_cmd("old", [], "/bin/bash", None, None, "absent"))
    assert raw_changed(r.stdout)
    assert log.read_text().strip() == "userdel -r old"
    bindir = _stub_bin(tmp_path, {"getent": "exit 2"})
    r = _run(bindir, raw_user_cmd("old", [], "/bin/bash", None, None, "absent"))
    assert r.returncode == 0 and not raw_changed(r.stdout)


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc user@host-a"


def _key_env(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir()
    return home, _stub_bin(tmp_path, {"getent": f"echo {OWNER}:x:1:1::{home}:/bin/sh"})


def test_authorized_key_added_once(tmp_path):
    home, bindir = _key_env(tmp_path)
    cmd = raw_authorized_key_cmd(OWNER, KEY, "present")
    r = _run(bindir, cmd)
    assert r.returncode == 0, r.stderr
    assert raw_changed(r.stdout)
    f = home / ".ssh" / "authorized_keys"
    assert f.read_text() == KEY + "\n"
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    r = _run(bindir, cmd)
    assert r.returncode == 0 and not raw_changed(r.stdout)
    assert f.read_text() == KEY + "\n"


def test_authorized_key_appends_after_unterminated_line(tmp_path):
    home, bindir = _key_env(tmp_path)
    ssh = home / ".ssh"
    ssh.mkdir()
    (ssh / "authorized_keys").write_text("ssh-rsa AAAAother a@b")
    assert _run(bindir, raw_authorized_key_cmd(OWNER, KEY, "present")).returncode == 0
    assert (ssh / "authorized_keys").read_text() == "ssh-rsa AAAAother a@b\n" + KEY + "\n"


def test_authorized_key_revoked_only_when_present(tmp_path):
    home, bindir = _key_env(tmp_path)
    ssh = home / ".ssh"
    ssh.mkdir()
    keep = "ssh-rsa AAAAother a@b\n"
    (ssh / "authorized_keys").write_text(keep + KEY + "\n")
    cmd = raw_authorized_key_cmd(OWNER, KEY + " renamed-comment", "absent")
    r = _run(bindir, cmd)
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert (ssh / "authorized_keys").read_text() == keep
    assert list(ssh.iterdir()) == [ssh / "authorized_keys"]
    r = _run(bindir, cmd)
    assert r.returncode == 0 and not raw_changed(r.stdout)


def test_authorized_key_with_changed_comment_replaces_the_line(tmp_path):
    home, bindir = _key_env(tmp_path)
    ssh = home / ".ssh"
    ssh.mkdir()
    (ssh / "authorized_keys").write_text("ssh-rsa AAAAother a@b\n" + KEY + "\n")
    new = KEY.replace("user@host-a", "renamed@host-a")
    r = _run(bindir, raw_authorized_key_cmd(OWNER, new, "present"))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert (ssh / "authorized_keys").read_text() == "ssh-rsa AAAAother a@b\n" + new + "\n"
    assert list(ssh.iterdir()) == [ssh / "authorized_keys"]
    assert not raw_changed(_run(bindir, raw_authorized_key_cmd(OWNER, new, "present")).stdout)


def test_authorized_key_corrects_mode_of_existing_files(tmp_path):
    home, bindir = _key_env(tmp_path)
    ssh = home / ".ssh"
    ssh.mkdir()
    ssh.chmod(0o755)
    f = ssh / "authorized_keys"
    f.write_text(KEY + "\n")
    f.chmod(0o644)
    r = _run(bindir, raw_authorized_key_cmd(OWNER, KEY, "present"))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert stat.S_IMODE(ssh.stat().st_mode) == 0o700


def test_authorized_key_rejects_keys_without_blob_or_multiline():
    with pytest.raises(ValueError):
        raw_authorized_key_cmd("u", "not-a-key", "present")
    with pytest.raises(ValueError):
        raw_authorized_key_cmd("u", KEY + "\nssh-rsa AAAAx y", "present")


def test_rm_cmd_reports_change_only_when_file_existed(tmp_path):
    f = tmp_path / "x"
    f.write_text("a")
    r = sh(raw_rm_cmd(str(f)))
    assert r.returncode == 0 and raw_changed(r.stdout) and not f.exists()
    r = sh(raw_rm_cmd(str(f)))
    assert r.returncode == 0 and not raw_changed(r.stdout)


def test_exists_probe_round_trips_and_resolves_homes_with_getent(tmp_path):
    (tmp_path / "yes").write_text("x")
    paths = [str(tmp_path / "yes"), str(tmp_path / "no space")]
    res = sh(raw_exists_cmd(paths))
    assert res.returncode == 0
    assert raw_exists_found(res.stdout) == [paths[0]]
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text(KEY + "\n")
    bindir = _stub_bin(
        tmp_path, {"getent": f'case "$2" in alice) echo "alice:x:1:1::{home}:/bin/sh";; *) exit 2;; esac'}
    )
    res = _run(bindir, raw_ssh_key_exists_cmd(paths, ["alice", "nobody-here", "x; touch pwned"]))
    assert res.returncode == 0
    assert raw_exists_found(res.stdout) == [paths[0], str(home / ".ssh" / "authorized_keys")]
    assert not Path("pwned").exists()


# --- packages, services, timezone, SELinux ------------------------------------------------


def test_yum_installs_only_missing_packages(tmp_path):
    log = tmp_path / "calls"
    bindir = _stub_bin(
        tmp_path, {"rpm": 'case "$3" in curl) exit 0;; *) exit 1;; esac', "yum": f'echo "yum $*" >> {log}'}
    )
    r = _run(bindir, raw_yum_cmd(["curl", "git", "nc"]))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert log.read_text().strip() == "yum -y install git nc"
    bindir = _stub_bin(tmp_path, {"rpm": "exit 0", "yum": "exit 9"})
    r = _run(bindir, raw_yum_cmd(["curl"]))
    assert r.returncode == 0 and not raw_changed(r.stdout)


def test_yum_failure_is_propagated_but_optional_is_tolerated(tmp_path):
    bindir = _stub_bin(tmp_path, {"rpm": "exit 1", "yum": "exit 1"})
    assert _run(bindir, raw_yum_cmd(["git"])).returncode != 0
    r = _run(bindir, raw_yum_cmd(["bat"], optional=True))
    assert r.returncode == 0 and not raw_changed(r.stdout)


def _service_cmd(systemd: bool, start: bool = True) -> str:
    """The host running the tests may itself have systemctl; force the wanted branch."""
    cmd = raw_service_cmd("auditd", start)
    return cmd if systemd else cmd.replace("command -v systemctl", "false")


def _service_stubs(tmp_path: Path, systemd: bool, active: bool, enabled: bool) -> tuple[Path, Path]:
    log = tmp_path / "calls"

    def ok(flag: bool) -> str:
        return "exit 0" if flag else "exit 1"

    scripts = {
        "service": f'if [ "$2" = status ]; then {ok(active)}; fi; echo "service $*" >> {log}',
        "chkconfig": 'if [ "$1" = --list ]; then echo "$2 0:off 3:{}"; exit 0; fi; echo "chkconfig $*" >> {}'.format(
            "on" if enabled else "off", log
        ),
    }
    if systemd:
        scripts["systemctl"] = (
            f'case "$1" in is-active) {ok(active)};; is-enabled) {ok(enabled)};; *) echo "systemctl $*" >> {log};; esac'
        )
    return _stub_bin(tmp_path, scripts), log


@pytest.mark.parametrize("systemd", [True, False])
def test_service_started_and_enabled_only_when_needed(tmp_path, systemd):
    bindir, log = _service_stubs(tmp_path, systemd, active=False, enabled=False)
    r = _run(bindir, _service_cmd(systemd))
    assert r.returncode == 0 and raw_changed(r.stdout)
    calls = log.read_text()
    assert "start" in calls and ("enable" in calls or "chkconfig auditd on" in calls)


@pytest.mark.parametrize("systemd", [True, False])
def test_service_in_desired_state_is_unchanged(tmp_path, systemd):
    bindir, log = _service_stubs(tmp_path, systemd, active=True, enabled=True)
    r = _run(bindir, _service_cmd(systemd))
    assert r.returncode == 0 and not raw_changed(r.stdout)
    assert not log.exists()


@pytest.mark.parametrize("systemd", [True, False])
def test_service_without_start_only_enables(tmp_path, systemd):
    """baseline_*_live가 false면 현대 경로처럼 enable만 하고 띄우지 않는다."""
    bindir, log = _service_stubs(tmp_path, systemd, active=False, enabled=False)
    r = _run(bindir, _service_cmd(systemd, start=False))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert "start" not in log.read_text()


def test_service_start_failure_is_propagated(tmp_path):
    bindir = _stub_bin(tmp_path, {"systemctl": 'case "$1" in is-active) exit 1;; *) exit 1;; esac'})
    assert _run(bindir, raw_service_cmd("auditd")).returncode != 0


def test_sysv_service_enabled_at_boot_not_just_current_runlevel(tmp_path):
    bindir = _stub_bin(
        tmp_path,
        {
            "service": "exit 0",
            "chkconfig": 'if [ "$1" = --list ]; then echo "auditd 0:off 3:off"; exit 0; fi; echo "chkconfig $*" >> %s'
            % (tmp_path / "calls"),
        },
    )
    r = _run(bindir, raw_service_cmd("auditd").replace("command -v systemctl", "false"))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert "chkconfig auditd on" in (tmp_path / "calls").read_text()


def _tz_env(tmp_path: Path, current: str):
    zone = tmp_path / "zoneinfo"
    (zone / "Asia").mkdir(parents=True)
    (zone / "Asia" / "Seoul").write_text("seoul")
    (zone / "UTC").write_text("utc")
    local = tmp_path / "localtime"
    local.symlink_to(zone / current)
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"timedatectl": f'echo "timedatectl $*" >> {log}'})
    return zone, local, bindir, log


def test_timezone_set_only_when_it_differs(tmp_path):
    zone, local, bindir, log = _tz_env(tmp_path, "UTC")
    cmd = raw_timezone_cmd("Asia/Seoul", str(zone), str(local))
    r = _run(bindir, cmd)
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert log.read_text().strip() == "timedatectl set-timezone Asia/Seoul"
    log.unlink()
    local.unlink()
    local.symlink_to(zone / "Asia" / "Seoul")
    r = _run(bindir, cmd)
    assert r.returncode == 0 and not raw_changed(r.stdout) and not log.exists()


def test_timezone_unknown_zone_fails_and_unsafe_name_is_rejected(tmp_path):
    zone, local, bindir, log = _tz_env(tmp_path, "UTC")
    r = _run(bindir, raw_timezone_cmd("Mars/Base", str(zone), str(local)))
    assert r.returncode != 0 and not log.exists()
    for bad in ("UTC; reboot", "../etc/passwd"):
        with pytest.raises(ValueError):
            raw_timezone_cmd(bad)


def test_selinux_config_and_runtime_are_aligned_to_permissive(tmp_path):
    cfg = tmp_path / "selinux_config"
    cfg.write_text("# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n")
    log = tmp_path / "calls"
    bindir = _stub_bin(tmp_path, {"setenforce": f'echo "setenforce $*" >> {log}', "getenforce": "echo Enforcing"})
    cmd = raw_selinux_cmd("permissive", "targeted", str(cfg))
    r = _run(bindir, cmd)
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert cfg.read_text() == "# comment\nSELINUX=permissive\nSELINUXTYPE=targeted\n"
    assert log.read_text().strip() == "setenforce 0"
    log.unlink()
    bindir = _stub_bin(tmp_path, {"getenforce": "echo Permissive", "setenforce": f"echo x >> {log}"})
    r = _run(bindir, cmd)
    assert r.returncode == 0 and not raw_changed(r.stdout) and not log.exists()


def test_selinux_appends_missing_keys_and_tolerates_absent_subsystem(tmp_path):
    cfg = tmp_path / "selinux_config"
    cfg.write_text("SELINUX=permissive\n")
    bindir = _stub_bin(tmp_path, {})

    def no_rt(c: str) -> str:
        return c.replace("command -v getenforce", "false")

    r = _run(bindir, no_rt(raw_selinux_cmd("permissive", "targeted", str(cfg))))
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert cfg.read_text() == "SELINUX=permissive\nSELINUXTYPE=targeted\n"
    missing = tmp_path / "nope"
    r = _run(bindir, no_rt(raw_selinux_cmd("permissive", "targeted", str(missing))))
    assert r.returncode == 0 and not raw_changed(r.stdout) and not missing.exists()


def test_selinux_rejects_unsafe_input():
    with pytest.raises(ValueError):
        raw_selinux_cmd("bogus", "targeted")
    with pytest.raises(ValueError):
        raw_selinux_cmd("permissive", "targeted; reboot")


# --- iptables (CentOS 6) ------------------------------------------------------------------


def _iptables_stub(tmp_path: Path, listing: list[str], list_rc: int = 0) -> tuple[Path, Path]:
    log = tmp_path / "calls"
    lines = " ".join(f"'{ln}'" for ln in listing)
    body = f'case "$1" in -S) printf "%s\\n" {lines}; exit {list_rc};; *) echo "iptables $*" >> {log};; esac'
    return _stub_bin(tmp_path, {"iptables": body}), log


def test_iptables_probe_reports_present_absent_and_error(tmp_path):
    bindir, _ = _iptables_stub(tmp_path, ["-P INPUT ACCEPT", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"])
    present = _run(bindir, raw_iptables_cmd(22, "tcp", None, "probe"))
    absent = _run(bindir, raw_iptables_cmd(80, "tcp", None, "probe"))
    assert not raw_iptables_absent(present.stdout) and "present" in present.stdout
    assert raw_iptables_absent(absent.stdout)
    bindir, _ = _iptables_stub(tmp_path, [], list_rc=1)
    broken = _run(bindir, raw_iptables_cmd(22, "tcp", None, "probe"))
    assert raw_iptables_absent(broken.stdout) is False and "error" in broken.stdout


def test_iptables_probe_matches_normalized_source_rule(tmp_path):
    bindir, _ = _iptables_stub(
        tmp_path,
        [
            "-A INPUT -s 198.51.100.3/32 -p tcp -m tcp --dport 22 -j ACCEPT",
            "-A INPUT -s 203.0.113.0/24 -p udp -m udp --dport 53 -j ACCEPT",
        ],
    )
    for src, port, proto, absent in (
        ("198.51.100.3", 22, "tcp", False),
        ("198.51.100.3/32", 22, "tcp", False),
        ("203.0.113.5/24", 53, "udp", False),
        ("198.51.100.4", 22, "tcp", True),
        (None, 22, "tcp", True),
    ):
        r = _run(bindir, raw_iptables_cmd(port, proto, src, "probe"))
        assert raw_iptables_absent(r.stdout) is absent, (src, port, proto, r.stdout)


def test_iptables_insert_puts_rule_at_top_and_failure_propagates(tmp_path):
    bindir, log = _iptables_stub(tmp_path, [])
    r = _run(bindir, raw_iptables_cmd(8080, "tcp", "203.0.113.0/24", "insert"))
    assert r.returncode == 0
    assert log.read_text().strip() == "iptables -I INPUT 1 -s 203.0.113.0/24 -p tcp -m tcp --dport 8080 -j ACCEPT"
    bindir = _stub_bin(tmp_path, {"iptables": "exit 3"})
    assert _run(bindir, raw_iptables_cmd(8080, "tcp", None, "insert")).returncode != 0


def test_iptables_rejects_unsafe_input():
    for args in ((22, "icmp", None), ("22; rm -rf /", "tcp", None), (22, "tcp", "192.0.2.4; id"), (70000, "tcp", None)):
        with pytest.raises(ValueError):
            raw_iptables_cmd(*args, "probe")


# --- firewalld (CentOS 7) -----------------------------------------------------------------

FWD_STUB = r"""#!/bin/sh
# stateful firewall-cmd stub: state file holds one "zone|kind|value" per line
db="$FWD_DB"; zone=""; act=""; kind=""; val=""
for a in "$@"; do case "$a" in
  --permanent) ;;
  --zone=*) zone="${a#--zone=}" ;;
  --get-zones) echo "public work external dmz"; exit 0 ;;
  --get-zone-of-interface=*) v="${a#*=}"; z=$(grep "|interface|$v$" "$db" | cut -d'|' -f1); echo "${z:-no zone}"; [ -n "$FWD_ERR" ] && exit 5; exit 0 ;;
  --query-*|--add-*|--remove-*|--change-*) rest="${a#--}"; act="${rest%%-*}"; rest="${rest#*-}"; kind="${rest%%=*}"; val="${a#*=}" ;;
esac; done
[ -n "$FWD_ERR" ] && exit 5
case "$act" in
  query) if [ "$kind" = masquerade ]; then grep -qx "$zone|masquerade|" "$db"; exit $?; fi
         grep -qxF "$zone|$kind|$val" "$db"; exit $? ;;
  add) grep -qxF "$zone|$kind|$val" "$db" || echo "$zone|$kind|$val" >> "$db" ;;
  change) grep -v "|interface|$val$" "$db" > "$db.n"; mv "$db.n" "$db"; echo "$zone|interface|$val" >> "$db" ;;
  remove) grep -vxF "$zone|$kind|$val" "$db" > "$db.n"; mv "$db.n" "$db"; [ "$kind" = masquerade ] && { grep -vx "$zone|masquerade|" "$db" > "$db.n"; mv "$db.n" "$db"; } ;;
esac
exit 0
"""


def _fwd_env(tmp_path: Path, state: str = "") -> tuple[Path, Path]:
    db = tmp_path / "fwd.db"
    db.write_text(state)
    bindir = _stub_bin(tmp_path, {})
    stub = bindir / "firewall-cmd"
    stub.write_text(FWD_STUB)
    stub.chmod(0o755)
    return db, bindir


def _fwd_run(bindir: Path, db: Path, cmd: str, err: bool = False) -> subprocess.CompletedProcess[str]:
    return sh(
        "PATH={}:$PATH; FWD_DB={}; export FWD_DB; {}{}".format(
            bindir, db, "FWD_ERR=1; export FWD_ERR; " if err else "", cmd
        )
    )


def test_firewalld_probe_reports_present_absent_and_error(tmp_path):
    db, bindir = _fwd_env(tmp_path, "work|source|198.51.100.0/24\npublic|interface|eth0\n")
    for rule, present in (
        ({"kind": "source", "zone": "work", "value": "198.51.100.0/24"}, True),
        ({"kind": "source", "zone": "work", "value": "203.0.113.0/24"}, False),
        ({"kind": "interface", "zone": "public", "value": "eth0"}, True),
        ({"kind": "interface", "zone": "drop", "value": "eth0"}, False),
        ({"kind": "interface", "zone": "drop", "value": "eth9"}, False),
    ):
        r = _fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe"))
        assert r.returncode == 0
        assert raw_firewalld_present(r.stdout) is present and raw_firewalld_absent(r.stdout) is (not present)
    rule = {"kind": "service", "zone": "public", "value": "http"}
    r = _fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe"), err=True)
    assert r.returncode == 0 and raw_firewalld_failed(r.stdout)
    assert raw_firewalld_failed("") and raw_firewalld_failed(None) and not raw_firewalld_present("")


def test_firewalld_runtime_probe_skips_the_permanent_flag(tmp_path):
    db, bindir = _fwd_env(tmp_path, "public|service|http\n")
    rule = {"kind": "service", "zone": "public", "value": "http"}
    assert raw_firewalld_present(_fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe-runtime")).stdout)
    assert "--permanent" not in raw_firewalld_cmd(rule, "probe-runtime")
    assert "--permanent" in raw_firewalld_cmd(rule, "probe")
    assert raw_firewalld_absent(
        _fwd_run(bindir, db, raw_firewalld_cmd(dict(rule, value="https"), "probe-runtime")).stdout
    )


def test_firewalld_add_remove_round_trip_and_rich_rule(tmp_path):
    db, bindir = _fwd_env(tmp_path)
    for rule in (
        {"kind": "port", "zone": "dmz", "value": "9100/tcp"},
        {"kind": "service", "zone": "public", "value": "https"},
        {"kind": "source", "zone": "work", "value": "203.0.113.0/24"},
    ):
        assert _fwd_run(bindir, db, raw_firewalld_cmd(rule, "add")).returncode == 0
        assert raw_firewalld_present(_fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe")).stdout)
        assert _fwd_run(bindir, db, raw_firewalld_cmd(rule, "remove")).returncode == 0
        assert raw_firewalld_absent(_fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe")).stdout)
    rich = {"kind": "rich-rule", "zone": "public", "value": "203.0.113.5", "port": 22}
    cmd = raw_firewalld_cmd(rich, "remove")
    assert 'rule family="ipv4" source address="203.0.113.5" port port="22" protocol="tcp" accept' in cmd.replace(
        "'", ""
    )
    assert _fwd_run(bindir, db, cmd).returncode == 0


def test_firewalld_rejects_unsafe_input():
    bad = (
        {"kind": "service", "zone": "public", "value": "http; reboot"},
        {"kind": "service", "zone": "pub lic", "value": "http"},
        {"kind": "port", "zone": "dmz", "value": "70000/tcp"},
        {"kind": "port", "zone": "dmz", "value": "80/icmp"},
        {"kind": "source", "zone": "work", "value": "192.0.2.4; id"},
        {"kind": "rich-rule", "zone": "public", "value": "192.0.2.4", "port": "22; id"},
        {"kind": "rich-rule", "zone": "public", "value": "192.0.2.4", "port": 22, "proto": "icmp"},
        {"kind": "rich-rule", "zone": "public", "value": "2001:db8::/32", "port": 22},
        {"kind": "interface", "zone": "public", "value": "eth0 && id"},
        {"kind": "bogus", "zone": "public", "value": "x"},
    )
    for rule in bad:
        with pytest.raises(ValueError):
            raw_firewalld_cmd(rule, "probe")
    with pytest.raises(ValueError):
        raw_firewalld_cmd({"kind": "service", "zone": "public", "value": "http"}, "flush")


def _plan(**over):
    cfg = {
        "interface": "eth0",
        "interface_zone": "public",
        "source_zone": "work",
        "ssh_port": 22,
        "ssh_allowed_source_ips": [],
        "stale_source_ips": [],
        "allowed_services": ["http", "https"],
        "allowed_tcp_ports": ["22", "8080"],
        "monitoring_subnets": [],
        "dmz_ports": ["9100/tcp"],
        "internal_subnets": ["192.0.2.0/24"],
        "internal_ports": [],
    }
    cfg.update(over)
    return raw_firewalld_plan(cfg)


def test_firewalld_plan_orders_removals_first_and_mirrors_module_conditions():
    plan = _plan(ssh_allowed_source_ips=["203.0.113.1"], stale_source_ips=["198.51.100.7"])
    states = [r["state"] for r in plan]
    assert states == sorted(states, key=lambda s: s != "disabled")
    keyset = {(r["state"], r["kind"], r["zone"], r["value"]) for r in plan}
    assert ("disabled", "service", "public", "cockpit") in keyset
    assert ("disabled", "source", "trusted", "198.51.100.7") in keyset
    assert ("enabled", "source", "work", "203.0.113.1") in keyset
    assert ("enabled", "service", "work", "ssh") in keyset
    assert ("enabled", "port", "work", "8080/tcp") in keyset
    assert ("enabled", "port", "work", "22/tcp") not in keyset
    assert ("disabled", "interface", "drop", "eth0") in keyset and ("enabled", "interface", "public", "eth0") in keyset
    ing = _plan(
        ssh_allowed_source_ips=["203.0.113.1"],
        ingress_rules=[{"port": 53, "proto": "udp", "sources": ["198.51.100.0/24"]}],
    )
    assert any(
        r["kind"] == "rich-rule" and r["zone"] == "work" and r["proto"] == "udp" and r["state"] == "enabled"
        for r in ing
    )
    plain = {(r["state"], r["kind"], r["zone"], r["value"]) for r in _plan()}
    assert ("enabled", "port", "public", "8080/tcp") in plain
    assert not any(k[2] == "public" and k[1] == "service" and k[0] == "disabled" for k in plain)
    assert ("enabled", "source", "internal", "192.0.2.0/24") in plain and (
        "enabled",
        "port",
        "dmz",
        "9100/tcp",
    ) in plain
    assert not any(r["state"] == "disabled" for r in _plan(interface_zone="drop") if r["kind"] == "interface")


def test_firewalld_plan_unbinds_drop_zone_interfaces_from_the_shared_list():
    plan = _plan(interface="enp2s0", drop_unbind_interfaces=["bond0", "eno1", "eno2", "enp2s0"])
    unbound = [r["value"] for r in plan if (r["state"], r["kind"], r["zone"]) == ("disabled", "interface", "drop")]
    assert unbound == ["enp2s0", "bond0", "eno1", "eno2"]


def test_firewalld_plan_applies_then_second_run_is_unchanged(tmp_path):
    db, bindir = _fwd_env(tmp_path, "drop|interface|eth0\ntrusted|source|203.0.113.1\n")
    plan = _plan(ssh_allowed_source_ips=["203.0.113.1"], stale_source_ips=["203.0.113.1"])

    def one_pass() -> int:
        changed = 0
        for rule in plan:
            out = _fwd_run(bindir, db, raw_firewalld_cmd(rule, "probe")).stdout
            if (rule["state"] == "enabled" and raw_firewalld_absent(out)) or (
                rule["state"] == "disabled" and raw_firewalld_present(out)
            ):
                mode = "add" if rule["state"] == "enabled" else "remove"
                assert _fwd_run(bindir, db, raw_firewalld_cmd(rule, mode)).returncode == 0
                changed += 1
        return changed

    assert one_pass() > 0
    lines = set(db.read_text().split())
    assert "work|source|203.0.113.1" in lines and "public|interface|eth0" in lines
    assert "trusted|source|203.0.113.1" not in lines and "drop|interface|eth0" not in lines
    assert one_pass() == 0


def test_firewalld_masquerade_removed_only_outside_external(tmp_path):
    db, bindir = _fwd_env(tmp_path, "public|masquerade|\nexternal|masquerade|\n")
    cmd = raw_firewalld_masquerade_off_cmd()
    r = _fwd_run(bindir, db, cmd)
    assert r.returncode == 0 and raw_changed(r.stdout)
    assert db.read_text().split() == ["external|masquerade|"]
    r = _fwd_run(bindir, db, cmd)
    assert r.returncode == 0 and not raw_changed(r.stdout)


# --- detection ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stdout, distribution, major, version",
    [
        ("CentOS release 6.10 (Final)\n", "CentOS", "6", "6.10"),
        ("CentOS Linux release 7.9.2009 (Core)\n", "CentOS", "7", "7.9.2009"),
        ("Red Hat Enterprise Linux Server release 7.9 (Maipo)\r\n", "RedHat", "7", "7.9"),
        ("Welcome to legacy box\nCentOS release 6.5 (Final)\n", "CentOS", "6", "6.5"),
        ("Banner: policy release 1.0\nCentOS release 6.5 (Final)\n", "CentOS", "6", "6.5"),
    ],
)
def test_raw_os_release_yields_distribution_and_major_version(stdout, distribution, major, version):
    assert raw_parse_os_release(stdout) == {"distribution": distribution, "major_version": major, "version": version}


@pytest.mark.parametrize(
    "stdout", ["", "cat: /etc/redhat-release: No such file or directory\n", "Rocky Linux release 9.4\n"]
)
def test_unparseable_raw_os_release_is_rejected(stdout):
    with pytest.raises(ValueError):
        raw_parse_os_release(stdout)


@pytest.mark.parametrize(
    "stdout, expected",
    [
        ("CentOS release 6.10 (Final)\n", "legacy_el6"),
        ("CentOS Linux release 7.9.2009 (Core)\n", "legacy_el7"),
        ("Red Hat Enterprise Linux Server release 7.9 (Maipo)\r\n", "legacy_el7"),
        ("Red Hat Enterprise Linux release 6.10 (Santiago)\n", "legacy_el6"),
        ("Welcome to legacy box\nCentOS release 6.5 (Final)\n", "legacy_el6"),
        ("Rocky Linux release 9.3 (Blue Onyx)\n", "modern"),
        ("Red Hat Enterprise Linux release 9.2 (Plow)\n", "modern"),
        ("CentOS Stream release 9\n", "modern"),
        ("cat: /etc/redhat-release: No such file or directory\n", "modern"),
        ("", "modern"),
        (None, "modern"),
    ],
)
def test_raw_classify_os_path(stdout, expected):
    assert raw_classify_os_path(stdout) == expected


def test_default_route_facts_are_parsed_for_raw_hosts(tmp_path):
    bindir = _stub_bin(tmp_path, {"ip": 'echo "192.0.2.1 via 198.51.100.254 dev enp2s0  src 198.51.100.59 uid 0"'})
    out = _run(bindir, raw_default_route_cmd()).stdout
    assert raw_parse_default_route(out) == {
        "interface": "enp2s0",
        "gateway": "198.51.100.254",
        "address": "198.51.100.59",
    }
    assert raw_parse_default_route("") == {}
    assert raw_parse_default_route("garbage\n") == {}


def test_argless_command_filters_accept_the_jinja_piped_value():
    """`{{ '' | ppzxc.baseline.raw_xxx_cmd }}` passes the piped value as the first argument."""
    filters = FilterModule().filters()
    for name in ("raw_firewalld_masquerade_off_cmd", "raw_default_route_cmd"):
        assert filters[name]("")


def _jinja() -> Environment:
    """Ansible 필터 중 이 파일이 쓰는 것만 흉내 낸 Jinja 환경. 컬렉션 필터는 FQCN 이름으로 건다."""

    def to_bool(v):
        return v if isinstance(v, bool) else str(v).strip().lower() in ("true", "1", "yes", "on", "y")

    env = Environment(loader=FileSystemLoader(str(ROOT / "roles" / "security" / "templates")), trim_blocks=True)
    env.keep_trailing_newline = True
    env.filters.update({"ppzxc.baseline." + k: v for k, v in FilterModule().filters().items()})
    env.filters.update(
        {
            "bool": to_bool,
            "to_json": json.dumps,
            "from_json": json.loads,
            "dict2items": lambda d: [{"key": k, "value": v} for k, v in d.items()],
            "flatten": lambda xs: [y for x in xs for y in (x if isinstance(x, list) else [x])],
        }
    )
    return env


def _detect_tasks() -> list[dict]:
    return list(_walk(yaml.safe_load(DETECT.read_text(encoding="utf-8"))))


def _effective_expr() -> str:
    task = next(t for t in _detect_tasks() if "baseline_raw_path" in (t.get("ansible.builtin.set_fact") or {}))
    return task["ansible.builtin.set_fact"]["baseline_raw_path"]


CENTOS6, CENTOS7, ROCKY9 = (
    "CentOS release 6.10 (Final)",
    "CentOS Linux release 7.9.2009 (Core)",
    "Rocky Linux release 9.4",
)


@pytest.mark.parametrize(
    "ctx, expected",
    [
        ({"_baseline_raw_os_release": {"stdout": CENTOS6}}, "True"),
        ({"_baseline_raw_os_release": {"stdout": CENTOS7}}, "True"),
        ({"_baseline_raw_os_release": {"stdout": ROCKY9}}, "False"),
        ({"_baseline_raw_os_release": {"stdout": "Ubuntu 24.04"}}, "False"),
        ({"_baseline_raw_os_release": {"stdout": ""}}, "False"),
        ({"_baseline_raw_os_release": {}}, "False"),
        ({"raw_provisioning_path": False, "_baseline_raw_os_release": {"stdout": CENTOS7}}, "False"),
        ({"raw_provisioning_path": "false", "_baseline_raw_os_release": {"stdout": CENTOS6}}, "False"),
        ({"raw_provisioning_path": True, "_baseline_raw_os_release": {"stdout": ROCKY9}}, "True"),
        ({"raw_provisioning_path": None, "_baseline_raw_os_release": {"stdout": CENTOS6}}, "True"),
        ({"raw_provisioning_path": "", "_baseline_raw_os_release": {"stdout": ROCKY9}}, "False"),
    ],
)
def test_explicit_raw_provisioning_path_wins_over_release_detection(ctx, expected):
    assert _jinja().from_string(_effective_expr()).render(**ctx).strip() == expected


def test_detection_probes_are_read_only_and_run_under_check():
    raws = [t for t in _detect_tasks() if "ansible.builtin.raw" in t]
    assert len(raws) == 2
    for t in raws:
        assert t["check_mode"] is False and t["failed_when"] is False and t["changed_when"] is False
        assert t["become"] is False
    assert "/etc/redhat-release" in raws[0]["ansible.builtin.raw"]


def test_detection_gathers_facts_only_off_the_raw_path_and_is_the_only_reader_of_the_inventory_flag():
    setup = next(t for t in _detect_tasks() if "ansible.builtin.setup" in t)
    assert setup["when"] == "not (baseline_raw_path | bool)"
    readers = [
        p.relative_to(ROOT)
        for p in [*ROOT.glob("roles/**/*.yml"), *ROOT.glob("playbooks/**/*.yml")]
        if "raw_provisioning_path" in p.read_text(encoding="utf-8")
    ]
    assert readers == [DETECT.relative_to(ROOT)]


# --- this repo's raw tasks, handlers and apply play -----------------------------------------


def _walk(tasks):
    for t in tasks or []:
        yield t
        for key in ("block", "rescue", "always"):
            yield from _walk(t.get(key))


def _load(path: str) -> list[dict]:
    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))


RAW_FILES = ("roles/common/tasks/raw.yml", "roles/security/tasks/raw.yml")
HANDLER_FILES = ("roles/common/handlers/main.yml", "roles/security/handlers/main.yml")


def _raw_tasks() -> list[dict]:
    return [t for f in RAW_FILES for t in _walk(_load(f)) if "ansible.builtin.raw" in t]


def _raw_handlers() -> dict[str, dict]:
    return {h["name"]: h for f in HANDLER_FILES for h in _load(f) if "ansible.builtin.raw" in h}


def test_raw_tasks_declare_change_control_and_never_override_check_mode():
    tasks = _raw_tasks()
    assert len(tasks) > 40
    for t in [*tasks, *_raw_handlers().values()]:
        assert "changed_when" in t and "failed_when" in t, t["name"]
        assert "check_mode" not in t, t["name"]
        assert t["name"].endswith("(raw)") or ", raw)" in t["name"], t["name"]
    for f in RAW_FILES:
        for block in _walk(_load(f)):
            assert "check_mode" not in block, block.get("name")


def test_raw_tasks_notify_only_raw_handlers_gated_on_the_raw_path():
    handlers = _raw_handlers()
    notified = {t["notify"] for t in _raw_tasks() if "notify" in t}
    assert notified == {
        "Apply sysctl (raw)",
        "Restart ntpd (raw)",
        "Restart chrony (raw)",
        "Restart sshd (raw)",
        "Restart fail2ban (raw)",
        "Reload firewalld (raw)",
        "Load audit rules (raw)",
    }
    for name in notified:
        assert "baseline_raw_path" in str(handlers[name]["when"]), name
    # 현대 핸들러는 raw 태스크가 알리지 않으므로 python 없는 호스트에서 돌 일이 없다.
    modern = {h["name"] for f in HANDLER_FILES for h in _load(f) if "ansible.builtin.raw" not in h}
    assert not notified & modern


def _blocks_with(path: str, prefixes: tuple[str, ...]) -> list[dict]:
    return [
        b for b in _walk(_load(path)) if any(str(c.get("name", "")).startswith(prefixes) for c in b.get("block") or [])
    ]


@pytest.mark.parametrize(
    "path, major, prefixes",
    [
        ("roles/common/tasks/raw.yml", 6, ("[COMMON-041]", "[COMMON-042]", "[COMMON-043]", "[COMMON-044]")),
        ("roles/security/tasks/raw.yml", 6, ("[SEC-037]", "[SEC-038]", "[SEC-039]", "[SEC-040]")),
        ("roles/common/tasks/raw.yml", 7, tuple(f"[COMMON-{n:03d}]" for n in range(45, 50))),
        (
            "roles/security/tasks/raw.yml",
            7,
            ("[SEC-042]", "[SEC-043]", "[SEC-045]", "[SEC-046]", "[SEC-047]", "[SEC-048]", "[SEC-050]"),
        ),
        ("roles/security/tasks/raw.yml", 7, ("[SEC-041]",)),
    ],
)
def test_centos6_and_centos7_only_blocks_are_gated_by_major_version(path, major, prefixes):
    blocks = _blocks_with(path, prefixes)
    assert len(blocks) == 1
    when = " ".join(blocks[0]["when"])
    assert f"== {major}" in when and "'distribution']" in when
    assert {c["name"].split("]")[0] + "]" for c in blocks[0]["block"]} == set(prefixes)


def test_firewall_raw_tasks_respect_firewall_unmanaged():
    outer = [
        b for b in _load("roles/security/tasks/raw.yml") if "_baseline_security_opt_firewall_managed" in str(b.get("when"))
    ]
    assert len(outer) == 1
    inner = {t["name"] for t in _walk(outer[0]["block"]) if "ansible.builtin.raw" in t}
    assert {n.split("]")[0] + "]" for n in inner} >= {"[SEC-037]", "[SEC-038]", "[SEC-042]", "[SEC-047]"}


def test_raw_tasks_reuse_the_modern_values_and_templates():
    sec_modern = list(_walk(_load("roles/security/tasks/main.yml")))
    sec_raw = list(_walk(_load("roles/security/tasks/raw.yml")))
    sec001 = next(t for t in sec_modern if t["name"].startswith("[SEC-001]"))
    sec025 = next(t for t in sec_raw if t["name"].startswith("[SEC-025]"))
    assert sec001["loop"] == "{{ _baseline_security_ssh_directives }}"
    assert "_baseline_security_ssh_directives" in sec025["vars"]["_content"]
    assert "sshd -t -f %s" in sec025["ansible.builtin.raw"]
    sudo = next(t for t in sec_raw if t["name"].startswith("[SEC-027]"))
    assert "visudo -cf %s" in sudo["ansible.builtin.raw"] and "'0440'" in sudo["ansible.builtin.raw"]
    for path, template, count in (
        ("roles/common/tasks/raw.yml", "aliases.sh.j2", 1),
        ("roles/common/tasks/raw.yml", "node-env.j2", 2),
        ("roles/common/tasks/raw.yml", "chrony.conf.j2", 1),
        ("roles/common/tasks/raw.yml", "ntp.conf.j2", 1),
        ("roles/security/tasks/raw.yml", "fail2ban-sshd.local.j2", 1),
        ("roles/security/tasks/raw.yml", "audit.rules.j2", 1),
    ):
        assert (ROOT / path).read_text(encoding="utf-8").count(f"'{template}'") == count, template
    accounts = (ROOT / "roles/common/tasks/raw.yml").read_text(encoding="utf-8")
    # target_removed_users가 합쳐진 목록이라야 현대 경로처럼 지울 계정도 지운다.
    assert "_baseline_common_accounts" in accounts and not re.search(r"(?<!_)baseline_common_accounts", accounts)


def test_apply_play_detects_first_and_imports_each_role_per_path():
    play = _load("playbooks/baseline_apply.yml")[0]
    assert play["gather_facts"] is False
    tasks = play["tasks"]
    detect = next(
        i for i, t in enumerate(tasks) if t.get("ansible.builtin.import_tasks") == "common/detect_raw_path.yml"
    )
    assert tasks[detect]["tags"] == ["always"]
    roles = [(t["ansible.builtin.import_role"], t["when"]) for t in tasks if "ansible.builtin.import_role" in t]
    assert all(i > detect for i, t in enumerate(tasks) if "ansible.builtin.import_role" in t)
    raw = {r["name"] for r, w in roles if r.get("tasks_from") == "raw"}
    assert raw == {"common", "security"}
    for r, when in roles:
        conditions = when if isinstance(when, list) else [when]
        if r.get("tasks_from") == "raw":
            assert "baseline_raw_path | bool" in conditions, r
        else:
            assert "not (baseline_raw_path | bool)" in conditions, r
    assert [r["name"] for r, _ in roles][:6] == [
        "common",
        "common",
        "docker_engine",
        "security",
        "security",
        "access_security",
    ]
    assert {r.get("tasks_from") for r, _ in roles if r["name"] == "security"} >= {"raw", "integrity.yml", "compliance.yml"}


def test_docker_engine_is_off_on_the_raw_path_even_standalone():
    docker = (ROOT / "roles/docker_engine/vars/main.yml").read_text(encoding="utf-8")
    assert "not (baseline_raw_path | default(false) | bool)" in docker
    for t in _walk(_load("roles/docker_engine/tasks/main.yml")):
        if "RedHat" in str(t.get("when")):
            assert "_baseline_docker_engine_supported" in str(t["when"]), t["name"]


# --- raw audit rules use the fixed watch key table -------------------------------------------


def test_raw_audit_rules_have_the_key_set_of_the_watch_key_table():
    """raw 경로의 SEC-097/093/095 거르기 식을 그대로 평가해 audit.rules.j2를 렌더링하고, 키와 규칙 모양을 고정 표와 견준다."""
    raw = list(_walk(_load("roles/security/tasks/raw.yml")))
    modern = list(_walk(_load("roles/security/tasks/audit.yml")))
    push = next(t for t in raw if t["name"].startswith("[SEC-035]"))
    assert push["vars"]["_content"] == "{{ lookup('ansible.builtin.template', 'audit.rules.j2') }}"
    assert (
        next(t for t in modern if t["name"].startswith("[SEC-012]"))["ansible.builtin.template"]["src"]
        == "audit.rules.j2"
    )

    watch_key_paths = {
        "audit_config": ["/etc/audit/"],
        "syslog_config": ["/etc/rsyslog.conf", "/etc/rsyslog.d/"],
        "ssh_keys": ["~root/.ssh/authorized_keys", "~alice/.ssh/authorized_keys"],
        "firewall_config": ["/etc/firewalld/"],
    }
    evidence = yaml.safe_load((ROOT / "roles/security/defaults/main.yml").read_text(encoding="utf-8"))[
        "baseline_security_audit_evidence_watch_paths"
    ]
    secret = ["/srv/example/app.secrets.env", "/srv/example/missing.env"]
    # 이 호스트에 있는 것으로 답한 경로. 계정 홈은 getent가 알려준 값이다.
    present = [
        secret[0],
        "/etc/audit/",
        "/etc/rsyslog.conf",
        "/etc/rsyslog.d/",
        "/etc/firewalld/",
        "/root/.ssh/authorized_keys",
        "/home/alice/.ssh/authorized_keys",
        *[e["path"] for e in evidence],
    ]
    stdout = "".join(f"__RAW_EXISTS__ {p}\n" for p in present)
    ctx = {
        "baseline_security_audit_watch_paths": secret,
        "baseline_security_audit_watch_key_paths": watch_key_paths,
        "baseline_security_audit_evidence_watch_paths": evidence,
        "_baseline_security_opt_audit_watch_paths": secret,
        "_baseline_security_opt_audit_watch_key_paths": watch_key_paths,
        "_baseline_security_opt_audit_evidence_watch_paths": evidence,
        "_baseline_security_raw_audit_watch": {"stdout": stdout},
        "_baseline_security_raw_audit_watch_key": {"stdout": stdout},
        "_baseline_security_raw_audit_evidence": {"stdout": stdout},
    }
    env = _jinja()
    for prefix in ("[SEC-097]", "[SEC-093]", "[SEC-095]"):
        facts = next(t for t in raw if t["name"].startswith(prefix))["ansible.builtin.set_fact"]
        for name, expr in facts.items():
            value = env.from_string(expr).render(**ctx).strip()
            ctx[name] = value if prefix == "[SEC-093]" else yaml.safe_load(value.replace("'", '"'))
    assert ctx["_baseline_security_audit_watch_paths_effective"] == [secret[0]]

    defaults = yaml.safe_load((ROOT / "roles/security/defaults/main.yml").read_text(encoding="utf-8"))
    for facts in (
        {"os_family": "RedHat", "distribution_major_version": "6"},
        {"os_family": "RedHat", "distribution_major_version": "7"},
    ):
        text = env.get_template("audit.rules.j2").render(
            ansible_facts=facts,
            baseline_security_audit_login_uid_min=defaults["baseline_security_audit_login_uid_min"],
            baseline_security_audit_auid_unset=defaults["baseline_security_audit_auid_unset"],
            baseline_security_audit_container_config_paths=defaults["baseline_security_audit_container_config_paths"],
            baseline_security_sudo_log_file=defaults["baseline_security_sudo_log_file"],
            **{k: v for k, v in ctx.items() if k.endswith("_effective")},
        )
        assert _shapes(text) == _table(), facts


# --- --check on a raw path host runs no raw change task ----------------------------------------

ALLOWED_ON_RAW = {"ansible.builtin.raw", "ansible.builtin.set_fact", "ansible.builtin.debug", "ansible.builtin.assert"}


def _check_run(tmp_path: Path, release: str, flag: bool | None = True) -> subprocess.CompletedProcess[str]:
    (tmp_path / "redhat-release").write_text(release + "\n", encoding="utf-8")
    extra = {
        "baseline_fake_openbao": {
            "host-a": {
                "asset": {"access": {"admin_credential": "admin"}},
                "endpoints": {"ssh": {"address": "192.0.2.10", "port": 22}},
                "credentials": {"admin": {"username": "baseline-admin"}},
            }
        },
        "baseline_raw_release_file": str(tmp_path / "redhat-release"),
        # 로컬 연결이라 sudo 없이 돈다. raw 변경 태스크는 --check에서 어차피 실행되지 않는다.
        "ansible_become": False,
        "baseline_common_accounts": [
            {
                "name": "baseline-admin",
                "tier": "admin",
                "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOne one"],
            }
        ],
    }
    if flag is not None:
        extra["raw_provisioning_path"] = flag
    (tmp_path / "extra.json").write_text(json.dumps(extra), encoding="utf-8")
    env = {**os.environ, "ANSIBLE_STDOUT_CALLBACK": "ansible.posix.json", "ANSIBLE_NOCOLOR": "1"}
    return subprocess.run(
        [
            "uv",
            "run",
            "ansible-playbook",
            "site.yml",
            "-e",
            "target_hosts=host-a",
            "-e",
            f"@{tmp_path / 'extra.json'}",
            "--check",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=300,
        check=False,
    )


def _results(stdout: str) -> list[tuple[dict, dict]]:
    data = json.loads(stdout[stdout.index("{") :])
    return [
        (task["task"], task["hosts"]["host-a"])
        for play in data["plays"]
        if play["play"]["name"] == "Baseline apply"
        for task in play["tasks"]
        if "host-a" in task["hosts"]
    ]


@pytest.mark.parametrize("release", [CENTOS6, CENTOS7])
def test_check_on_a_raw_host_runs_no_raw_change_task(tmp_path, release):
    result = _check_run(tmp_path, release)
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-4000:]
    results = _results(result.stdout)
    assert results
    seen: dict[str, dict] = {}
    for task, res in results:
        name = task["name"].split(" : ", 1)[-1]
        seen[name] = res
        if res.get("skipped"):
            continue
        # 실행된 것은 판별 프로브(raw, 읽기 전용)와 제어 노드에서 끝나는 태스크뿐이다. python이 필요한 모듈은 하나도 없다.
        assert res["action"] in ALLOWED_ON_RAW, (name, res["action"])
        assert not res.get("changed"), name
        if res["action"] == "ansible.builtin.raw":
            assert task["path"].startswith(str(DETECT)), name
        for role in ("docker_engine", "access_security"):
            assert f"/roles/{role}/" not in task["path"], name
    change_tasks = [t["name"] for t in _raw_tasks() if t.get("changed_when") is not False]
    assert len(change_tasks) > 25
    for name in change_tasks:
        assert name in seen, name
        assert seen[name].get("skipped") is True, (name, seen[name])


def test_unparseable_release_on_a_forced_raw_host_fails_hard(tmp_path):
    result = _check_run(tmp_path, ROCKY9)
    assert result.returncode != 0
    failed = [task["name"] for task, res in _results(result.stdout) if res.get("failed")]
    assert failed == ["Set the OS facts from the release string and the route probe"]
