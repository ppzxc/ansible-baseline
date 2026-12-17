"""감사 규칙 렌더링: golden, 감시 키 고정 표와의 일치, 규칙 순서, 없는 경로 거르기 입력."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "roles" / "security"
GOLDEN = Path(__file__).resolve().parent / "golden" / "security" / "audit-rules.golden"
TABLE = ROOT / "docs" / "spec" / "audit-watch-keys.md"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
TEMPLATE_SOURCE = (ROLE / "templates" / "audit.rules.j2").read_text(encoding="utf-8")

# 문서용 가명 경로만 쓴다.
WATCH_KEYS = [
    {"key": "audit_config", "path": "/etc/audit/"},
    {"key": "syslog_config", "path": "/etc/rsyslog.conf"},
    {"key": "syslog_config", "path": "/etc/rsyslog.d/"},
    {"key": "ssh_keys", "path": "/root/.ssh/authorized_keys"},
    {"key": "ssh_keys", "path": "/home/alice/.ssh/authorized_keys"},
    {"key": "firewall_config", "path": "/etc/firewalld/"},
]
CTX = {
    "ansible_facts": {},
    "baseline_security_audit_login_uid_min": 1000,
    "baseline_security_audit_auid_unset": "4294967295",
    "baseline_security_audit_container_config_paths": ["/etc/docker/"],
    "baseline_security_sudo_log_file": "/var/log/sudo.log",
    "baseline_security_audit_immutable": False,
    "_baseline_security_audit_watch_paths_effective": ["/srv/example/app.secrets.env"],
    "_baseline_security_audit_watch_key_paths_effective": WATCH_KEYS,
    "_baseline_security_audit_evidence_watch_paths_effective": DEFAULTS["baseline_security_audit_evidence_watch_paths"],
}


def _render(drop: tuple[str, ...] = (), **ctx: object) -> str:
    env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True, trim_blocks=True)
    env.filters["from_json"] = json.loads
    env.filters["bool"] = lambda value: value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes", "on")
    return env.get_template("audit.rules.j2").render(**{k: v for k, v in {**CTX, **ctx}.items() if k not in drop})


def _rules(text: str) -> list[str]:
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def _key(line: str) -> str:
    return line.rsplit(" -k ", 1)[1]


def _shapes(text: str) -> dict[str, set[str]]:
    """렌더링된 규칙의 키별 모양. watch는 `watch <권한>`, syscall 줄은 `syscall`."""
    found: dict[str, set[str]] = {}
    for line in _rules(text):
        if line.startswith("-w "):
            perms = re.search(r" -p (\w+) ", line).group(1)
            found.setdefault(_key(line), set()).add(f"watch {perms}")
        elif line.startswith("-a "):
            found.setdefault(_key(line), set()).add("syscall")
    return found


def _table() -> dict[str, set[str]]:
    rows = {}
    for line in TABLE.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells and re.fullmatch(r"\[AUDIT-\d{3}\]", cells[0]):
            assert cells[1] not in rows, f"duplicate key {cells[1]}"
            rows[cells[1].strip("`")] = {shape.strip("` ") for shape in cells[3].split(",")}
    return rows


def test_render_matches_golden() -> None:
    assert _render() == GOLDEN.read_text(encoding="utf-8")


def test_rendered_key_set_equals_the_fixed_table() -> None:
    assert set(_shapes(_render())) == set(_table())


def test_rendered_rule_shapes_equal_the_fixed_table() -> None:
    assert _shapes(_render()) == _table()


def test_a_rule_added_without_a_table_row_fails_the_comparison() -> None:
    extra = _render(_baseline_security_audit_watch_key_paths_effective=[*WATCH_KEYS, {"key": "new_key", "path": "/etc/new"}])
    assert set(_shapes(extra)) - set(_table()) == {"new_key"}


def test_every_key_written_in_the_template_source_is_in_the_table() -> None:
    """모든 경로가 있는 렌더링에서 안 나오는 분기에 숨은 키도 잡는다: 템플릿 원문의 `-k 키`와 매크로 호출 키를 읽는다."""
    literal = set(re.findall(r"-k ([a-z_]+)$", TEMPLATE_SOURCE, flags=re.M))
    macro = set(re.findall(r"login_user_syscall_rule\([^,]+, '([a-z_]+)'", TEMPLATE_SOURCE))
    assert (literal | macro) <= set(_table())


def test_the_template_has_no_hand_written_syscall_rule() -> None:
    """`-a` 줄은 매크로 정의 안의 한 줄뿐이다."""
    assert len([line for line in TEMPLATE_SOURCE.splitlines() if line.startswith("-a ")]) == 1


def test_syscall_rules_record_login_users_only_in_both_architectures() -> None:
    lines = [line for line in _rules(_render()) if line.startswith("-a ")]
    assert lines
    assert all("-F auid>=1000 -F auid!=4294967295" in line for line in lines)
    for key in {_key(line) for line in lines}:
        arches = {re.search(r"arch=(\w+)", line).group(1) for line in lines if _key(line) == key}
        assert arches == {"b64", "b32"}, key


def test_var_log_rules_come_before_the_watches_under_var_log() -> None:
    """첫 매치만 기록되므로 /var/log 아래 감시는 var_log_delete 뒤에 있어야 한다."""
    lines = _rules(_render())
    last_delete = max(i for i, line in enumerate(lines) if line.endswith("-k var_log_delete"))
    for i, line in enumerate(lines):
        if line.startswith("-w /var/log/"):
            assert i > last_delete, line


def test_evidence_watches_come_before_the_evidence_syscalls() -> None:
    lines = _rules(_render())
    first_syscall = min(i for i, line in enumerate(lines) if line.endswith("-k evidence_privileged_exec"))
    for i, line in enumerate(lines):
        if line.startswith("-w ") and "-k evidence_" in line:
            assert i < first_syscall, line


@pytest.mark.parametrize("version", ["6", "7"])
def test_finit_module_is_left_out_only_on_el6(version: str) -> None:
    text = _render(ansible_facts={"os_family": "RedHat", "distribution_major_version": version})
    line = next(line for line in _rules(text) if line.endswith("-k kernel_module"))
    assert ("finit_module" in line) is (version != "6")


def test_a_json_string_fact_renders_the_same_lines_as_a_list() -> None:
    assert _render(_baseline_security_audit_watch_key_paths_effective=json.dumps(WATCH_KEYS)) == _render()


def test_the_watch_key_lines_are_absent_until_the_existence_probe_has_run() -> None:
    without_fact = _render(drop=("_baseline_security_audit_watch_key_paths_effective",))
    none_exist = _render(_baseline_security_audit_watch_key_paths_effective=[])
    for text in (without_fact, none_exist):
        for key in ("audit_config", "syslog_config", "ssh_keys", "firewall_config"):
            assert f"-k {key}" not in text


def test_watch_key_lines_never_read() -> None:
    """읽기까지 감시하면 sshd가 authorized_keys를 읽을 때마다 기록된다."""
    lines = [line for line in _rules(_render()) if any(f"-k {e['key']}" in line for e in WATCH_KEYS)]
    assert len(lines) == len(WATCH_KEYS)
    assert all(" -p wa " in line for line in lines)


def _candidates(accounts: list[dict]) -> dict[str, list[str]]:
    """역할 기본값의 후보 경로 식을 Jinja로 평가한다."""
    env = Environment()
    env.filters["regex_replace"] = lambda value, pattern, repl: re.sub(pattern, repl, value)
    ctx = {k: v for k, v in DEFAULTS.items() if k.startswith("baseline_security_audit_") and not isinstance(v, str)}
    ctx["baseline_common_accounts"] = accounts
    for key, value in DEFAULTS.items():
        if key.startswith("baseline_security_") and not isinstance(value, str):
            ctx["_baseline_security_opt_" + key.removeprefix("baseline_security_")] = value
    ctx["_baseline_security_opt_baseline_common_accounts"] = accounts

    def evaluate(value: str) -> list[str]:
        return ast.literal_eval(env.from_string(value).render(**ctx))

    ssh_accounts = evaluate(DEFAULTS["baseline_security_audit_ssh_key_accounts"])
    ctx["baseline_security_audit_ssh_key_accounts"] = ssh_accounts
    ctx["_baseline_security_opt_audit_ssh_key_accounts"] = ssh_accounts
    paths = DEFAULTS["baseline_security_audit_watch_key_paths"]
    return {key: evaluate(paths[key]) for key in paths}


def test_candidate_paths_name_the_four_keys_and_always_include_root() -> None:
    assert _candidates([])["ssh_keys"] == ["~root/.ssh/authorized_keys"]
    paths = _candidates(
        [
            {"name": "alice", "keys": ["ssh-ed25519 AAAA alice"]},
            {"name": "erin", "keys": ["ssh-ed25519 AAAA erin"], "state": "present"},
            {"name": "gone", "keys": ["ssh-ed25519 AAAA gone"], "state": "absent"},
            {"name": "nokey", "keys": []},
        ]
    )
    assert set(paths) == {"audit_config", "syslog_config", "ssh_keys", "firewall_config"}
    assert paths["ssh_keys"] == ["~root/.ssh/authorized_keys", "~alice/.ssh/authorized_keys", "~erin/.ssh/authorized_keys"]
    assert paths["audit_config"] == ["/etc/audit/"]
    assert paths["syslog_config"] == ["/etc/rsyslog.conf", "/etc/rsyslog.d/"]
    assert paths["firewall_config"] == ["/etc/firewalld/"]


def test_defaults_carry_no_secret_paths() -> None:
    assert DEFAULTS["baseline_security_audit_watch_paths"] == []


def test_immutable_mode_adds_the_final_lock_rule_only_when_enabled() -> None:
    assert DEFAULTS["baseline_security_audit_immutable"] is False
    assert "-e 2" not in _rules(_render())
    lines = _rules(_render(baseline_security_audit_immutable=True))
    assert lines[-1] == "-e 2"
    assert _shapes(_render(baseline_security_audit_immutable=True)) == _table()
    assert "-e 2" not in _rules(_render(baseline_security_audit_immutable="false"))
    assert "-e 2" in _rules(_render(baseline_security_audit_immutable="true"))
