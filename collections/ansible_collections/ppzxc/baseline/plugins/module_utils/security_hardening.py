"""Pure SSH/MAC validation helpers for the security role."""

from __future__ import annotations

import fnmatch
import re

from ansible_collections.ppzxc.baseline.plugins.module_utils.coercion import truthy

APPARMOR_MODES = ("enforce", "complain", "disabled")
SELINUX_MODES = ("enforcing", "permissive", "disabled")

_ALGORITHM_LIST_KEYS = {
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    # Older sshd spellings that may appear in effective output.
    "hostbasedacceptedalgorithms",
}

_REPEATABLE_LIST_KEYS = {"allowgroups", "ignoreusers"}

_LIST_KEYS = _ALGORITHM_LIST_KEYS | _REPEATABLE_LIST_KEYS

AUDIT_STATE_MARKER = "__BASELINE_AUDIT_STATE__"

def _normalize_value(key: str, value: str) -> str:
    text = " ".join(str(value).strip().lower().split())
    if key in _REPEATABLE_LIST_KEYS:
        return " ".join(sorted(text.split()))
    if key in _ALGORITHM_LIST_KEYS:
        # Keep comma-separated algorithm lists in their original order; collapse
        # whitespace around commas so ``a, b`` and ``a,b`` compare equal.
        text = ",".join(part.strip() for part in text.split(",") if part.strip())
        return text
    return text


def _list_items(value: str) -> list[str]:
    text = " ".join(str(value or "").strip().lower().split())
    if not text:
        return []
    if "," in text:
        return [part.strip() for part in text.split(",") if part.strip()]
    return text.split()


def _expand_algorithm_expression(expected: str, base_items: list[str]) -> list[str] | None:
    """Expand an OpenSSH ``+``/``-``/``^`` list against the host default list.

    Returns ``None`` when the expression cannot be checked without the host's
    complete default algorithm list (or when a wildcard would require the
    supported-algorithm set rather than the default list).
    """
    expected_text = str(expected or "").strip().lower()
    if not expected_text:
        return []
    modifier = expected_text[0]
    if modifier not in ("+", "-", "^"):
        return _list_items(expected_text)
    if not base_items:
        return None
    patterns = _list_items(expected_text[1:])
    if modifier == "-":
        return [
            item
            for item in base_items
            if not any(fnmatch.fnmatchcase(item, pattern) for pattern in patterns)
        ]
    if any("*" in pattern or "?" in pattern for pattern in patterns):
        return None
    if modifier == "+":
        out = list(base_items)
        for pattern in patterns:
            if pattern not in out:
                out.append(pattern)
        return out
    out: list[str] = []
    for pattern in patterns:
        if pattern not in out:
            out.append(pattern)
    for item in base_items:
        if item not in out:
            out.append(item)
    return out


def _algorithm_list_matches(expected: str, actual: str, default_value: str = "") -> bool:
    """Compare an OpenSSH algorithm-list directive with ``sshd -T`` output.

    A literal list is compared exactly.  ``+``, ``-`` and ``^`` expressions are
    expanded against the target host's default list and the complete expanded
    list must match; if the default list is unavailable the result is treated
    as unverifiable rather than a match.
    """
    expected_text = str(expected or "").strip().lower()
    actual_items = _list_items(actual)
    if not expected_text:
        return not actual_items
    expanded = _expand_algorithm_expression(expected_text, _list_items(default_value))
    if expanded is None:
        return False
    return expanded == actual_items


def sshd_expected_from_directives(directives: list[dict]) -> dict[str, str]:
    """Convert role lineinfile-style directives into lower-case ``sshd -T`` expectations."""
    expected: dict[str, str] = {}
    for item in directives or []:
        line = str(item.get("line", "")).strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].lower()
        expected[key] = _normalize_value(key, parts[1])
    return expected


def parse_sshd_effective(output: str) -> dict[str, str]:
    """Parse ``sshd -T`` lines into lower-case key/value pairs.

    OpenSSH prints one ``allowgroups`` line per group (and similarly for
    ``ignoreusers``), so those keys accumulate repeated lines instead of
    keeping only the last group.
    """
    raw: dict[str, str] = {}
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key in _REPEATABLE_LIST_KEYS and key in raw:
            raw[key] = f"{raw[key]} {value}".strip()
        else:
            raw[key] = value
    return {key: _normalize_value(key, value) for key, value in raw.items()}


SSHD_DEFAULTS_MARKER = "__BASELINE_SSHD_DEFAULTS__"
SSHD_CONFIG_FILES_MARKER = "__BASELINE_SSHD_CONFIG_FILES__"
SSHD_CONFIG_FILE_MARKER = "__BASELINE_SSHD_FILE__"
SSHD_PARENT_MATCH_MARKER = "__BASELINE_SSHD_PARENT_MATCH__"
SSHD_MATCH_AUTH_KEYS = {
    "passwordauthentication",
    "pubkeyauthentication",
    "permitrootlogin",
    "permitemptypasswords",
    "kbdinteractiveauthentication",
    "usepam",
    "maxauthtries",
    "permituserenvironment",
    "x11forwarding",
    "allowagentforwarding",
    "allowtcpforwarding",
    "gatewayports",
    "allowgroups",
    "authenticationmethods",
}


def _split_sshd_probe_output(output: str) -> tuple[str, str, str]:
    text = str(output or "")
    files = ""
    if SSHD_CONFIG_FILES_MARKER in text:
        text, files = text.split(SSHD_CONFIG_FILES_MARKER, 1)
    defaults = ""
    if SSHD_DEFAULTS_MARKER in text:
        text, defaults = text.split(SSHD_DEFAULTS_MARKER, 1)
    return text.strip(), defaults.strip(), files.strip()


def sshd_effective_drift(output: str, directives: list[dict], defaults_output: str = "") -> list[str]:
    """Return human-readable differences between effective sshd settings and the declared policy."""
    actual_text, embedded_defaults, _files = _split_sshd_probe_output(output)
    defaults_text = embedded_defaults or str(defaults_output or "")
    expected = sshd_expected_from_directives(directives)
    effective = parse_sshd_effective(actual_text)
    defaults = parse_sshd_effective(defaults_text)
    drift: list[str] = []
    for key, want in expected.items():
        got = effective.get(key)
        if key in _ALGORITHM_LIST_KEYS:
            if want[:1] in ("+", "-", "^") and not defaults.get(key):
                drift.append(f"{key}: modifier expression {want!r} cannot be verified without host defaults (got {got!r})")
            elif got is None or not _algorithm_list_matches(want, got, defaults.get(key, "")):
                drift.append(f"{key}: expected {want!r}, got {got!r}")
            continue
        if got != want:
            drift.append(f"{key}: expected {want!r}, got {got!r}")
    return drift


def sshd_match_auth_conflicts(output: str, directives: list[dict] | None = None) -> list[str]:
    """Find Match-block auth directives that differ from the global effective policy.

    ``sshd -T`` alone only reports the global configuration.  A Match block can
    re-enable password/root/kbd auth for a subset of connections, so scan the
    config files included in SEC-155's probe output and compare every
    Match-scoped auth directive with the global value.  Returns unverifiable
    conflicts instead of claiming host-wide compliance.
    """
    actual_text, _defaults, files_text = _split_sshd_probe_output(output)
    effective = parse_sshd_effective(actual_text)
    entries: list[tuple[str, str, list[str]]] = []
    current_path: str | None = None
    current_parent = ""
    current_lines: list[str] = []
    for line in files_text.splitlines():
        if line.startswith(SSHD_CONFIG_FILE_MARKER + " "):
            if current_path is not None:
                entries.append((current_path, current_parent, current_lines))
            current_path = line[len(SSHD_CONFIG_FILE_MARKER) + 1 :].strip()
            current_parent = ""
            current_lines = []
        elif line.startswith(SSHD_PARENT_MATCH_MARKER + " "):
            current_parent = line[len(SSHD_PARENT_MATCH_MARKER) + 1 :].strip()
        elif current_path is not None:
            current_lines.append(line)
    if current_path is not None:
        entries.append((current_path, current_parent, current_lines))
    conflicts: list[str] = []
    for path, parent_match, lines in entries:
        in_match = bool(parent_match)
        match_header = parent_match
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"(?i)^Match(?:\s|$)", line):
                in_match = True
                match_header = line
                continue
            if not in_match:
                continue
            parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
            key = parts[0].lower()
            if key not in SSHD_MATCH_AUTH_KEYS:
                continue
            value = parts[1].strip() if len(parts) > 1 else ""
            want = _normalize_value(key, value)
            got = effective.get(key)
            if got != want:
                conflicts.append(f"{path}: {match_header} -> {key} {value} (global: {got or 'unset'})")
    return conflicts


def sshd_apply_directives(current: str, directives: list[dict]) -> str:
    """Apply lineinfile-style directives, inserting new global lines before the first Match block."""
    lines = (current or "").splitlines()
    match_rx = re.compile(r"^\s*match\s", re.IGNORECASE)
    for item in directives or []:
        rx = re.compile(item["regexp"])
        idx = [index for index, line in enumerate(lines) if rx.search(line)]
        if idx:
            lines[idx[-1]] = item["line"]
        else:
            insert_at = next((index for index, line in enumerate(lines) if match_rx.search(line)), len(lines))
            lines.insert(insert_at, item["line"])
    return "\n".join(lines) + "\n"


def sshd_directive_names(directives: list[dict]) -> list[str]:
    """Return the lower-case directive keywords managed by the role's directive list."""
    names: list[str] = []
    for item in directives or []:
        line = str(item.get("line", "")).strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].lower()
        if key not in names:
            names.append(key)
    return names


def audit_probe_rules(output: str) -> str:
    """Strip the trailing ``auditctl -s`` state section from a rule probe output."""
    text = str(output or "")
    if AUDIT_STATE_MARKER in text:
        text = text.split(AUDIT_STATE_MARKER, 1)[0]
    return text


def audit_kernel_enabled(output: str) -> str | None:
    """Extract the kernel ``enabled`` value (0/1/2) from an auditctl -s state section."""
    text = str(output or "")
    if AUDIT_STATE_MARKER not in text:
        return None
    state = text.split(AUDIT_STATE_MARKER, 1)[1]
    for line in state.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "enabled":
            return parts[1]
    return None


def audit_lock_drift(output: str, immutable) -> bool:
    """True when immutable mode is requested but the kernel audit state is not locked (-e 2)."""
    if not truthy(immutable):
        return False
    return audit_kernel_enabled(output) != "2"


def audit_kernel_locked(output: str) -> bool:
    """True when the kernel audit state is still locked (-e 2)."""
    return audit_kernel_enabled(output) == "2"
