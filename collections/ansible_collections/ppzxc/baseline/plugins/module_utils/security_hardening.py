"""Pure SSH/MAC validation helpers for the security role."""

from __future__ import annotations

import fnmatch
import re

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

_TRUE_STRINGS = {"1", "true", "yes", "on", "y", "t"}


def _truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in _TRUE_STRINGS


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


def _algorithm_pattern_matches(name: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(name, pattern)


def _algorithm_list_matches(expected: str, actual: str) -> bool:
    """Compare an OpenSSH algorithm-list directive with ``sshd -T`` output.

    OpenSSH accepts ``+list``, ``-list`` and ``^list`` expressions in
    sshd_config, but expands them to a concrete comma-separated list in
    ``sshd -T``.  A literal list is compared exactly; modifier expressions are
    checked against the effective list using their OpenSSH semantics (with
    fnmatch wildcards for removed/added patterns).
    """
    expected_text = str(expected or "").strip().lower()
    actual_items = _list_items(actual)
    if not expected_text:
        return not actual_items
    modifier = expected_text[0]
    if modifier in ("+", "-", "^"):
        patterns = _list_items(expected_text[1:])
        if modifier == "-":
            return not any(
                any(_algorithm_pattern_matches(item, pattern) for pattern in patterns)
                for item in actual_items
            )
        if modifier == "+":
            return all(
                any(_algorithm_pattern_matches(item, pattern) for item in actual_items)
                for pattern in patterns
            )
        # '^' places the specified algorithms at the head of the default list.
        if len(actual_items) < len(patterns):
            return False
        return all(
            _algorithm_pattern_matches(actual_items[index], pattern)
            for index, pattern in enumerate(patterns)
        )
    return _list_items(expected_text) == actual_items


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


def sshd_effective_drift(output: str, directives: list[dict]) -> list[str]:
    """Return human-readable differences between effective sshd settings and the declared policy."""
    expected = sshd_expected_from_directives(directives)
    effective = parse_sshd_effective(output)
    drift: list[str] = []
    for key, want in expected.items():
        got = effective.get(key)
        if key in _ALGORITHM_LIST_KEYS:
            if got is None or not _algorithm_list_matches(want, got):
                drift.append(f"{key}: expected {want!r}, got {got!r}")
            continue
        if got != want:
            drift.append(f"{key}: expected {want!r}, got {got!r}")
    return drift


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
    if not _truthy(immutable):
        return False
    return audit_kernel_enabled(output) != "2"
