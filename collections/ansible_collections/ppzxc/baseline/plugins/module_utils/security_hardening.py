"""Pure SSH/MAC validation helpers for the security role."""

from __future__ import annotations

APPARMOR_MODES = ("enforce", "complain", "disabled")
SELINUX_MODES = ("enforcing", "permissive", "disabled")

_LIST_KEYS = {
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "allowgroups",
    "ignoreusers",
}


def _normalize_value(key: str, value: str) -> str:
    text = " ".join(str(value).strip().lower().split())
    if key == "allowgroups":
        return " ".join(sorted(text.split()))
    if key in _LIST_KEYS:
        return text
    return text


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
    """Parse ``sshd -T`` lines into lower-case key/value pairs."""
    effective: dict[str, str] = {}
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        effective[key] = _normalize_value(key, value)
    return effective


def sshd_effective_drift(output: str, directives: list[dict]) -> list[str]:
    """Return human-readable differences between effective sshd settings and the declared policy."""
    expected = sshd_expected_from_directives(directives)
    effective = parse_sshd_effective(output)
    drift: list[str] = []
    for key, want in expected.items():
        got = effective.get(key)
        if got != want:
            drift.append(f"{key}: expected {want!r}, got {got!r}")
    return drift
