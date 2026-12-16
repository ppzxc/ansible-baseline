"""표준 준수 감사 보조 함수: 예외 등록부 검증과 OSCAP 결과 집계."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Any

REQUIRED_EXCEPTION_FIELDS = ("control", "reason", "owner", "expires")
_OSCAP_RESULT = re.compile(r"Result\s+([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_]+)")
_CONTROL_REF = re.compile(r"^(CIS|CIS-Docker|NIST|STIG)(?:[ -].+)$")


def _parse_date(value: Any) -> date | None:
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def validate_exceptions(entries: Any, today: date | None = None) -> list[str]:
    """예외 등록부 항목의 필수 필드와 날짜 형식을 검사한다. 오류 문자열에는 비밀 값이 없다."""
    current = today or date.today()
    if entries is None:
        return []
    if not isinstance(entries, list):
        return ["baseline_security_exceptions는 목록이어야 합니다"]
    errors: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            errors.append(f"예외 #{index + 1}: 객체가 아닙니다")
            continue
        missing = [field for field in REQUIRED_EXCEPTION_FIELDS if not str(entry.get(field, "")).strip()]
        control = entry.get("control", f"#{index + 1}")
        if missing:
            errors.append(f"예외 {control}: 필수 필드 누락({', '.join(missing)})")
        expires = _parse_date(entry.get("expires"))
        if entry.get("expires") and expires is None:
            errors.append(f"예외 {control}: expires는 YYYY-MM-DD여야 합니다")
        if expires is not None and expires < current:
            errors.append(f"예외 {control}: 만료됨({entry.get('expires')})")
    return errors


def expired_exceptions(entries: Any, today: date | None = None) -> list[dict[str, Any]]:
    """만료된 예외만 골라 반환한다."""
    current = today or date.today()
    out: list[dict[str, Any]] = []
    if not isinstance(entries, list):
        return out
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        expires = _parse_date(entry.get("expires"))
        if expires is not None and expires < current:
            out.append(
                {
                    "control": entry.get("control", ""),
                    "owner": entry.get("owner", ""),
                    "reason": entry.get("reason", ""),
                    "expires": entry.get("expires", ""),
                }
            )
    return out


def exceptions_errors(entries: Any, today: str | None = None) -> list[str]:
    parsed = _parse_date(today) if today else None
    return validate_exceptions(entries, parsed)


def exceptions_expired(entries: Any, today: str | None = None) -> list[dict[str, Any]]:
    parsed = _parse_date(today) if today else None
    return expired_exceptions(entries, parsed)


def parse_oscap_results(stdout: str) -> dict[str, Any]:
    """`oscap xccdf eval` 표준 출력에서 규칙 결과를 집계한다."""
    rules: dict[str, str] = {}
    for match in _OSCAP_RESULT.finditer(stdout or ""):
        result, rule = match.group(1), match.group(2)
        if rule not in rules:
            rules[rule] = result
    passed = sum(1 for value in rules.values() if value == "pass")
    failed = sum(1 for value in rules.values() if value in ("fail", "error"))
    other = len(rules) - passed - failed
    total = len(rules)
    percent = round((passed * 100.0 / total), 1) if total else 0.0
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "other": other,
        "pass_percentage": percent,
        "results": rules,
    }


def valid_control_reference(ref: Any) -> bool:
    return isinstance(ref, str) and bool(_CONTROL_REF.match(ref.strip()))
