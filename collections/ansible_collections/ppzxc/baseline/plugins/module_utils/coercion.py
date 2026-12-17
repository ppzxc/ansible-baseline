"""Shared value coercion helpers for pure baseline module utilities."""

from __future__ import annotations

from typing import Any

_TRUE_STRINGS = {"1", "true", "yes", "on", "y", "t"}


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_STRINGS
    return bool(value)
