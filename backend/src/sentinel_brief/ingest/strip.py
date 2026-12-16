"""Strip developer annotation fields (FR-004). Never writes to disk."""

from __future__ import annotations

from typing import Any

_STRIP_KEYS = frozenset({"note"})


def strip_notes(value: Any) -> Any:
    """
    Recursively remove `note` keys from dicts/lists.
    Returns a new structure; does not mutate the input.
    """
    if isinstance(value, dict):
        return {
            k: strip_notes(v)
            for k, v in value.items()
            if k not in _STRIP_KEYS
        }
    if isinstance(value, list):
        return [strip_notes(item) for item in value]
    return value


def assert_no_notes(value: Any, *, path: str = "$") -> None:
    """Raise ValueError if any note key remains."""
    if isinstance(value, dict):
        if "note" in value:
            raise ValueError(f"note field present at {path}")
        for k, v in value.items():
            assert_no_notes(v, path=f"{path}.{k}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            assert_no_notes(item, path=f"{path}[{i}]")
