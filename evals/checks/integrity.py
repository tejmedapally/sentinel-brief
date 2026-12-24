"""Dataset integrity: original SIEM pack event count (T057 / FR-017)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    base_event_count: int
    expanded_event_count: int
    extra_event_count: int
    messages: list[str]


def _load_json(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    # Tolerate UTF-8 BOM from Windows editors
    text = raw.decode("utf-8-sig")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path} root must be a JSON object")
    return data


def _event_ids(payload: dict[str, Any]) -> set[str]:
    events = payload.get("events") or []
    return {str(e.get("event_id")) for e in events if isinstance(e, dict) and e.get("event_id")}


def check_dataset_integrity(
    *,
    repo_root: Path,
    base_name: str = "siem_logs.json",
    expected_base_count: int = 242,
) -> IntegrityResult:
    """Verify the original pack has expected_base_count events."""
    data_dir = repo_root / "data"
    base_path = data_dir / base_name
    messages: list[str] = []

    if not base_path.is_file():
        return IntegrityResult(
            ok=False,
            base_event_count=0,
            expanded_event_count=0,
            extra_event_count=0,
            messages=[f"Missing base pack: {base_path}"],
        )

    base = _load_json(base_path)
    base_ids = _event_ids(base)
    base_count = len(base_ids)

    if base_count != expected_base_count:
        messages.append(
            f"Base event count {base_count} != expected {expected_base_count} ({base_path.name})"
        )

    def _has_note(obj: Any) -> bool:
        if isinstance(obj, dict):
            if "note" in obj:
                return True
            return any(_has_note(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_has_note(v) for v in obj)
        return False

    if _has_note(base):
        messages.append(
            "INFO: source JSON contains `note` annotations (expected); live ingest must strip them."
        )

    ok = base_count == expected_base_count
    if ok:
        messages.insert(
            0,
            f"OK: pack={base_path.name}, events={base_count}",
        )

    return IntegrityResult(
        ok=ok,
        base_event_count=base_count,
        expanded_event_count=base_count,
        extra_event_count=0,
        messages=messages,
    )
