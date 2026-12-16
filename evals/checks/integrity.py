"""Dataset integrity: base event count vs expanded SIEM pack (T057 / FR-017)."""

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
    alert_count: int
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
    expanded_name: str = "siem_logs_with_scenarios.json",
    expected_base_count: int = 242,
) -> IntegrityResult:
    """
    Verify:
    - Base pack has expected_base_count events (quickstart V5).
    - Expanded pack contains every base event_id (superset).
    - Expanded adds scenario/alert coverage without dropping base rows.
    """
    data_dir = repo_root / "data"
    base_path = data_dir / base_name
    expanded_path = data_dir / expanded_name
    messages: list[str] = []

    if not base_path.is_file():
        return IntegrityResult(
            ok=False,
            base_event_count=0,
            expanded_event_count=0,
            extra_event_count=0,
            alert_count=0,
            messages=[f"Missing base pack: {base_path}"],
        )
    if not expanded_path.is_file():
        return IntegrityResult(
            ok=False,
            base_event_count=0,
            expanded_event_count=0,
            extra_event_count=0,
            alert_count=0,
            messages=[f"Missing expanded pack: {expanded_path}"],
        )

    base = _load_json(base_path)
    expanded = _load_json(expanded_path)
    base_ids = _event_ids(base)
    expanded_ids = _event_ids(expanded)
    alerts = expanded.get("alerts") or []
    alert_count = len(alerts) if isinstance(alerts, list) else 0

    base_count = len(base_ids)
    expanded_count = len(expanded_ids)
    missing = sorted(base_ids - expanded_ids)
    extra = sorted(expanded_ids - base_ids)

    if base_count != expected_base_count:
        messages.append(
            f"Base event count {base_count} != expected {expected_base_count} ({base_path.name})"
        )
    if missing:
        messages.append(
            f"Expanded pack missing {len(missing)} base event_id(s); sample={missing[:5]}"
        )
    if not extra and alert_count == 0:
        messages.append("Expanded pack has no extra events and no alerts — scenarios missing?")

    # notes must never appear after strip; integrity only checks structure
    def _has_note(obj: Any) -> bool:
        if isinstance(obj, dict):
            if "note" in obj:
                return True
            return any(_has_note(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_has_note(v) for v in obj)
        return False

    # Source files may contain annotation `note` for authors; live path strips them.
    # Integrity records presence but does not fail — eval runner asserts strip separately.
    if _has_note(base) or _has_note(expanded):
        messages.append(
            "INFO: source JSON contains `note` annotations (expected); live ingest must strip them."
        )

    ok = base_count == expected_base_count and not missing
    if ok and not any(m.startswith("INFO:") for m in messages):
        messages.append(
            f"OK: base={base_count}, expanded={expanded_count} "
            f"(+{len(extra)} scenario events), alerts={alert_count}"
        )
    elif ok:
        messages.insert(
            0,
            f"OK: base={base_count}, expanded={expanded_count} "
            f"(+{len(extra)} scenario events), alerts={alert_count}",
        )

    return IntegrityResult(
        ok=ok,
        base_event_count=base_count,
        expanded_event_count=expanded_count,
        extra_event_count=len(extra),
        alert_count=alert_count,
        messages=messages,
    )
