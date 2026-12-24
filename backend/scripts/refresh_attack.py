#!/usr/bin/env python3
"""Slim the MITRE Enterprise ATT&CK bundle down to data/attack/attack_index.json.

The full STIX bundle is about 50 MB, mostly malware, groups, software,
mitigations and relationships this project never reads. This keeps one small
row per active technique, and both phases read that file.

Usage (from backend/):
  uv run python scripts/refresh_attack.py --from-stix path/to/enterprise-attack.json

Run it by hand when MITRE publishes a release. The live path never downloads
or parses the full bundle.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
INDEX_PATH = ROOT / "data" / "attack" / "attack_index.json"
SOURCE_URL = "https://github.com/mitre-attack/attack-stix-data"
MAX_DESCRIPTION = 400

_CITATION_RE = re.compile(r"\s*\(Citation:[^)]*\)")
_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_TAG_RE = re.compile(r"</?[a-z]+>", re.IGNORECASE)
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")


def short_description(text: str) -> str:
    """First paragraph, without citation markers, cut at a sentence end."""
    first = text.strip().split("\n", 1)[0]
    clean = _TAG_RE.sub("", _LINK_RE.sub(r"\1", _CITATION_RE.sub("", first)))
    clean = " ".join(clean.split())
    out = ""
    for sentence in _SENTENCE_RE.split(clean):
        candidate = f"{out} {sentence}".strip()
        if out and len(candidate) > MAX_DESCRIPTION:
            break
        out = candidate
    return out


def _attack_reference(obj: dict[str, Any]) -> dict[str, Any]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            return ref
    return {}


def build_index(raw: bytes, *, refreshed_at: str) -> dict[str, Any]:
    objects = json.loads(raw)["objects"]
    techniques = []
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = _attack_reference(obj)
        if not ref.get("external_id"):
            continue
        techniques.append(
            {
                "technique_id": ref["external_id"],
                "name": obj["name"],
                "tactics": sorted(
                    phase["phase_name"]
                    for phase in obj.get("kill_chain_phases") or []
                    if phase.get("kill_chain_name") == "mitre-attack"
                ),
                "description": short_description(obj.get("description") or ""),
                "url": ref.get("url") or "",
            }
        )
    techniques.sort(key=lambda row: row["technique_id"])
    # This bundle carries no release number, so it is identified by content.
    latest = max(str(obj.get("modified") or "") for obj in objects)
    digest = hashlib.sha256(raw).hexdigest()
    return {
        "catalogue": "enterprise-attack",
        "version": f"enterprise-attack-{latest[:10]}-{digest[:8]}",
        "source": SOURCE_URL,
        "source_sha256": digest,
        "source_last_modified": latest,
        "refreshed_at": refreshed_at,
        "technique_count": len(techniques),
        "techniques": techniques,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-stix", type=Path, required=True)
    args = parser.parse_args(argv)

    raw = args.from_stix.read_bytes()
    now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    index = build_index(raw, refreshed_at=now)
    if not index["techniques"]:
        parser.error("no active techniques found; is this the Enterprise bundle?")
    INDEX_PATH.write_text(
        json.dumps(index, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"{len(raw) / 1e6:.1f} MB -> {INDEX_PATH.stat().st_size / 1e6:.2f} MB, "
        f"{index['technique_count']} techniques, {index['version']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
