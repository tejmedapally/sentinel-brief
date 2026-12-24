#!/usr/bin/env python3
"""Refresh bundled ATT&CK catalogue under data/attack/ (T034).

Pass --from-stix PATH to extract every Enterprise technique id/name/tactic.
Pass --curated to rewrite the small demo subset.
Never fetch MITRE on the live request path — run this script explicitly.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ATTACK_DIR = ROOT / "data" / "attack"
TECHNIQUES_PATH = ATTACK_DIR / "techniques.json"
VERSION_PATH = ATTACK_DIR / "version.json"

# Curated subset used by deterministic map_findings rules.
_CURATED = [
    {"technique_id": "T1059", "name": "Command and Scripting Interpreter", "tactics": ["execution"]},
    {"technique_id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]},
    {"technique_id": "T1003", "name": "OS Credential Dumping", "tactics": ["credential-access"]},
    {"technique_id": "T1003.001", "name": "LSASS Memory", "tactics": ["credential-access"]},
    {"technique_id": "T1110", "name": "Brute Force", "tactics": ["credential-access"]},
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactics": ["defense-evasion", "persistence", "privilege-escalation", "initial-access"],
    },
    {"technique_id": "T1021", "name": "Remote Services", "tactics": ["lateral-movement"]},
    {
        "technique_id": "T1021.002",
        "name": "SMB/Windows Admin Shares",
        "tactics": ["lateral-movement"],
    },
    {
        "technique_id": "T1543.003",
        "name": "Windows Service",
        "tactics": ["persistence", "privilege-escalation"],
    },
    {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactics": ["defense-evasion"],
    },
    {"technique_id": "T1041", "name": "Exfiltration Over C2 Channel", "tactics": ["exfiltration"]},
    {"technique_id": "T1567", "name": "Exfiltration Over Web Service", "tactics": ["exfiltration"]},
    {"technique_id": "T1005", "name": "Data from Local System", "tactics": ["collection"]},
    {"technique_id": "T1083", "name": "File and Directory Discovery", "tactics": ["discovery"]},
    {"technique_id": "T1071", "name": "Application Layer Protocol", "tactics": ["command-and-control"]},
    {"technique_id": "T1070", "name": "Indicator Removal", "tactics": ["defense-evasion"]},
]


def _write_bundle(techniques: list[dict], *, version: str, source: str) -> None:
    ATTACK_DIR.mkdir(parents=True, exist_ok=True)
    TECHNIQUES_PATH.write_text(
        json.dumps({"techniques": techniques}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    VERSION_PATH.write_text(
        json.dumps(
            {
                "catalogue": "enterprise-attack",
                "version": version,
                "source": source,
                "stix_path": "techniques.json",
                "refreshed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "technique_count": len(techniques),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _from_stix(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    objects = data.get("objects") if isinstance(data, dict) else data
    if not isinstance(objects, list):
        raise ValueError("STIX root must contain objects[]")
    out: list[dict] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = (obj.get("external_references") or [{}])[0]
        tid = str(ext.get("external_id") or "").strip()
        name = str(obj.get("name") or "").strip()
        if not tid.startswith("T") or not name:
            continue
        kill = obj.get("kill_chain_phases") or []
        tactics = sorted(
            {
                str(k.get("phase_name"))
                for k in kill
                if isinstance(k, dict) and k.get("phase_name")
            }
        )
        out.append({"technique_id": tid, "name": name, "tactics": tactics})
    out.sort(key=lambda r: r["technique_id"])
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--from-stix",
        type=Path,
        default=None,
        help="Optional Enterprise ATT&CK STIX JSON to extract techniques from",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Catalogue version string written to version.json",
    )
    parser.add_argument(
        "--curated",
        action="store_true",
        help="Rewrite the small curated demo subset instead of a STIX extract",
    )
    args = parser.parse_args(argv)

    if args.from_stix is not None:
        techniques = _from_stix(args.from_stix)
        version = args.version or f"stix-{args.from_stix.stem}"
        source = args.from_stix.name
    elif args.curated:
        techniques = list(_CURATED)
        version = args.version or "17.1-curated-demo"
        source = "bundled-techniques.json"
    else:
        parser.error("pass --from-stix PATH or --curated")

    _write_bundle(techniques, version=version, source=source)
    print(f"Wrote {len(techniques)} techniques → {TECHNIQUES_PATH}")
    print(f"Updated {VERSION_PATH} version={version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
