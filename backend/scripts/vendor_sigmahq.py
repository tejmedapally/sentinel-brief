#!/usr/bin/env python3
"""Copy the curated SigmaHQ rules into data/detections/sigmahq/rules.

Usage (offline, from a local checkout of SigmaHQ/sigma):
  git clone https://github.com/SigmaHQ/sigma && git -C sigma checkout <manifest commit>
  uv run python scripts/vendor_sigmahq.py --from-checkout ../sigma

Rules are copied unchanged. A rule this project cannot evaluate, or a checkout
at another commit, stops the run. The live path only reads the copied files.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

from sentinel_brief.detect.packs import rule_digest
from sentinel_brief.detect.sigma_match import load_rules

ROOT = Path(__file__).resolve().parents[2]
SIGMAHQ_DIR = ROOT / "data" / "detections" / "sigmahq"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-checkout", type=Path, required=True)
    args = parser.parse_args(argv)

    manifest = json.loads((SIGMAHQ_DIR / "manifest.json").read_text(encoding="utf-8"))
    head = subprocess.run(
        ["git", "-C", str(args.from_checkout), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if head != manifest["commit"]:
        parser.error(f"checkout is at {head}, manifest pins {manifest['commit']}")

    target = SIGMAHQ_DIR / "rules"
    if target.exists():
        shutil.rmtree(target)
    digests: dict[str, str] = {}
    for paths in manifest["rules"].values():
        for relative in paths:
            text = (args.from_checkout / relative).read_text(encoding="utf-8")
            load_rules(text)
            destination = SIGMAHQ_DIR / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding="utf-8", newline="\n")
            digests[relative] = rule_digest(text)
    (SIGMAHQ_DIR / "checksums.json").write_text(
        json.dumps(dict(sorted(digests.items())), indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Copied {len(digests)} rules from {head[:12]} into {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
