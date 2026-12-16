"""Thin wrapper: `python -m sentinel_brief.scripts.run_eval` → repo `evals/run_eval.py`."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "evals" / "run_eval.py"
        if candidate.is_file():
            return parent
    raise FileNotFoundError(
        "Could not locate evals/run_eval.py — run from a Sentinel Brief checkout."
    )


def main() -> None:
    root = _find_repo_root()
    script = root / "evals" / "run_eval.py"
    # Preserve argv for argparse inside evals/run_eval.py
    sys.argv = [str(script), *sys.argv[1:]]
    runpy.run_path(str(script), run_name="__main__")


if __name__ == "__main__":
    main()
