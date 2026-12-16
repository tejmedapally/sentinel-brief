"""Load versioned role prompt templates from markdown + YAML front matter."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from sentinel_brief.models import UserRole

_PROMPTS_DIR = Path(__file__).resolve().parent
_FRONT_MATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", re.DOTALL)


@dataclass(frozen=True)
class RoleTemplate:
    template_id: str
    template_version: str
    role: UserRole
    body: str


def _parse_front_matter(text: str) -> tuple[dict[str, str], str]:
    match = _FRONT_MATTER.match(text.strip() + ("\n" if not text.endswith("\n") else ""))
    if not match:
        return {}, text
    meta: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        meta[key.strip()] = value.strip().strip('"').strip("'")
    return meta, match.group(2).strip()


@lru_cache
def load_role_template(role: UserRole) -> RoleTemplate:
    filename = "soc_analyst.md" if role == UserRole.SOC_ANALYST else "ciso.md"
    path = _PROMPTS_DIR / filename
    raw = path.read_text(encoding="utf-8")
    meta, body = _parse_front_matter(raw)
    return RoleTemplate(
        template_id=meta.get("template_id") or role.value,
        template_version=meta.get("template_version") or "0.0.0",
        role=role,
        body=body,
    )
