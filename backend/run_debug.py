"""Debug entrypoint: run under Cursor Debug FastAPI (venv + single-process uvicorn)."""

from __future__ import annotations

import uvicorn

if __name__ == "__main__":
    # reload=False keeps one process so debugpy breakpoints hit request handlers
    uvicorn.run(
        "sentinel_brief.api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
        workers=1,
    )
