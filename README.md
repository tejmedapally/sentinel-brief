# Sentinel Brief

Authenticated SIEM investigation workspace (Angular + FastAPI) for the Meridian Health Partners synthetic pack: cited multi-incident timeline, panels, role-aware chat, and a golden evaluation gate.

## Layout

| Path | Purpose |
|------|---------|
| `backend/` | FastAPI API (`sentinel_brief`) |
| `frontend/` | Angular UI (`sentinel-brief-ui`) |
| `data/` | SIEM packs + ATT&CK catalogue |
| `evals/` | Golden pack + `run_eval.py` (release gate) |
| `specs/001-incident-investigation/` | Spec, plan, quickstart |

## Local run

```powershell
# Backend
cd backend
uv sync
copy .env.example .env   # if needed
uv run uvicorn sentinel_brief.api.main:app --reload --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm start
```

Seeded users: see `backend/README.md` (`analyst` / `ciso`).

## Golden evaluation gate (US7)

Fail-closed single command (from `backend/`):

```powershell
cd backend
uv sync
$env:CHAT_MODE="offline"
uv run python -m sentinel_brief.scripts.run_eval
# or: uv run sentinel-brief-eval
```

Scores reconstruction, alert preservation, origins, citation invent-checks, dataset integrity, and Appendix A × both roles. Golden data lives only under `evals/golden/` and must not be read by the live investigation path.

Full validation scenarios: [specs/001-incident-investigation/quickstart.md](specs/001-incident-investigation/quickstart.md).
