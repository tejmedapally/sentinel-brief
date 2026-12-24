"""FastAPI application shell (CORS + health). Routes added in later tasks."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sentinel_brief.api.routes_auth import router as auth_router
from sentinel_brief.api.routes_chat import router as chat_router
from sentinel_brief.api.routes_investigations import router as investigations_router
from sentinel_brief.auth import ensure_seeded
from sentinel_brief.observability.langsmith import (
    configure_langsmith,
    langsmith_enabled,
)
from sentinel_brief.storage import ensure_tables


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_langsmith()
    ensure_tables()
    ensure_seeded()
    yield


app = FastAPI(
    title="Sentinel Brief API",
    version="0.1.0",
    description="Authenticated investigation API for feature 001-incident-investigation",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:4200",
        "http://127.0.0.1:4200",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(investigations_router)
app.include_router(chat_router)


@app.get("/health", tags=["ops"])
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "langsmith": "enabled" if langsmith_enabled() else "disabled",
    }
