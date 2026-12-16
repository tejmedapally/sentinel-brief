"""FastAPI dependencies: Bearer JWT → current user."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from sentinel_brief.auth import AuthError, get_current_user
from sentinel_brief.models import UserPublic

_bearer = HTTPBearer(auto_error=True)


def get_current_user_dep(
    credentials: Annotated[HTTPAuthorizationCredentials, Depends(_bearer)],
) -> UserPublic:
    """
    Read Authorization: Bearer <token>, resolve UserPublic, or raise 401.
    Use on protected routes: user: UserPublic = Depends(get_current_user_dep)
    """
    try:
        return get_current_user(credentials.credentials)
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


CurrentUser = Annotated[UserPublic, Depends(get_current_user_dep)]
