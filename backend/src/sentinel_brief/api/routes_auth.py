"""Auth HTTP routes per contracts/api-openapi.yaml."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.api.deps import CurrentUser
from sentinel_brief.auth import AuthError, login, logout
from sentinel_brief.models import UserPublic

router = APIRouter(prefix="/auth", tags=["auth"])
_bearer = HTTPBearer(auto_error=True)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class AuthSessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: str = "bearer"
    user: UserPublic


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_200_OK,
    summary="Sign in",
)
def auth_login(body: LoginRequest) -> AuthSessionResponse:
    try:
        session = login(body.username, body.password)
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    return AuthSessionResponse(
        access_token=session.access_token,
        token_type=session.token_type,
        user=session.user,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Sign out",
    response_class=Response,
)
def auth_logout(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
) -> Response:
    logout(credentials.credentials)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/me",
    response_model=UserPublic,
    summary="Current user",
)
def auth_me(user: CurrentUser) -> UserPublic:
    return user
