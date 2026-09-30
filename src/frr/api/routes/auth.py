from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from jose import jwt

from frr.api.dependencies import require_user
from frr.api.schemas import (
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    SessionResponse,
    TokenResponse,
)
from frr.application.activity import ActivityTracker
from frr.application.user_directory import UserDirectory, UserDirectoryError
from frr.core.config import settings

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest) -> TokenResponse:
    # Sign-in reads the account directory rather than one hard-coded address,
    # so the role in the token is the role an administrator assigned.
    account = UserDirectory().authenticate(payload.email, payload.password)
    if account is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    ActivityTracker().record_login(account.email)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_minutes)
    token = jwt.encode(
        {"sub": account.email, "role": account.role, "name": account.name, "exp": expires_at},
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    return TokenResponse(access_token=token, role=account.role, name=account.name)


@router.get("/session", response_model=SessionResponse)
def session(user: dict = Depends(require_user)) -> SessionResponse:
    """Who the bearer of this token is.

    The interface decides which tabs to build from the role, so it needs the
    role without decoding the token itself.
    """
    return SessionResponse(email=user["sub"], role=user["role"], name=user.get("name", ""))


def _own_account(user: dict):
    """The signed-in account, by the address in its token.

    The token carries no account id, so the address is the link -- and it is
    the same address the stored reviews are partitioned by.
    """
    account = UserDirectory().find_by_email(user["sub"])
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return account


@router.patch("/profile", response_model=SessionResponse)
def update_profile(
    payload: ProfileUpdateRequest, user: dict = Depends(require_user)
) -> SessionResponse:
    """A person edits their own display name.

    Separate from `/users`, which manages *other* accounts: that is
    administrator and consultant work, so a customer could never reach their own
    record through it.
    """
    account = _own_account(user)
    try:
        updated = UserDirectory().update(account.id, name=payload.name)
    except UserDirectoryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return SessionResponse(email=updated.email, role=updated.role, name=updated.name)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    payload: PasswordChangeRequest, user: dict = Depends(require_user)
) -> None:
    """Change your own password, proving you know the current one.

    `authenticate` is reused rather than re-implemented, so a deactivated
    account cannot change its password back into use.
    """
    directory = UserDirectory()
    account = _own_account(user)
    if directory.authenticate(account.email, payload.current_password) is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect."
        )
    try:
        directory.update(account.id, password=payload.new_password)
    except UserDirectoryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
