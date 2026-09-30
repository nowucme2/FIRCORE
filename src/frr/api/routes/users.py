"""User management.

An administrator manages every account. A consultant manages the accounts they
created -- their own clients, as customers -- which is onboarding an engagement
rather than administering the tool. Authorisation is decided here and in
`UserDirectory`, not by which tab the browser drew.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from frr.api.dependencies import require_role
from frr.api.schemas import UserCreateRequest, UserResponse, UserUpdateRequest
from frr.application.user_directory import UserDirectory, UserDirectoryError

router = APIRouter(dependencies=[Depends(require_role("admin", "consultant"))])

_manager = require_role("admin", "consultant")


def _response(account) -> UserResponse:
    return UserResponse(**account.public())


def _refuse(exc: UserDirectoryError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("", response_model=list[UserResponse])
def list_users(user: dict = Depends(_manager)) -> list[UserResponse]:
    return [_response(account) for account in UserDirectory().list_users(actor=user)]


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreateRequest, user: dict = Depends(_manager)) -> UserResponse:
    directory = UserDirectory()
    try:
        directory.assert_may_create(user, payload.role)
        account = directory.create(
            email=str(payload.email),
            password=payload.password,
            role=payload.role,
            name=payload.name,
            created_by=user["sub"],
            organisation=payload.organisation,
        )
    except UserDirectoryError as exc:
        raise _refuse(exc) from exc
    return _response(account)


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str, payload: UserUpdateRequest, user: dict = Depends(_manager)
) -> UserResponse:
    directory = UserDirectory()
    try:
        directory.assert_may_manage(user, directory.get(user_id))
        if payload.role is not None:
            directory.assert_may_create(user, payload.role)
        account = directory.update(
            user_id,
            name=payload.name,
            role=payload.role,
            active=payload.active,
            password=payload.password,
            organisation=payload.organisation,
        )
    except UserDirectoryError as exc:
        raise _refuse(exc) from exc
    return _response(account)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: str, user: dict = Depends(_manager)) -> None:
    directory = UserDirectory()
    try:
        directory.assert_may_manage(user, directory.get(user_id))
        directory.delete(user_id)
    except UserDirectoryError as exc:
        raise _refuse(exc) from exc
