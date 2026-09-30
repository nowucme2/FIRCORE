"""Local accounts, their roles, and the password check behind sign-in.

`UserRecord` exists in `infrastructure/models.py`, but `settings.database_url`
defaults to an in-memory SQLite, so a database-backed account would be gone on
the next restart. Reviews, history and stored files are all kept as files under
`storage_root`; accounts are kept the same way, beside `_history` and `_users`,
so an operator can run the tool without provisioning Postgres.

Sign-in used to be a hard-coded address that always minted `role: "admin"`.
The bootstrap account survives as the seed written when no account file exists,
so an existing deployment keeps working and keeps its stored reviews: those are
partitioned by a hash of the sign-in address, which has not changed.
"""

import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from passlib.context import CryptContext

from frr.core.config import settings

ROLES = ("admin", "consultant", "customer")

BOOTSTRAP_EMAIL = "admin@example.com"
BOOTSTRAP_PASSWORD = "ChangeMe123!"

password_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


class UserDirectoryError(ValueError):
    """A request that the directory refuses: duplicate address, unknown role."""


@dataclass(frozen=True)
class UserAccount:
    id: str
    email: str
    name: str
    role: str
    active: bool
    created_at: str
    password_hash: str
    #: Sign-in address of whoever created the account. A consultant onboards
    #: their own client as a customer and manages only those; an administrator
    #: sees every account. Empty for the seeded bootstrap administrator.
    created_by: str = ""
    #: The client company a customer belongs to. Reviews are attributed to a
    #: client by this name, so every customer of one company sees the same
    #: reviews, and a consultant's clients are the companies of the customers
    #: they onboarded.
    organisation: str = ""

    @property
    def client(self) -> str:
        """The client this account belongs to; a customer with no company is its own."""
        return self.organisation or (self.email if self.role == "customer" else "")

    def public(self) -> dict:
        """The account without its password hash, for an API response."""
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "active": self.active,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "organisation": self.organisation,
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalise_email(email: str) -> str:
    cleaned = (email or "").strip().lower()
    if not cleaned or "@" not in cleaned:
        raise UserDirectoryError("A valid email address is required.")
    return cleaned


def _validate_role(role: str) -> str:
    if role not in ROLES:
        raise UserDirectoryError(f"Role must be one of: {', '.join(ROLES)}.")
    return role


def _validate_password(password: str) -> str:
    if len(password or "") < 8:
        raise UserDirectoryError("Password must be at least 8 characters.")
    return password


class UserDirectory:
    """Every account the tool knows, held in one JSON file."""

    def __init__(self, root: Path | None = None) -> None:
        base = root or Path(settings.storage_root)
        base.mkdir(parents=True, exist_ok=True)
        self.path = (base / "_accounts.json").resolve()

    # ----- persistence -------------------------------------------------

    def _read(self) -> list[UserAccount]:
        if not self.path.exists():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return []
        accounts = []
        for entry in raw if isinstance(raw, list) else []:
            try:
                accounts.append(
                    UserAccount(
                        id=entry["id"],
                        email=entry["email"],
                        name=entry.get("name", ""),
                        role=entry.get("role", "consultant"),
                        active=bool(entry.get("active", True)),
                        created_at=entry.get("created_at", _now()),
                        password_hash=entry["password_hash"],
                        created_by=entry.get("created_by", ""),
                        organisation=entry.get("organisation", ""),
                    )
                )
            except KeyError:
                continue
        return accounts

    def _write(self, accounts: list[UserAccount]) -> None:
        payload = [
            {
                "id": a.id,
                "email": a.email,
                "name": a.name,
                "role": a.role,
                "active": a.active,
                "created_at": a.created_at,
                "password_hash": a.password_hash,
                "created_by": a.created_by,
                "organisation": a.organisation,
            }
            for a in accounts
        ]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def _accounts(self) -> list[UserAccount]:
        """Every account, seeding the bootstrap administrator on first use."""
        accounts = self._read()
        if not accounts:
            accounts = [
                UserAccount(
                    id=str(uuid4()),
                    email=BOOTSTRAP_EMAIL,
                    name="Administrator",
                    role="admin",
                    active=True,
                    created_at=_now(),
                    password_hash=password_context.hash(BOOTSTRAP_PASSWORD),
                    created_by="",
                )
            ]
            self._write(accounts)
        return accounts

    # ----- queries -----------------------------------------------------

    def list_users(self, actor: dict | None = None) -> list[UserAccount]:
        """The accounts this actor may see.

        An administrator sees every account. A consultant sees only the ones
        they created -- their own clients -- because user management for them is
        onboarding a customer to an engagement, not administering the tool.
        """
        accounts = self._accounts()
        if actor and actor.get("role") != "admin":
            email = (actor.get("sub") or "").strip().lower()
            accounts = [a for a in accounts if a.created_by == email]
        return sorted(
            accounts, key=lambda a: (ROLES.index(a.role) if a.role in ROLES else 9, a.email)
        )

    # ----- who may act on whom -----------------------------------------

    #: What each role may create. An administrator can make anyone; a consultant
    #: onboards clients and nothing else, so they cannot mint themselves a peer
    #: or an administrator.
    CREATABLE_ROLES = {
        "admin": set(ROLES),
        "consultant": {"customer"},
        "customer": set(),
    }

    def assert_may_create(self, actor: dict, role: str) -> None:
        allowed = self.CREATABLE_ROLES.get(actor.get("role", ""), set())
        if role not in allowed:
            raise UserDirectoryError(
                "A consultant can create customer accounts only."
                if actor.get("role") == "consultant"
                else "You cannot create an account with that role."
            )

    def assert_may_manage(self, actor: dict, target: UserAccount) -> None:
        """Refuse a change to an account outside the actor's reach."""
        if actor.get("role") == "admin":
            return
        email = (actor.get("sub") or "").strip().lower()
        if target.created_by != email:
            raise UserDirectoryError("You can only manage accounts you created.")

    def get(self, user_id: str) -> UserAccount:
        for account in self._accounts():
            if account.id == user_id:
                return account
        raise UserDirectoryError("No such user.")

    def find_by_email(self, email: str) -> UserAccount | None:
        wanted = (email or "").strip().lower()
        for account in self._accounts():
            if account.email == wanted:
                return account
        return None

    def authenticate(self, email: str, password: str) -> UserAccount | None:
        """The account for these credentials, or None.

        A deactivated account is refused here rather than at the route, so no
        caller can mint a token for one by reaching for `find_by_email`.
        """
        account = self.find_by_email(email)
        if account is None or not account.active:
            return None
        if not password_context.verify(password, account.password_hash):
            return None
        return account

    # ----- mutations ---------------------------------------------------

    def create(
        self,
        email: str,
        password: str,
        role: str,
        name: str = "",
        created_by: str = "",
        organisation: str = "",
    ) -> UserAccount:
        address = _normalise_email(email)
        _validate_role(role)
        _validate_password(password)
        accounts = self._accounts()
        if any(a.email == address for a in accounts):
            raise UserDirectoryError(f"{address} already has an account.")
        account = UserAccount(
            id=str(uuid4()),
            email=address,
            name=(name or "").strip(),
            role=role,
            active=True,
            created_at=_now(),
            password_hash=password_context.hash(password),
            created_by=(created_by or "").strip().lower(),
            organisation=(organisation or "").strip(),
        )
        accounts.append(account)
        self._write(accounts)
        return account

    def update(
        self,
        user_id: str,
        *,
        name: str | None = None,
        role: str | None = None,
        active: bool | None = None,
        password: str | None = None,
        organisation: str | None = None,
    ) -> UserAccount:
        accounts = self._accounts()
        for index, account in enumerate(accounts):
            if account.id != user_id:
                continue
            changes: dict = {}
            if name is not None:
                changes["name"] = name.strip()
            if role is not None:
                changes["role"] = _validate_role(role)
            if active is not None:
                changes["active"] = bool(active)
            if organisation is not None:
                changes["organisation"] = organisation.strip()
            if password is not None:
                changes["password_hash"] = password_context.hash(_validate_password(password))
            updated = replace(account, **changes)
            self._guard_last_admin(accounts, index, updated)
            accounts[index] = updated
            self._write(accounts)
            return updated
        raise UserDirectoryError("No such user.")

    def delete(self, user_id: str) -> None:
        accounts = self._accounts()
        for index, account in enumerate(accounts):
            if account.id != user_id:
                continue
            self._guard_last_admin(accounts, index, None)
            del accounts[index]
            self._write(accounts)
            return
        raise UserDirectoryError("No such user.")

    @staticmethod
    def _guard_last_admin(
        accounts: list[UserAccount], index: int, updated: UserAccount | None
    ) -> None:
        """Refuse a change that would leave nobody able to administer the tool.

        Demoting, deactivating or deleting the only administrator locks every
        account out of user management with no way back through the interface.
        """
        was_admin = accounts[index].role == "admin" and accounts[index].active
        still_admin = updated is not None and updated.role == "admin" and updated.active
        if not was_admin or still_admin:
            return
        others = [
            a
            for position, a in enumerate(accounts)
            if position != index and a.role == "admin" and a.active
        ]
        if not others:
            raise UserDirectoryError(
                "This is the only active administrator. Promote another account first."
            )
