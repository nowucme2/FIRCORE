"""Which client a scan belongs to, and which clients a person works with.

A client is a customer company, named on its customer accounts
(`UserAccount.organisation`).  A scan is attributed to one client when it is
run: a customer's scans always belong to their own company; a consultant or
administrator names the client on upload.  Everything the dashboards show per
client, and which reviews a customer may open, follows from that attribution.
"""

from __future__ import annotations

from frr.application.scan_registry import ScanRegistry
from frr.application.user_directory import UserAccount, UserDirectory


class ClientDirectory:
    def __init__(self, users: UserDirectory | None = None, scans: ScanRegistry | None = None) -> None:
        self.users = users or UserDirectory()
        self.scans = scans or ScanRegistry()

    def account(self, user: dict) -> UserAccount | None:
        return self.users.find_by_email(user.get("sub", ""))

    def client_of(self, user: dict) -> str:
        """A customer's own company; empty for anyone else."""
        account = self.account(user)
        if account is None or account.role != "customer":
            return ""
        return account.client

    def clients_for(self, user: dict) -> list[str]:
        """The clients this person works with, by name."""
        role = user.get("role")
        email = (user.get("sub") or "").strip().lower()
        if role == "customer":
            own = self.client_of(user)
            return [own] if own else []
        accounts = self.users.list_users()
        names: set[str] = set()
        for account in accounts:
            if account.role != "customer" or not account.client:
                continue
            if role == "admin" or account.created_by == email:
                names.add(account.client)
        for record in self.scans.list():
            if record.client and (role == "admin" or record.owner == email):
                names.add(record.client)
        return sorted(names, key=str.lower)

    def resolve_upload_client(self, user: dict, requested: str) -> str:
        """The client a new scan is attributed to.

        A customer cannot name another company: their scans are their own
        company's, whatever the form says.
        """
        if user.get("role") == "customer":
            return self.client_of(user)
        return (requested or "").strip()[:120]
