"""SQLite-backed credential store."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Iterator, List, Optional

from models import Credential, CredentialType


_DDL = """
CREATE TABLE IF NOT EXISTS credentials (
    name          TEXT PRIMARY KEY,
    cred_type     TEXT NOT NULL,
    owner         TEXT NOT NULL,
    rotation_days INTEGER NOT NULL,
    last_rotated  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    notes         TEXT NOT NULL DEFAULT ''
)
"""

_ISO = "%Y-%m-%dT%H:%M:%S.%f"


def _parse_dt(s: str) -> datetime:
    try:
        return datetime.strptime(s, _ISO)
    except ValueError:
        return datetime.fromisoformat(s)


class CredentialStore:
    """Persistent credential store backed by SQLite.

    Use db_path=':memory:' in tests for a fast, isolated in-memory database.
    """

    def __init__(self, db_path: str = "credentials.db") -> None:
        self._path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(_DDL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ------------------------------------------------------------------
    # Mutations
    # ------------------------------------------------------------------

    def add(self, cred: Credential) -> None:
        """Insert a new credential; raises ValueError if name already exists."""
        try:
            self._conn.execute(
                """INSERT INTO credentials
                   (name, cred_type, owner, rotation_days, last_rotated, created_at, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    cred.name,
                    cred.cred_type.value,
                    cred.owner,
                    cred.rotation_days,
                    cred.last_rotated.strftime(_ISO),
                    cred.created_at.strftime(_ISO),
                    cred.notes,
                ),
            )
            self._conn.commit()
        except sqlite3.IntegrityError:
            raise ValueError(f"credential '{cred.name}' already exists")

    def rotate(self, name: str, when: Optional[datetime] = None) -> Credential:
        """Mark a credential as rotated; returns the updated Credential."""
        when = when or datetime.utcnow()
        cursor = self._conn.execute(
            "UPDATE credentials SET last_rotated=? WHERE name=?",
            (when.strftime(_ISO), name),
        )
        self._conn.commit()
        if cursor.rowcount == 0:
            raise KeyError(f"credential '{name}' not found")
        return self.get(name)

    def remove(self, name: str) -> None:
        """Delete a credential by name; raises KeyError if not found."""
        cursor = self._conn.execute("DELETE FROM credentials WHERE name=?", (name,))
        self._conn.commit()
        if cursor.rowcount == 0:
            raise KeyError(f"credential '{name}' not found")

    def update_policy(self, name: str, rotation_days: int) -> Credential:
        """Update the rotation policy for an existing credential."""
        cursor = self._conn.execute(
            "UPDATE credentials SET rotation_days=? WHERE name=?",
            (rotation_days, name),
        )
        self._conn.commit()
        if cursor.rowcount == 0:
            raise KeyError(f"credential '{name}' not found")
        return self.get(name)

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get(self, name: str) -> Credential:
        """Fetch a single credential; raises KeyError if not found."""
        row = self._conn.execute(
            "SELECT * FROM credentials WHERE name=?", (name,)
        ).fetchone()
        if row is None:
            raise KeyError(f"credential '{name}' not found")
        return self._row_to_cred(row)

    def list_all(self) -> List[Credential]:
        """Return all credentials ordered by name."""
        rows = self._conn.execute(
            "SELECT * FROM credentials ORDER BY name"
        ).fetchall()
        return [self._row_to_cred(r) for r in rows]

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0]

    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_cred(row: sqlite3.Row) -> Credential:
        return Credential(
            name=row["name"],
            cred_type=CredentialType(row["cred_type"]),
            owner=row["owner"],
            rotation_days=row["rotation_days"],
            last_rotated=_parse_dt(row["last_rotated"]),
            created_at=_parse_dt(row["created_at"]),
            notes=row["notes"],
        )
