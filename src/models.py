"""Core data models for the credential rotation enforcer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class CredentialType(str, Enum):
    DATABASE    = "database"
    API_KEY     = "api_key"
    SSH_KEY     = "ssh_key"
    CERTIFICATE = "certificate"
    OAUTH_TOKEN = "oauth_token"
    PASSWORD    = "password"


class RotationStatus(str, Enum):
    COMPLIANT = "COMPLIANT"   # within rotation window
    DUE_SOON  = "DUE_SOON"   # overdue within the warning window
    OVERDUE   = "OVERDUE"    # past the rotation deadline


@dataclass
class Credential:
    """A tracked credential with its rotation policy."""

    name:          str
    cred_type:     CredentialType
    owner:         str
    rotation_days: int           # how often this credential must be rotated
    last_rotated:  datetime      # UTC timestamp of last rotation
    created_at:    datetime = field(default_factory=datetime.utcnow)
    notes:         str = ""

    # -----------------------------------------------------------------------
    # Computed properties (require an explicit 'now' for determinism in tests)
    # -----------------------------------------------------------------------

    def days_since_rotation(self, now: Optional[datetime] = None) -> int:
        """Number of full days since last_rotated."""
        if now is None:
            now = datetime.utcnow()
        delta = now - self.last_rotated
        return max(0, delta.days)

    def days_until_due(self, now: Optional[datetime] = None) -> int:
        """Days remaining before rotation is required (negative = already overdue)."""
        return self.rotation_days - self.days_since_rotation(now)

    def status(
        self,
        now: Optional[datetime] = None,
        warning_days: int = 7,
    ) -> RotationStatus:
        """Return the current rotation status.

        Args:
            now:          Reference timestamp (defaults to utcnow).
            warning_days: How many days before deadline to show DUE_SOON.
        """
        remaining = self.days_until_due(now)
        if remaining < 0:
            return RotationStatus.OVERDUE
        if remaining <= warning_days:
            return RotationStatus.DUE_SOON
        return RotationStatus.COMPLIANT

    def to_dict(self, now: Optional[datetime] = None) -> dict:
        return {
            "name":          self.name,
            "type":          self.cred_type.value,
            "owner":         self.owner,
            "rotation_days": self.rotation_days,
            "last_rotated":  self.last_rotated.isoformat(),
            "days_since":    self.days_since_rotation(now),
            "days_until_due": self.days_until_due(now),
            "status":        self.status(now).value,
            "notes":         self.notes,
        }
