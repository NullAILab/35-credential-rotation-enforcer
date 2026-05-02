"""Alert channels for overdue credential notifications."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Callable, List, Optional

from models import Credential, RotationStatus


# ---------------------------------------------------------------------------
# Alert channel interface
# ---------------------------------------------------------------------------

class AlertChannel(ABC):
    """Base class for all notification channels."""

    @abstractmethod
    def send(self, subject: str, body: str) -> bool:
        """Send an alert.  Returns True on success, False on failure."""


# ---------------------------------------------------------------------------
# Concrete channels
# ---------------------------------------------------------------------------

class LogAlerter(AlertChannel):
    """Collects alerts in memory — useful for testing and local runs."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    def send(self, subject: str, body: str) -> bool:
        self.sent.append((subject, body))
        return True


# HTTP post function type alias
HTTPPost = Callable[[str, dict, dict], int]  # url, headers, json_body → status_code


class SlackAlerter(AlertChannel):
    """Sends alerts to a Slack webhook URL.

    The http_post callable is injectable for offline testing.
    """

    def __init__(
        self,
        webhook_url: str,
        http_post: Optional[HTTPPost] = None,
    ) -> None:
        self._url = webhook_url
        self._post = http_post or _real_post

    def send(self, subject: str, body: str) -> bool:
        payload = {"text": f"*{subject}*\n{body}"}
        status = self._post(self._url, {}, payload)
        return status == 200


def _real_post(url: str, headers: dict, data: dict) -> int:
    import urllib.request
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except Exception:
        return 500


# ---------------------------------------------------------------------------
# Alert dispatcher
# ---------------------------------------------------------------------------

def alert_overdue(
    credentials: List[Credential],
    channel: AlertChannel,
    now: Optional[datetime] = None,
    warning_days: int = 7,
) -> List[Credential]:
    """Send alerts for OVERDUE and DUE_SOON credentials.

    Returns the list of credentials that triggered alerts.
    """
    alerted: list[Credential] = []

    for cred in credentials:
        st = cred.status(now, warning_days)
        if st == RotationStatus.OVERDUE:
            days = cred.days_since_rotation(now) - cred.rotation_days
            subject = f"🚨 OVERDUE: {cred.name}"
            body = (
                f"Credential '{cred.name}' ({cred.cred_type.value}) owned by {cred.owner} "
                f"is {days} day(s) past its {cred.rotation_days}-day rotation deadline.\n"
                f"Last rotated: {cred.last_rotated.date()}"
            )
            channel.send(subject, body)
            alerted.append(cred)

        elif st == RotationStatus.DUE_SOON:
            remaining = cred.days_until_due(now)
            subject = f"⚠️  DUE SOON: {cred.name}"
            body = (
                f"Credential '{cred.name}' ({cred.cred_type.value}) owned by {cred.owner} "
                f"must be rotated within {remaining} day(s).\n"
                f"Last rotated: {cred.last_rotated.date()}"
            )
            channel.send(subject, body)
            alerted.append(cred)

    return alerted
