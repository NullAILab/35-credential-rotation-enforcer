"""Tests for the credential rotation enforcer — all offline, in-memory SQLite."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from alerter import LogAlerter, SlackAlerter, alert_overdue
from models import Credential, CredentialType, RotationStatus
from report import ComplianceSummary, build_summary, render_json, render_text
from store import CredentialStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def store():
    """In-memory SQLite store, auto-closed after each test."""
    s = CredentialStore(":memory:")
    yield s
    s.close()


def make_cred(
    name: str = "test-key",
    cred_type: CredentialType = CredentialType.API_KEY,
    owner: str = "team@example.com",
    rotation_days: int = 90,
    days_ago: int = 0,  # how many days ago was it last rotated
) -> Credential:
    last_rotated = datetime(2026, 1, 1) - timedelta(days=days_ago)
    return Credential(
        name=name,
        cred_type=cred_type,
        owner=owner,
        rotation_days=rotation_days,
        last_rotated=last_rotated,
        created_at=last_rotated,
    )


# Reference "now" for deterministic tests
NOW = datetime(2026, 5, 1, 12, 0, 0)


# ---------------------------------------------------------------------------
# Credential model
# ---------------------------------------------------------------------------

class TestCredential:
    def test_days_since_rotation(self):
        cred = make_cred(days_ago=45)
        now = cred.last_rotated + timedelta(days=45)
        assert cred.days_since_rotation(now) == 45

    def test_days_since_rotation_zero_when_just_rotated(self):
        cred = make_cred(days_ago=0)
        assert cred.days_since_rotation(cred.last_rotated) == 0

    def test_days_until_due(self):
        cred = make_cred(rotation_days=90, days_ago=30)
        now = cred.last_rotated + timedelta(days=30)
        assert cred.days_until_due(now) == 60

    def test_days_until_due_negative_when_overdue(self):
        cred = make_cred(rotation_days=90, days_ago=100)
        now = cred.last_rotated + timedelta(days=100)
        assert cred.days_until_due(now) == -10

    def test_status_compliant(self):
        cred = make_cred(rotation_days=90, days_ago=10)
        now = cred.last_rotated + timedelta(days=10)
        assert cred.status(now) == RotationStatus.COMPLIANT

    def test_status_due_soon_within_7_days(self):
        cred = make_cred(rotation_days=90, days_ago=85)
        now = cred.last_rotated + timedelta(days=85)  # 5 days left
        assert cred.status(now) == RotationStatus.DUE_SOON

    def test_status_due_soon_exactly_7_days(self):
        cred = make_cred(rotation_days=90, days_ago=83)
        now = cred.last_rotated + timedelta(days=83)  # exactly 7 days left
        assert cred.status(now) == RotationStatus.DUE_SOON

    def test_status_overdue(self):
        cred = make_cred(rotation_days=90, days_ago=91)
        now = cred.last_rotated + timedelta(days=91)
        assert cred.status(now) == RotationStatus.OVERDUE

    def test_status_custom_warning_days(self):
        cred = make_cred(rotation_days=90, days_ago=78)
        now = cred.last_rotated + timedelta(days=78)  # 12 days left
        assert cred.status(now, warning_days=14) == RotationStatus.DUE_SOON
        assert cred.status(now, warning_days=7) == RotationStatus.COMPLIANT

    def test_to_dict_contains_status(self):
        cred = make_cred(rotation_days=90, days_ago=5)
        now = cred.last_rotated + timedelta(days=5)
        d = cred.to_dict(now)
        assert d["status"] == "COMPLIANT"
        assert d["days_since"] == 5
        assert d["days_until_due"] == 85

    def test_to_dict_contains_required_fields(self):
        cred = make_cred()
        d = cred.to_dict(cred.last_rotated)
        for key in ("name", "type", "owner", "rotation_days", "last_rotated", "status"):
            assert key in d, f"missing key: {key}"


# ---------------------------------------------------------------------------
# CredentialStore
# ---------------------------------------------------------------------------

class TestCredentialStore:
    def test_add_and_get(self, store):
        cred = make_cred(name="db-pass")
        store.add(cred)
        retrieved = store.get("db-pass")
        assert retrieved.name == "db-pass"
        assert retrieved.cred_type == CredentialType.API_KEY

    def test_add_duplicate_raises(self, store):
        store.add(make_cred(name="dup"))
        with pytest.raises(ValueError, match="already exists"):
            store.add(make_cred(name="dup"))

    def test_get_missing_raises(self, store):
        with pytest.raises(KeyError):
            store.get("nonexistent")

    def test_remove(self, store):
        store.add(make_cred(name="to-remove"))
        store.remove("to-remove")
        assert store.count() == 0

    def test_remove_missing_raises(self, store):
        with pytest.raises(KeyError):
            store.remove("ghost")

    def test_rotate_updates_last_rotated(self, store):
        cred = make_cred(name="api-key", days_ago=50)
        store.add(cred)
        new_time = datetime(2026, 5, 1, 8, 0, 0)
        updated = store.rotate("api-key", when=new_time)
        assert updated.last_rotated == new_time

    def test_rotate_missing_raises(self, store):
        with pytest.raises(KeyError):
            store.rotate("ghost")

    def test_list_all_empty(self, store):
        assert store.list_all() == []

    def test_list_all_multiple(self, store):
        store.add(make_cred(name="alpha"))
        store.add(make_cred(name="beta"))
        store.add(make_cred(name="gamma"))
        names = [c.name for c in store.list_all()]
        assert sorted(names) == ["alpha", "beta", "gamma"]

    def test_count(self, store):
        assert store.count() == 0
        store.add(make_cred(name="x"))
        assert store.count() == 1

    def test_update_policy(self, store):
        store.add(make_cred(name="key", rotation_days=90))
        updated = store.update_policy("key", rotation_days=30)
        assert updated.rotation_days == 30

    def test_update_policy_missing_raises(self, store):
        with pytest.raises(KeyError):
            store.update_policy("ghost", rotation_days=30)

    def test_cred_type_roundtrip(self, store):
        for ct in CredentialType:
            cred = make_cred(name=f"cred-{ct.value}", cred_type=ct)
            store.add(cred)
            retrieved = store.get(f"cred-{ct.value}")
            assert retrieved.cred_type == ct


# ---------------------------------------------------------------------------
# LogAlerter
# ---------------------------------------------------------------------------

class TestLogAlerter:
    def test_send_stores_message(self):
        alerter = LogAlerter()
        alerter.send("Subject", "Body text")
        assert len(alerter.sent) == 1
        assert alerter.sent[0] == ("Subject", "Body text")

    def test_send_returns_true(self):
        assert LogAlerter().send("s", "b") is True

    def test_multiple_sends(self):
        alerter = LogAlerter()
        alerter.send("A", "a")
        alerter.send("B", "b")
        assert len(alerter.sent) == 2


# ---------------------------------------------------------------------------
# SlackAlerter
# ---------------------------------------------------------------------------

class TestSlackAlerter:
    def test_send_passes_on_200(self):
        calls = []

        def fake_post(url, headers, data):
            calls.append((url, data))
            return 200

        alerter = SlackAlerter("https://hooks.slack.com/test", http_post=fake_post)
        assert alerter.send("Alert", "Something happened") is True
        assert len(calls) == 1
        assert "text" in calls[0][1]

    def test_send_fails_on_non_200(self):
        def fake_post(url, headers, data):
            return 500

        alerter = SlackAlerter("https://hooks.slack.com/test", http_post=fake_post)
        assert alerter.send("Alert", "msg") is False


# ---------------------------------------------------------------------------
# alert_overdue dispatcher
# ---------------------------------------------------------------------------

class TestAlertOverdue:
    def test_overdue_credential_triggers_alert(self):
        cred = make_cred(name="old-key", rotation_days=90, days_ago=100)
        now = cred.last_rotated + timedelta(days=100)
        alerter = LogAlerter()
        alerted = alert_overdue([cred], alerter, now=now)
        assert len(alerted) == 1
        assert alerted[0].name == "old-key"
        assert "OVERDUE" in alerter.sent[0][0]

    def test_due_soon_triggers_alert(self):
        cred = make_cred(name="almost-due", rotation_days=90, days_ago=85)
        now = cred.last_rotated + timedelta(days=85)
        alerter = LogAlerter()
        alerted = alert_overdue([cred], alerter, now=now)
        assert len(alerted) == 1
        assert "DUE SOON" in alerter.sent[0][0]

    def test_compliant_credential_no_alert(self):
        cred = make_cred(name="fresh-key", rotation_days=90, days_ago=10)
        now = cred.last_rotated + timedelta(days=10)
        alerter = LogAlerter()
        alerted = alert_overdue([cred], alerter, now=now)
        assert len(alerted) == 0
        assert len(alerter.sent) == 0

    def test_mixed_credentials_only_alerts_bad(self):
        creds = [
            make_cred(name="bad",  rotation_days=30, days_ago=40),
            make_cred(name="good", rotation_days=90, days_ago=5),
            make_cred(name="soon", rotation_days=90, days_ago=85),
        ]
        now = datetime(2026, 1, 1) + timedelta(days=40)
        alerter = LogAlerter()
        alerted = alert_overdue(creds, alerter, now=now)
        alerted_names = {c.name for c in alerted}
        assert "bad" in alerted_names
        assert "good" not in alerted_names

    def test_empty_list_no_alerts(self):
        alerter = LogAlerter()
        alerted = alert_overdue([], alerter)
        assert alerted == []


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

class TestReport:
    def _three_creds(self):
        return [
            make_cred(name="overdue-key", rotation_days=30, days_ago=40),
            make_cred(name="due-soon-key", rotation_days=30, days_ago=26),
            make_cred(name="compliant-key", rotation_days=90, days_ago=5),
        ]

    def _ref_now(self):
        # 40 days after the last_rotated baseline (2026-01-01 - 0 days = 2025-12-22)
        # Actually make_cred sets last_rotated = datetime(2026,1,1) - timedelta(days=days_ago)
        # So for days_ago=40 → last_rotated = 2025-11-22
        # We need now = last_rotated + timedelta(days=40)
        # But three creds have different last_rotated times.
        # Let's just use: now = datetime(2026, 1, 1) for simplicity
        # days_ago=40 → last_rotated = 2025-11-22, now=2026-01-01 → 40 days since
        return datetime(2026, 1, 1, 0, 0, 0)

    def test_build_summary_counts(self):
        creds = self._three_creds()
        now = self._ref_now()
        summary = build_summary(creds, now)
        assert summary.overdue >= 1
        assert summary.total == 3

    def test_compliance_pct_all_compliant(self):
        creds = [make_cred(name=f"k{i}", rotation_days=90, days_ago=5) for i in range(4)]
        now = creds[0].last_rotated + timedelta(days=5)
        summary = build_summary(creds, now)
        assert summary.compliance_pct == 100.0

    def test_compliance_pct_zero(self):
        creds = [make_cred(name=f"k{i}", rotation_days=30, days_ago=40) for i in range(3)]
        now = creds[0].last_rotated + timedelta(days=40)
        summary = build_summary(creds, now)
        assert summary.compliance_pct == 0.0

    def test_compliance_pct_empty(self):
        assert build_summary([]).compliance_pct == 100.0

    def test_render_text_contains_names(self):
        creds = self._three_creds()
        text = render_text(creds, self._ref_now())
        for cred in creds:
            assert cred.name in text

    def test_render_text_contains_overdue_section(self):
        cred = make_cred(name="old", rotation_days=30, days_ago=40)
        now = cred.last_rotated + timedelta(days=40)
        text = render_text([cred], now)
        assert "OVERDUE" in text

    def test_render_text_contains_compliance_pct(self):
        creds = [make_cred(name="k", rotation_days=90, days_ago=5)]
        now = creds[0].last_rotated + timedelta(days=5)
        text = render_text(creds, now)
        assert "100.0%" in text

    def test_render_json_valid(self):
        creds = self._three_creds()
        out = render_json(creds, self._ref_now())
        parsed = json.loads(out)
        assert "summary" in parsed
        assert "credentials" in parsed
        assert len(parsed["credentials"]) == 3

    def test_render_json_summary_fields(self):
        creds = [make_cred(name="k", rotation_days=90, days_ago=5)]
        now = creds[0].last_rotated + timedelta(days=5)
        out = render_json(creds, now)
        parsed = json.loads(out)
        for field in ("total", "compliant", "due_soon", "overdue", "compliance_pct"):
            assert field in parsed["summary"], f"missing field: {field}"
