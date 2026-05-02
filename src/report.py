"""Compliance report generation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from models import Credential, RotationStatus


@dataclass
class ComplianceSummary:
    total:     int
    compliant: int
    due_soon:  int
    overdue:   int

    @property
    def compliance_pct(self) -> float:
        if self.total == 0:
            return 100.0
        return round(100 * self.compliant / self.total, 1)

    def to_dict(self) -> dict:
        return {
            "total":          self.total,
            "compliant":      self.compliant,
            "due_soon":       self.due_soon,
            "overdue":        self.overdue,
            "compliance_pct": self.compliance_pct,
        }


def build_summary(
    credentials: List[Credential],
    now: Optional[datetime] = None,
    warning_days: int = 7,
) -> ComplianceSummary:
    compliant = due_soon = overdue = 0
    for cred in credentials:
        st = cred.status(now, warning_days)
        if st == RotationStatus.COMPLIANT:
            compliant += 1
        elif st == RotationStatus.DUE_SOON:
            due_soon += 1
        else:
            overdue += 1
    return ComplianceSummary(
        total=len(credentials),
        compliant=compliant,
        due_soon=due_soon,
        overdue=overdue,
    )


def render_text(
    credentials: List[Credential],
    now: Optional[datetime] = None,
    warning_days: int = 7,
) -> str:
    """Return a human-readable compliance report."""
    if now is None:
        now = datetime.utcnow()

    summary = build_summary(credentials, now, warning_days)

    by_status: dict[RotationStatus, list[Credential]] = {
        RotationStatus.OVERDUE:   [],
        RotationStatus.DUE_SOON:  [],
        RotationStatus.COMPLIANT: [],
    }
    for cred in credentials:
        by_status[cred.status(now, warning_days)].append(cred)

    lines: list[str] = []
    sep = "=" * 68
    lines.append(sep)
    lines.append("  CREDENTIAL ROTATION COMPLIANCE DASHBOARD")
    lines.append(f"  As of: {now.strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(sep)

    if by_status[RotationStatus.OVERDUE]:
        lines.append("\n  ❌ OVERDUE — rotate immediately:")
        for cred in by_status[RotationStatus.OVERDUE]:
            days_over = cred.days_since_rotation(now) - cred.rotation_days
            lines.append(
                f"  ❌  {cred.name:<30} {days_over:+4d}d  owner: {cred.owner}"
            )

    if by_status[RotationStatus.DUE_SOON]:
        lines.append("\n  ⚠️  DUE SOON — rotate within warning window:")
        for cred in by_status[RotationStatus.DUE_SOON]:
            remaining = cred.days_until_due(now)
            lines.append(
                f"  ⚠️   {cred.name:<30} {remaining:4d}d left  owner: {cred.owner}"
            )

    if by_status[RotationStatus.COMPLIANT]:
        lines.append("\n  ✅ COMPLIANT:")
        for cred in by_status[RotationStatus.COMPLIANT]:
            remaining = cred.days_until_due(now)
            lines.append(
                f"  ✅  {cred.name:<30} {remaining:4d}d left  owner: {cred.owner}"
            )

    lines.append(f"\n{sep}")
    lines.append(
        f"  OVERALL COMPLIANCE: {summary.compliance_pct}%  "
        f"({summary.compliant}/{summary.total} compliant, "
        f"{summary.due_soon} due-soon, {summary.overdue} overdue)"
    )
    lines.append(sep)
    return "\n".join(lines)


def render_json(
    credentials: List[Credential],
    now: Optional[datetime] = None,
    warning_days: int = 7,
) -> str:
    """Return a JSON compliance report."""
    if now is None:
        now = datetime.utcnow()
    summary = build_summary(credentials, now, warning_days)
    data = {
        "generated_at": now.isoformat(),
        "summary":      summary.to_dict(),
        "credentials":  [c.to_dict(now) for c in credentials],
    }
    return json.dumps(data, indent=2)
