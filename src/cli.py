"""CLI entry point for the credential rotation enforcer."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from alerter import LogAlerter, alert_overdue
from models import Credential, CredentialType
from report import render_json, render_text
from store import CredentialStore


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cred-rotate",
        description="Credential rotation policy enforcer",
    )
    parser.add_argument("--db", default="credentials.db", help="SQLite database path")
    sub = parser.add_subparsers(dest="cmd")

    # register
    p_reg = sub.add_parser("register", help="Register a new credential for tracking")
    p_reg.add_argument("--name", required=True)
    p_reg.add_argument("--type", required=True, choices=[t.value for t in CredentialType])
    p_reg.add_argument("--owner", required=True)
    p_reg.add_argument("--rotation-days", type=int, required=True)
    p_reg.add_argument("--notes", default="")

    # rotate
    p_rot = sub.add_parser("rotate", help="Mark a credential as rotated")
    p_rot.add_argument("--name", required=True)

    # remove
    p_rm = sub.add_parser("remove", help="Stop tracking a credential")
    p_rm.add_argument("--name", required=True)

    # status
    sub.add_parser("status", help="Show rotation status for all credentials")

    # report
    p_rep = sub.add_parser("report", help="Generate compliance report")
    p_rep.add_argument("--json", action="store_true", help="Output JSON")
    p_rep.add_argument("--warning-days", type=int, default=7)

    # alert
    p_alert = sub.add_parser("alert", help="Send alerts for overdue credentials")
    p_alert.add_argument("--warning-days", type=int, default=7)

    args = parser.parse_args()

    if not args.cmd:
        parser.print_help()
        return 0

    store = CredentialStore(args.db)

    try:
        if args.cmd == "register":
            cred = Credential(
                name=args.name,
                cred_type=CredentialType(args.type),
                owner=args.owner,
                rotation_days=args.rotation_days,
                last_rotated=datetime.utcnow(),
                notes=args.notes,
            )
            store.add(cred)
            print(f"Registered: {cred.name} (rotate every {cred.rotation_days} days)")

        elif args.cmd == "rotate":
            cred = store.rotate(args.name)
            print(f"Rotated: {cred.name} — last_rotated updated to {cred.last_rotated.date()}")

        elif args.cmd == "remove":
            store.remove(args.name)
            print(f"Removed: {args.name}")

        elif args.cmd == "status":
            creds = store.list_all()
            if not creds:
                print("No credentials tracked.")
                return 0
            now = datetime.utcnow()
            for cred in creds:
                st = cred.status(now)
                icon = {"COMPLIANT": "✅", "DUE_SOON": "⚠️ ", "OVERDUE": "❌"}[st.value]
                print(f" {icon} {cred.name:<32} {cred.days_until_due(now):+4d}d  [{st.value}]  owner: {cred.owner}")

        elif args.cmd == "report":
            creds = store.list_all()
            if args.json:
                print(render_json(creds))
            else:
                print(render_text(creds))

        elif args.cmd == "alert":
            creds = store.list_all()
            alerter = LogAlerter()
            alerted = alert_overdue(creds, alerter, warning_days=args.warning_days)
            for subject, body in alerter.sent:
                print(f"\n{subject}\n{body}")
            if not alerted:
                print("No alerts — all credentials are compliant.")

    except (KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
