# 35 — Credential Rotation Enforcer

> **Difficulty:** Intermediate | **Time:** 2–4 days | **Language:** Python

Tracks all credentials across your infrastructure, enforces rotation policies,
alerts when credentials are overdue, and provides a compliance dashboard.

---

## What It Does

- Registers credentials (API keys, DB passwords, SSH keys, certificates, OAuth tokens) with rotation policies
- Tracks days since last rotation and days remaining until deadline
- Status flags: **COMPLIANT** / **DUE_SOON** (within warning window) / **OVERDUE**
- Sends alerts via Slack webhook or console log
- Generates plain-text or JSON compliance reports
- FastAPI + Jinja2 web dashboard
- CLI: `register`, `rotate`, `status`, `report`, `alert`, `remove`

---

## Tech Stack

| Component  | Technology                   |
|------------|------------------------------|
| Language   | Python 3.10+                 |
| Storage    | SQLite (stdlib)              |
| Web UI     | FastAPI + Jinja2 (dark theme)|
| Alerts     | Injectable HTTP POST channel |
| Tests      | pytest (in-memory SQLite)    |

---

## Project Structure

```
35-credential-rotation-enforcer/
├── src/
│   ├── models.py          ← Credential, CredentialType, RotationStatus
│   ├── store.py           ← CredentialStore (SQLite, :memory: for tests)
│   ├── alerter.py         ← AlertChannel ABC, LogAlerter, SlackAlerter
│   ├── report.py          ← build_summary, render_text, render_json
│   ├── cli.py             ← argparse CLI
│   ├── app.py             ← FastAPI dashboard + REST API
│   └── templates/
│       └── dashboard.html ← dark-themed compliance dashboard
├── tests/
│   └── test_rotation_enforcer.py  ← 43 offline tests
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Usage

```bash
pip install -r requirements.txt

# Register a credential
python src/cli.py register \
  --name prod-db-password \
  --type database \
  --owner db-team@example.com \
  --rotation-days 90

# Show rotation status
python src/cli.py status

# Mark as rotated
python src/cli.py rotate --name prod-db-password

# Text compliance report
python src/cli.py report

# JSON compliance report
python src/cli.py report --json

# Send alerts for overdue/due-soon credentials
python src/cli.py alert

# Start the web dashboard
uvicorn src.app:app --port 8000
```

**Example status output:**

```
 ❌ prod-db-password            +145d  [OVERDUE]   owner: db-team@example.com
 ⚠️  github-deploy-token          +5d  [DUE_SOON]  owner: devops@example.com
 ✅ aws-access-key               -78d  [COMPLIANT] owner: platform@example.com
```

---

## REST API

| Method | Path                              | Description                  |
|--------|-----------------------------------|------------------------------|
| GET    | `/`                               | Web dashboard (HTML)         |
| GET    | `/api/health`                     | Health check                 |
| GET    | `/api/credentials`                | List all credentials + status|
| POST   | `/api/credentials`                | Register new credential      |
| POST   | `/api/credentials/{name}/rotate`  | Mark as rotated              |
| DELETE | `/api/credentials/{name}`         | Remove credential            |
| GET    | `/api/report`                     | JSON compliance report       |

---

## Running Tests

```bash
python -m pytest tests/ -v
```

All 43 tests use in-memory SQLite — no file system or network access.

---

## Learning Objectives

- Credential hygiene best practices (rotation intervals, expiry enforcement)
- SQLite persistence with Python's stdlib `sqlite3`
- Injectable dependencies for offline testing
- Alert channel abstraction (Slack, log, custom)
- Compliance metrics and dashboard design

---

*NullAI Lab — Project 35 | Credential Rotation Enforcer*
