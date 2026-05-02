# Credential Rotation Enforcer

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Tests](https://img.shields.io/badge/tests-43%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT%20%2B%20Responsible%20Use-blue)

The Uber breach of 2022 started with a stolen MFA cookie that had never been rotated. The SolarWinds attack persisted for months partly because a test credential — "solarwinds123" — had been sitting in a config file for years. Most organisations know rotation matters but lack tooling to enforce it: credentials accumulate silently past their deadlines, compliance reports are generated manually once a quarter, and alerts fire only after a breach. This tool is the enforcement layer: it tracks every credential with its rotation policy, surfaces what is OVERDUE or DUE_SOON, and fires alerts before the window closes.

## Features

- **6 credential types** — database passwords, API keys, SSH keys, TLS certificates, OAuth tokens, passwords
- **3 rotation statuses** — COMPLIANT, DUE_SOON (within configurable warning window), OVERDUE
- **SQLite persistence** — thread-safe store with `UNIQUE` constraints; raises clean errors on duplicate registration
- **Alerting** — `LogAlerter` (console) and `SlackAlerter` (injectable HTTP POST for offline testing)
- **Compliance reports** — plain-text dashboard or JSON; includes compliance %, counts per status
- **Injectable `now`** — every time-sensitive method accepts an optional `now` datetime for deterministic testing
- **CLI** — `register`, `rotate`, `status`, `report`, `alert`, `remove`, `update-policy`
- **FastAPI + Jinja2 dashboard** — dark-themed web UI with REST API
- **43 tests** — all run against in-memory SQLite

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.10+ |
| Storage | stdlib `sqlite3` (`:memory:` in tests) |
| Web UI | FastAPI + Jinja2 |
| Alerting | Injectable `HTTPPost` callable |
| Testing | `pytest` |

## Project Structure

```
35-credential-rotation-enforcer/
├── src/
│   ├── models.py          ← Credential, CredentialType, RotationStatus
│   ├── store.py           ← CredentialStore (SQLite, thread-safe)
│   ├── alerter.py         ← AlertChannel ABC, LogAlerter, SlackAlerter
│   ├── report.py          ← ComplianceSummary, render_text, render_json
│   ├── cli.py             ← argparse CLI
│   ├── app.py             ← FastAPI + REST API
│   └── templates/
│       └── dashboard.html ← Dark-themed compliance dashboard
├── tests/
│   └── test_rotation_enforcer.py  ← 43 offline tests
├── requirements.txt
├── LICENSE
└── README.md
```

## Usage

```bash
pip install -r requirements.txt

# Register a credential with a 90-day rotation policy
python src/cli.py register \
  --name prod-db-password \
  --type database \
  --owner db-team@example.com \
  --rotation-days 90

# View rotation status for all credentials
python src/cli.py status

# Mark as rotated today
python src/cli.py rotate --name prod-db-password

# Text compliance report
python src/cli.py report

# JSON report (for dashboards/SIEM)
python src/cli.py report --json

# Send alerts for overdue + due-soon credentials
python src/cli.py alert

# Start the web dashboard
uvicorn src.app:app --port 8000
```

**Example status output:**

```
 ❌ prod-db-password        +145d  OVERDUE    owner: db-team@example.com
 ⚠️  github-deploy-token      +5d  DUE_SOON   owner: devops@example.com
 ✅ aws-access-key           -78d  COMPLIANT  owner: platform@example.com
```

## REST API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Dashboard (HTML) |
| GET | `/api/credentials` | List all credentials + status |
| POST | `/api/credentials` | Register new credential |
| POST | `/api/credentials/{name}/rotate` | Mark as rotated |
| DELETE | `/api/credentials/{name}` | Remove credential |
| GET | `/api/report` | JSON compliance report |

## Running Tests

```bash
python -m pytest tests/ -v
```

All 43 tests use `:memory:` SQLite — no file system writes or network calls.

## References

- [NIST SP 800-63B — Authentication Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CIS Benchmark — Account Management](https://www.cisecurity.org/cis-benchmarks/)
- [MITRE ATT&CK T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)

## License

MIT License + Responsible Use Guidelines. See [LICENSE](LICENSE) for full terms.
