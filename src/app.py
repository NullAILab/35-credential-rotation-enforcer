"""FastAPI web dashboard for the credential rotation enforcer."""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from starlette.requests import Request

from models import Credential, CredentialType
from report import build_summary, render_json
from store import CredentialStore

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))

DB_PATH = "credentials.db"


def get_store() -> CredentialStore:
    return CredentialStore(DB_PATH)


app = FastAPI(title="Credential Rotation Enforcer", version="1.0.0")


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class RegisterRequest(BaseModel):
    name:          str
    cred_type:     str
    owner:         str
    rotation_days: int
    notes:         str = ""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    store = get_store()
    try:
        now = datetime.utcnow()
        creds = store.list_all()
        summary = build_summary(creds, now)
        cred_dicts = [c.to_dict(now) for c in creds]
        return _templates.TemplateResponse(
            "dashboard.html",
            {
                "request":      request,
                "credentials":  cred_dicts,
                "summary":      summary,
                "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
            },
        )
    finally:
        store.close()


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/credentials")
def list_credentials():
    store = get_store()
    try:
        now = datetime.utcnow()
        return [c.to_dict(now) for c in store.list_all()]
    finally:
        store.close()


@app.post("/api/credentials")
def register_credential(req: RegisterRequest):
    try:
        cred_type = CredentialType(req.cred_type)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Unknown credential type: {req.cred_type}")

    cred = Credential(
        name=req.name,
        cred_type=cred_type,
        owner=req.owner,
        rotation_days=req.rotation_days,
        last_rotated=datetime.utcnow(),
        notes=req.notes,
    )
    store = get_store()
    try:
        store.add(cred)
        return cred.to_dict()
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    finally:
        store.close()


@app.post("/api/credentials/{name}/rotate")
def rotate_credential(name: str):
    store = get_store()
    try:
        cred = store.rotate(name)
        return cred.to_dict()
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    finally:
        store.close()


@app.delete("/api/credentials/{name}")
def remove_credential(name: str):
    store = get_store()
    try:
        store.remove(name)
        return {"removed": name}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    finally:
        store.close()


@app.get("/api/report")
def compliance_report():
    store = get_store()
    try:
        now = datetime.utcnow()
        creds = store.list_all()
        return render_json(creds, now)
    finally:
        store.close()
