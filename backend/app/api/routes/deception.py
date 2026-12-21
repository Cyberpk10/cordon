"""Deception layer management (JWT). Minting and retiring are admin-only; any member can see the
canaries and their trips, but only admins get what to plant (trip URLs, snippets, documents)."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.client_ip import client_ip
from app.auth.dependencies import get_current_user, require_admin
from app.db.models import Canary, MailboxRemediationPolicy, User
from app.db.session import get_db
from app.deception import decoy_doc, service
from app.deception import tokens as T

router = APIRouter(prefix="/api/deception", tags=["deception"])


class MintRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["url", "cred_string", "honeytoken_address", "decoy_doc"]
    label: str = Field(min_length=1, max_length=120)
    planted_at: str | None = Field(default=None, max_length=300)
    cred_format: Literal["aws", "api_token"] = "aws"
    address: str | None = Field(default=None, max_length=254)
    doc_format: Literal["docx", "html"] = "docx"
    filename: str | None = Field(default=None, max_length=80)


def _ip(request: Request) -> str | None:
    return client_ip(request)


def _own(db: Session, canary_id: UUID, user: User) -> Canary:
    c = db.get(Canary, canary_id)
    if c is None or c.account_id != user.account_id:
        raise HTTPException(status_code=404, detail="Canary not found.")
    return c


@router.get("/canaries")
def list_canaries(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    reveal = user.role == "admin"
    rows = service.list_canaries(db, user.account_id)
    mailbox = db.query(MailboxRemediationPolicy.mailbox_address).filter(
        MailboxRemediationPolicy.account_id == user.account_id).scalar() or user.email
    return {
        "canaries": [service.canary_view(c, trips, reveal=reveal) for c, trips in rows],
        "suggested_decoy": T.suggest_plus_address(mailbox) if reveal else None,
    }


@router.post("/canaries", status_code=201)
def mint_canary(body: MintRequest, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    try:
        c = service.mint(db, account_id=user.account_id, user_id=user.id, type=body.type, label=body.label,
                         planted_at=body.planted_at, cred_format=body.cred_format, address=body.address,
                         doc_format=body.doc_format, filename=body.filename)
    except service.DeceptionError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.commit()
    db.refresh(c)
    return service.canary_view(c, [], reveal=True)


@router.delete("/canaries/{canary_id}")
def retire_canary(canary_id: UUID, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _own(db, canary_id, user)
    service.retire(db, c, user.id)
    db.commit()
    db.refresh(c)
    return service.canary_view(c, [], reveal=True)


@router.get("/canaries/{canary_id}/document")
def download_document(canary_id: UUID, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> Response:
    c = _own(db, canary_id, user)
    if c.type != "decoy_doc":
        raise HTTPException(status_code=404, detail="Not a decoy document.")
    meta = c.meta or {}
    data, media = decoy_doc.build(meta.get("format", "docx"), service.trip_url_for(c) or "", meta.get("filename") or "")
    name = (meta.get("filename") or "document").replace('"', "")
    return Response(content=data, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
