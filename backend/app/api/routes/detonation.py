"""Detonation results for a case, the screenshot proxy, and a manual re-scan (app.detonation)."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.db.models import Case, DetonationResult, User
from app.db.session import get_db
from app.detonation import service

router = APIRouter(prefix="/api", tags=["detonation"])


def _case(db: Session, case_id: UUID, user: User) -> Case:
    case = db.get(Case, case_id)
    if case is None or case.account_id != user.account_id:
        raise HTTPException(status_code=404, detail="Case not found.")
    return case


@router.get("/cases/{case_id}/detonation")
def get_detonation(case_id: UUID, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict:
    case = _case(db, case_id, current_user)
    service.resume_if_stale(db, case)
    view = service.case_view(db, case)  # mints interstitial tokens for the case's links
    db.commit()
    return view


@router.post("/cases/{case_id}/detonate")
def detonate_now(case_id: UUID, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict:
    """Run (or resume) the case's detonation job now. Cached results within their TTL are reused,
    so this never re-submits a URL the account scanned recently."""
    case = _case(db, case_id, current_user)
    if not service.wants_detonation(case):
        raise HTTPException(status_code=409, detail="Only suspicious or malicious email cases are detonated.")
    started = service._any_active()
    if started:
        service.start_job(case.account_id, case.id)
    db.expire_all()
    view = service.case_view(db, db.get(Case, case_id))
    db.commit()
    return view | {"started": started}


@router.get("/detonation/{result_id}/screenshot")
def screenshot(result_id: UUID, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> Response:
    row = db.get(DetonationResult, result_id)
    if row is None or row.account_id != current_user.account_id:
        raise HTTPException(status_code=404, detail="Screenshot not found.")
    png = service.screenshot_bytes(row)
    if png is None:
        raise HTTPException(status_code=404, detail="Screenshot not found.")
    return Response(png, media_type="image/png", headers={
        "Cache-Control": "private, max-age=3600", "Content-Security-Policy": "default-src 'none'",
        "X-Content-Type-Options": "nosniff",
    })
