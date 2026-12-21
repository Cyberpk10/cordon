"""Takedown reporting (JWT). Any member can read the policy and the report log; changing the
policy and cancelling a queued report are admin-only."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.core.client_ip import client_ip
from app.auth.dependencies import get_current_user, require_admin
from app.db.models import Case, TakedownReport, User
from app.db.session import get_db
from app.takedown import service

router = APIRouter(prefix="/api", tags=["takedown"])


class ReporterToggles(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phishtank: bool | None = None
    google_webrisk: bool | None = None
    apwg: bool | None = None
    registrar: bool | None = None


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    confidence_threshold: Literal["high", "medium"] | None = None
    reporters: ReporterToggles | None = None


def _ip(request: Request) -> str | None:
    return client_ip(request)


@router.get("/takedown/policy")
def get_policy(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    policy = service.get_policy(db, user.account_id)
    db.commit()
    return service.policy_view(policy)


@router.put("/takedown/policy")
def put_policy(body: PolicyUpdate, request: Request, user: User = Depends(require_admin),
               db: Session = Depends(get_db)) -> dict:
    policy = service.get_policy(db, user.account_id)
    toggles = body.reporters.model_dump(exclude_none=True) if body.reporters else None
    try:
        service.update_policy(db, policy, user, enabled=body.enabled, confidence_threshold=body.confidence_threshold,
                              reporters=toggles, ip=_ip(request))
    except service.TakedownError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.commit()
    return service.policy_view(policy)


@router.get("/takedown/reports")
def list_reports(limit: int = 50, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    rows = (db.query(TakedownReport).filter(TakedownReport.account_id == user.account_id)
            .order_by(TakedownReport.created_at.desc()).limit(max(1, min(limit, 200))).all())
    return {"reports": [service.report_view(r) for r in rows]}


@router.get("/cases/{case_id}/takedown")
def case_reports(case_id: UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    case = db.get(Case, case_id)
    if case is None or case.account_id != user.account_id:
        raise HTTPException(status_code=404, detail="Case not found")
    rows = (db.query(TakedownReport)
            .filter(TakedownReport.account_id == user.account_id, TakedownReport.case_id == case_id)
            .order_by(TakedownReport.created_at).all())
    policy = service.get_policy(db, user.account_id)
    db.commit()
    return {"reports": [service.report_view(r) for r in rows], "policy": service.policy_view(policy)}


@router.post("/takedown/reports/{report_id}/cancel")
def cancel_report(report_id: UUID, request: Request, user: User = Depends(require_admin),
                  db: Session = Depends(get_db)) -> dict:
    row = db.get(TakedownReport, report_id)
    if row is None or row.account_id != user.account_id:
        raise HTTPException(status_code=404, detail="Report not found")
    try:
        service.cancel(db, row, user, ip=_ip(request))
    except service.TakedownError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    db.commit()
    return service.report_view(row)
