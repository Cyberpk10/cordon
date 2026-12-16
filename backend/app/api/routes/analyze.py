"""POST /api/analyze — analyze an uploaded .eml file, or POST /api/analyze/text — analyze
raw pasted email content, for phishing indicators. Both share the same parse/score/persist
pipeline (persist_case_and_build_response below) so results are identical regardless of input
method. Requires auth (M8 Stage 2); the resulting Case is scoped to the authenticated user's
account."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.analysis.email_pipeline import PipelineResult, run_email_pipeline
from app.auth.dependencies import get_current_user
from app.core.config import settings
from app.core.time import to_naive_utc
from app.deception.service import after_case_saved as deception_after_case_saved
from app.detonation.service import after_case_saved as detonation_after_case_saved
from app.db.models import Case, User
from app.db.session import get_db
from app.early_warning.hooks import evaluate_actors
from app.investigation.build import maybe_auto_investigate
from app.remediation_d7.campaign import record_indicators as record_campaign_indicators
from app.models.schemas import AnalyzeResponse, AnalyzeTextRequest, EmailSummary, FrameworkControlRef, Indicator, Verdict
from app.sender_baseline.loader import baseline_lookup_for, record_observation
from app.sender_history.loader import load_sender_history
from app.storage.raw_email_store import save_raw_email
from app.threat_level.hooks import record_case_signal

router = APIRouter(prefix="/api", tags=["analyze"])


def case_from_result(
    *, case_id: uuid.UUID, account_id: uuid.UUID, filename: str, result: PipelineResult,
    raw_email_path: str | None, content_hash: str | None,
) -> Case:
    """The Case row for a pipeline result, not yet added to the session. Shared with D7
    calibration, which evaluates a Case inside a savepoint it always rolls back."""
    parsed = result.parsed
    indicators_json = [i.model_dump(mode="json") for i in result.indicators]
    framework_mappings_json = {
        key: [ref.model_dump(mode="json") for ref in refs]
        for key, refs in result.framework_mappings.items()
    }

    return Case(
        id=case_id,
        account_id=account_id,
        filename=filename,
        verdict=result.verdict.value,
        score=result.score,
        from_addr=parsed.from_address,
        subject=parsed.subject,
        to_addresses=parsed.to_addresses,
        indicators=indicators_json,
        framework_mappings=framework_mappings_json,
        analyst_narrative=result.analyst_narrative,
        analyst_model=result.analyst_model,
        llm_intent_category=result.llm_intent_category,
        llm_intent_risk=result.llm_intent_risk,
        llm_intent_confidence=result.llm_intent_confidence,
        llm_intent_reasons=result.llm_intent_reasons,
        ml_probability=result.ml_probability,
        ml_model_version=result.ml_model_version,
        sender_ip_info=result.sender_ip_info.model_dump(mode="json") if result.sender_ip_info else None,
        account_takeover=result.account_takeover,
        sender_baseline=result.sender_baseline,
        artifacts=result.artifacts,
        content_assessment=result.content_assessment,
        raw_email_path=raw_email_path,
        content_hash=content_hash,
    )


def persist_case_and_build_response(
    raw_bytes: bytes,
    filename: str,
    result: PipelineResult,
    current_user: User,
    db: Session,
    content_hash: str | None = None,
) -> AnalyzeResponse:
    parsed = result.parsed
    summary = EmailSummary(
        from_display=parsed.from_display,
        from_address=parsed.from_address,
        reply_to_address=parsed.reply_to_address,
        to=parsed.to_addresses,
        subject=parsed.subject,
        date=parsed.date,
        auth_results=parsed.auth_results,
        link_count=len(parsed.links),
        attachment_count=len(parsed.attachments),
    )

    case_id = uuid.uuid4()
    raw_email_path = save_raw_email(case_id, raw_bytes)
    case = case_from_result(
        case_id=case_id, account_id=current_user.account_id, filename=filename, result=result,
        raw_email_path=raw_email_path, content_hash=content_hash,
    )
    db.add(case)
    record_observation(
        db,
        current_user.account_id,
        content_hash or hashlib.sha256(raw_bytes).hexdigest(),
        result.sender_signals,
        result.verdict.value,
    )
    record_case_signal(db, current_user.account_id, case)
    evaluate_actors(
        db, current_user.account_id, case.to_addresses, to_naive_utc(datetime.now(timezone.utc))
    )
    db.flush()
    record_campaign_indicators(db, case)  # D7 clawback/retro-hunt; malicious only, never raises
    maybe_auto_investigate(db, current_user.account_id, case=case)
    # Cached detonation results fold in now (additive only); scans run after commit.
    detonation_after_case_saved(db, case)
    deception_after_case_saved(db, case, parsed)  # decoy address / canary credential: trip + alert
    db.commit()
    db.refresh(case)

    rescored = case.score != result.score
    return AnalyzeResponse(
        id=case.id,
        created_at=case.created_at,
        verdict=Verdict(case.verdict) if rescored else result.verdict,
        score=case.score if rescored else result.score,
        summary=summary,
        indicators=[Indicator.model_validate(i) for i in case.indicators] if rescored else result.indicators,
        framework_mappings=(
            {k: [FrameworkControlRef.model_validate(r) for r in refs] for k, refs in case.framework_mappings.items()}
            if rescored else result.framework_mappings
        ),
        analyst_narrative=result.analyst_narrative,
        analyst_model=result.analyst_model,
        llm_intent_category=result.llm_intent_category,
        llm_intent_risk=result.llm_intent_risk,
        llm_intent_confidence=result.llm_intent_confidence,
        llm_intent_reasons=result.llm_intent_reasons,
        ml_probability=result.ml_probability,
        ml_model_version=result.ml_model_version,
        sender_ip_info=result.sender_ip_info,
        account_takeover=result.account_takeover,
        sender_baseline=result.sender_baseline,
        # A detonation/deception rescore that left Safe makes the low-confidence note moot.
        content_assessment=result.content_assessment if case.verdict == Verdict.SAFE.value else None,
    )


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_email(
    file: UploadFile,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyzeResponse:
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Uploaded file must have a .eml extension.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file exceeds the maximum allowed size.")

    history = load_sender_history(db, current_user.account_id)
    try:
        result = run_email_pipeline(
            raw_bytes, history, baseline_lookup_for(db, current_user.account_id)
        )
    except Exception as exc:  # noqa: BLE001 - surface parse failures as a 400, not a 500
        raise HTTPException(status_code=400, detail=f"Failed to parse .eml file: {exc}") from exc

    return persist_case_and_build_response(raw_bytes, file.filename, result, current_user, db)


@router.post("/analyze/text", response_model=AnalyzeResponse)
async def analyze_pasted_text(
    payload: AnalyzeTextRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyzeResponse:
    if not payload.raw_text.strip():
        raise HTTPException(status_code=400, detail="Pasted email content is empty.")

    raw_bytes = payload.raw_text.encode("utf-8")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(status_code=400, detail="Pasted content exceeds the maximum allowed size.")

    history = load_sender_history(db, current_user.account_id)
    try:
        result = run_email_pipeline(
            raw_bytes, history, baseline_lookup_for(db, current_user.account_id)
        )
    except Exception as exc:  # noqa: BLE001 - surface parse failures as a 400, not a 500
        raise HTTPException(status_code=400, detail=f"Failed to parse pasted email content: {exc}") from exc

    filename = (result.parsed.subject or "pasted-email")[:200] + ".eml"
    return persist_case_and_build_response(raw_bytes, filename, result, current_user, db)
