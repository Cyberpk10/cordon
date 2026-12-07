"""Detonation orchestration: cache, background jobs, folding results into a case.

Flow for a saved Suspicious/Malicious email case (after_case_saved):
1. Cached results this account already has are folded in right away (apply_to_case).
2. After the request commits, a background job (one thread per case, on its own session):
   - runs the isolated static worker over the stored raw email's attachments,
   - looks up each attachment's SHA-256 on VirusTotal (never uploads),
   - scans up to DETONATION_MAX_URLS_PER_CASE links (plus links found inside attachments) on
     urlscan.io and/or VirusTotal, polling up to DETONATION_POLL_SECONDS,
   then folds the results in and, if the verdict rose, refreshes the rules investigation.

Guarantees: additive only (apply_to_case never lowers a score); provider failures, timeouts and
missing keys leave the score as it was; nothing here runs before or during analysis, so email
delivery and the D7 decision never wait on a scanner (and the D7 gate subtracts these points).
A finished job never re-triggers D7. Results are cached per account (never shared across
tenants) for DETONATION_CACHE_TTL_HOURS; errors and quota skips for DETONATION_ERROR_TTL_MINUTES.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import Case, DetonationResult
from app.detonation import budget, sandbox, urlscan, virustotal
from app.detonation.outcome import Outcome
from app.detonation.targets import normalize_url, select_urls, valid_sha256
from app.indicators import detonation as det
from app.mapping.framework_mapper import map_indicators
from app.models.schemas import Indicator
from app.scoring.risk_engine import compute_score, verdict_for_score
from app.storage.raw_email_store import load_raw_email

logger = logging.getLogger(__name__)

# Tests set RUN_IN_BACKGROUND = False (run inline after commit), point SESSION_FACTORY at the test
# database and replace _sleep with a no-op.
RUN_IN_BACKGROUND = True
SESSION_FACTORY = None
_sleep = time.sleep
POLL_INTERVAL_SECONDS = 5
STALE_PENDING = timedelta(minutes=2)
TRIGGER_VERDICTS = frozenset({"suspicious", "malicious"})
EXTERNAL = ("urlscan", "virustotal")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---- configuration -----------------------------------------------------------------------------


def provider_status() -> dict[str, str]:
    """off | no_key | dry_run | on, per provider (static: off | on)."""

    def ext(enabled: bool, key: str) -> str:
        if not enabled:
            return "off"
        if not key:
            return "no_key"
        return "dry_run" if settings.detonation_dry_run else "on"

    return {
        "urlscan": ext(settings.enable_urlscan, settings.urlscan_api_key),
        "virustotal": ext(settings.enable_virustotal, settings.virustotal_api_key),
        "static": "on" if settings.enable_static_attachment_sandbox else "off",
    }


def _any_active() -> bool:
    return any(v in {"on", "dry_run"} for v in provider_status().values())


def wants_detonation(case: Case) -> bool:
    return (case.channel or "email") == "email" and case.verdict in TRIGGER_VERDICTS


def case_targets(case: Case) -> tuple[list[str], list[str]]:
    art = case.artifacts or {}
    hrefs = list(art.get("link_hrefs") or []) + list(art.get("detonation_urls") or [])
    urls = select_urls(hrefs, from_domain=art.get("from_domain"), verdict=case.verdict,
                       limit=settings.detonation_max_urls_per_case)
    hashes = [h for h in dict.fromkeys(art.get("attachment_sha256s") or []) if valid_sha256(h)]
    return urls, hashes


# ---- cache rows ---------------------------------------------------------------------------------


def _row(db: Session, account_id: uuid.UUID, kind: str, key: str, provider: str) -> DetonationResult | None:
    return (
        db.query(DetonationResult)
        .filter(DetonationResult.account_id == account_id, DetonationResult.kind == kind,
                DetonationResult.key == key, DetonationResult.provider == provider)
        .first()
    )


def _fresh(row: DetonationResult | None) -> bool:
    return row is not None and (_aware(row.expires_at) or _now()) > _now()


def _ttl(status: str) -> timedelta:
    if status == "complete":
        return timedelta(hours=settings.detonation_cache_ttl_hours)
    if status == "pending":
        return timedelta(hours=1)
    return timedelta(minutes=settings.detonation_error_ttl_minutes)


def _save(db: Session, case: Case, kind: str, key: str, provider: str, o: Outcome, *,
          label: str | None = None) -> DetonationResult:
    row = _row(db, case.account_id, kind, key, provider)
    if row is None:
        row = DetonationResult(account_id=case.account_id, case_id=case.id, kind=kind, key=key,
                               provider=provider, expires_at=_now())
        try:
            with db.begin_nested():
                db.add(row)
        except IntegrityError:
            row = _row(db, case.account_id, kind, key, provider)
            assert row is not None
    status = "complete" if o.status == "not_found" else o.status
    row.status = status
    row.reason = o.reason
    row.verdict = o.verdict
    row.categories = list(o.categories)
    row.detections = o.detections
    row.behavior = list(o.behavior)
    row.report_ref = o.report_ref
    row.provider_ref = o.provider_ref
    if label:
        row.label = label[:200]
    row.attempts = (row.attempts or 0) + 1
    if status == "pending":
        row.submitted_at = _now()
    row.completed_at = _now() if status == "complete" else None
    row.expires_at = _now() + _ttl(status)
    db.flush()
    return row


def _store_screenshot(row: DetonationResult, png: bytes) -> None:
    try:
        d = Path(settings.detonation_storage_dir)
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{row.id}.png"
        path.write_bytes(png)
        row.screenshot_path = str(path)
    except OSError:
        logger.exception("Could not store detonation screenshot")


def screenshot_bytes(row: DetonationResult) -> bytes | None:
    if not row.screenshot_path:
        return None
    base = Path(settings.detonation_storage_dir).resolve()
    path = Path(row.screenshot_path).resolve()
    if base not in path.parents or not path.is_file():
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def purge_expired_screenshots(db: Session) -> int:
    """Delete screenshot files of results whose cache entry expired more than a day ago."""
    cutoff = _now() - timedelta(days=1)
    n = 0
    for row in db.query(DetonationResult).filter(DetonationResult.screenshot_path.isnot(None),
                                                 DetonationResult.expires_at < cutoff):
        try:
            os.remove(row.screenshot_path)
        except OSError:
            pass
        row.screenshot_path = None
        n += 1
    return n


# ---- folding results into a case -----------------------------------------------------------------


def _case_results(db: Session, case: Case) -> list[DetonationResult]:
    urls, hashes = case_targets(case)
    art = case.artifacts or {}
    all_urls = {u for u in (normalize_url(h) for h in list(art.get("link_hrefs") or [])
                            + list(art.get("detonation_urls") or [])) if u} | set(urls)
    q = db.query(DetonationResult).filter(DetonationResult.account_id == case.account_id)
    rows = []
    for r in q.filter(DetonationResult.kind == "url", DetonationResult.key.in_(sorted(all_urls) or [""])):
        rows.append(r)
    seen = {r.id for r in rows}
    for r in q.filter(DetonationResult.kind == "file"):
        if r.id not in seen and (r.key in hashes or r.case_id == case.id):
            rows.append(r)
    return rows


def _as_result(r: DetonationResult) -> det.Result:
    return det.Result(kind=r.kind, key=r.key, provider=r.provider, verdict=r.verdict or "unknown",
                      categories=tuple(r.categories or ()), detections=r.detections,
                      behavior=tuple(r.behavior or ()), label=r.label)


def apply_to_case(db: Session, case: Case) -> bool:
    """Fold completed results into the case. Never lowers the score or drops an earlier detonation
    finding. Returns True if the verdict band rose."""
    results = [_as_result(r) for r in _case_results(db, case) if r.status == "complete"]
    new_findings = det.findings(results)
    if not new_findings:
        return False
    indicators = [Indicator.model_validate(i) for i in (case.indicators or [])]
    base = [i for i in indicators if i.id not in det.DETONATION_IDS]
    merged: dict[str, Indicator] = {i.id: i for i in indicators if i.id in det.DETONATION_IDS}
    for f in new_findings:
        old = merged.get(f.id)
        if old is not None:
            f = f.model_copy(update={"evidence": list(dict.fromkeys(old.evidence + f.evidence))})
        merged[f.id] = f
    combined = base + list(merged.values())
    base_score = compute_score(base, case.ml_probability, case.llm_intent_risk)
    score = max(int(case.score or 0), compute_score(combined, case.ml_probability, case.llm_intent_risk))
    points = max(0, score - base_score)
    combined_json = [i.model_dump(mode="json") for i in combined]
    if combined_json == (case.indicators or []) and score == case.score and points == (case.detonation_points or 0):
        return False
    old_verdict = case.verdict
    case.indicators = combined_json
    case.score = score
    case.detonation_points = points
    case.verdict = verdict_for_score(score).value
    case.framework_mappings = {
        key: [ref.model_dump(mode="json") for ref in refs]
        for key, refs in map_indicators([i.id for i in combined]).items()
    }
    db.flush()
    rank = {"safe": 0, "suspicious": 1, "malicious": 2}
    return rank.get(case.verdict, 0) > rank.get(old_verdict, 0)


# ---- scheduling --------------------------------------------------------------------------------


def after_case_saved(db: Session, case: Case) -> None:
    """Called from the case-creation paths before commit. Never raises."""
    try:
        if not wants_detonation(case):
            return
        apply_to_case(db, case)
        if _any_active():
            _schedule_after_commit(db, case.account_id, case.id)
    except Exception:  # noqa: BLE001 - detonation must never break analysis
        logger.exception("Detonation scheduling failed; the case keeps its score")


def _schedule_after_commit(db: Session, account_id: uuid.UUID, case_id: uuid.UUID) -> None:
    def _start(_session: Session) -> None:
        start_job(account_id, case_id)

    event.listen(db, "after_commit", _start, once=True)


def start_job(account_id: uuid.UUID, case_id: uuid.UUID) -> None:
    if RUN_IN_BACKGROUND:
        threading.Thread(target=run_jobs_for, args=(account_id, case_id), daemon=True).start()
    else:
        run_jobs_for(account_id, case_id)


_running: set[uuid.UUID] = set()
_running_lock = threading.Lock()


def run_jobs_for(account_id: uuid.UUID, case_id: uuid.UUID) -> None:
    """One case's detonation job on a fresh session. Never raises; one job per case at a time."""
    from app.db.session import SessionLocal

    with _running_lock:
        if case_id in _running:
            return
        _running.add(case_id)
    db = (SESSION_FACTORY or SessionLocal)()
    try:
        case = db.get(Case, case_id)
        if case is None or case.account_id != account_id:
            return
        run_jobs(db, case)
    except Exception:  # noqa: BLE001
        logger.exception("Detonation job failed; the case keeps its score")
        db.rollback()
    finally:
        db.close()
        with _running_lock:
            _running.discard(case_id)


def resume_if_stale(db: Session, case: Case) -> bool:
    """Restart the job for a case whose pending results have gone quiet (e.g. after a restart)."""
    cutoff = _now() - STALE_PENDING
    stale = any(r.status == "pending" and (_aware(r.submitted_at) or _now()) < cutoff
                for r in _case_results(db, case))
    if stale and _any_active():
        start_job(case.account_id, case.id)
    return stale


# ---- the job ----------------------------------------------------------------------------------


def run_jobs(db: Session, case: Case) -> None:
    status = provider_status()
    if status["static"] == "on":
        _static(db, case)
        db.commit()
    urls, hashes = case_targets(case)
    if status["virustotal"] in {"on", "dry_run"}:
        for sha in hashes:
            _vt_file(db, case, sha, dry=status["virustotal"] == "dry_run")
            db.commit()
    for url in urls:
        if status["urlscan"] in {"on", "dry_run"}:
            _urlscan(db, case, url, dry=status["urlscan"] == "dry_run")
            db.commit()
        if status["virustotal"] in {"on", "dry_run"}:
            _vt_url(db, case, url, dry=status["virustotal"] == "dry_run")
            db.commit()
    rose = apply_to_case(db, case)
    if rose:
        try:
            from app.investigation.build import save_investigation

            save_investigation(db, case.account_id, case=case, trigger="detonation", use_llm=False)
        except Exception:  # noqa: BLE001
            logger.exception("Investigation refresh after detonation failed")
    db.commit()


def _dry(db: Session, case: Case, kind: str, key: str, provider: str, what: str) -> None:
    logger.info("Detonation dry run: would %s (%s %s)", what, provider, kind)
    _save(db, case, kind, key, provider, Outcome(status="dry_run", reason=f"dry run: would {what}"))


def _quota(db: Session, case: Case, kind: str, key: str, provider: str) -> None:
    logger.info("Detonation skipped: %s budget used up", provider)
    _save(db, case, kind, key, provider, Outcome(status="quota", reason=f"{provider} budget used up"))


def _poll(fn, ref: str) -> Outcome:
    deadline = time.monotonic() + settings.detonation_poll_seconds
    o = Outcome(status="pending", provider_ref=ref)
    while time.monotonic() < deadline:
        _sleep(POLL_INTERVAL_SECONDS)
        o = fn(ref)
        if o.status != "pending":
            break
    return o


def _urlscan(db: Session, case: Case, url: str, *, dry: bool) -> None:
    row = _row(db, case.account_id, "url", url, "urlscan")
    if _fresh(row) and row.status not in {"pending", "dry_run"}:
        return
    if row is not None and row.status == "pending" and row.provider_ref:
        o = _poll(urlscan.poll, row.provider_ref)
    else:
        if dry:
            return _dry(db, case, "url", url, "urlscan", f"submit this URL to urlscan.io ({settings.urlscan_visibility})")
        if not budget.take("urlscan"):
            return _quota(db, case, "url", url, "urlscan")
        o = urlscan.submit(url)
        if o.status == "pending":
            _save(db, case, "url", url, "urlscan", o)
            db.commit()
            o = _poll(urlscan.poll, o.provider_ref or "")
    row = _save(db, case, "url", url, "urlscan", o)
    if o.status == "complete" and o.verdict in {"malicious", "suspicious"} and o.provider_ref and not row.screenshot_path:
        png = urlscan.screenshot(o.provider_ref)
        if png:
            _store_screenshot(row, png)


def _vt_url(db: Session, case: Case, url: str, *, dry: bool) -> None:
    row = _row(db, case.account_id, "url", url, "virustotal")
    if _fresh(row) and row.status not in {"pending", "dry_run"}:
        return
    if dry:
        return _dry(db, case, "url", url, "virustotal", "look this URL up on VirusTotal")
    if row is not None and row.status == "pending" and row.provider_ref:
        o = _poll(lambda ref: virustotal.poll_analysis(ref, url) if budget.take("virustotal")
                  else Outcome(status="quota", reason="virustotal budget used up"), row.provider_ref)
    else:
        if not budget.take("virustotal"):
            return _quota(db, case, "url", url, "virustotal")
        o = virustotal.lookup_url(url)
        if o.status == "not_found":
            if not settings.vt_submit_urls:
                o = Outcome(status="complete", verdict="unknown", reason="not known to VirusTotal (submission is off)")
            elif not budget.take("virustotal"):
                return _quota(db, case, "url", url, "virustotal")
            else:
                o = virustotal.submit_url(url)
                if o.status == "pending":
                    _save(db, case, "url", url, "virustotal", o)
                    db.commit()
                    o = _poll(lambda ref: virustotal.poll_analysis(ref, url) if budget.take("virustotal")
                              else Outcome(status="quota", reason="virustotal budget used up"), o.provider_ref or "")
    _save(db, case, "url", url, "virustotal", o)


def _vt_file(db: Session, case: Case, sha: str, *, dry: bool) -> None:
    row = _row(db, case.account_id, "file", sha, "virustotal")
    if _fresh(row) and row.status != "dry_run":
        return
    if dry:
        return _dry(db, case, "file", sha, "virustotal", "look this attachment's SHA-256 up on VirusTotal")
    if not budget.take("virustotal"):
        return _quota(db, case, "file", sha, "virustotal")
    o = virustotal.lookup_file(sha)
    if o.status == "complete" and o.verdict in {"malicious", "suspicious"} and budget.take("virustotal"):
        o.behavior = virustotal.behaviour(sha)
    _save(db, case, "file", sha, "virustotal", o)


def _static(db: Session, case: Case) -> None:
    art = case.artifacts or {}
    hashes = [h for h in (art.get("attachment_sha256s") or []) if valid_sha256(h)]
    if not hashes or all(_fresh(_row(db, case.account_id, "file", h, "static")) for h in hashes):
        return
    raw = load_raw_email(case.raw_email_path) if case.raw_email_path else None
    if raw is None:
        return
    out = sandbox.analyze_raw_email(raw)
    if out is None:
        for h in hashes:
            _save(db, case, "file", h, "static", Outcome(status="error", reason="static worker failed or timed out"))
        return
    iso = out.get("isolation") or {}
    note = f"isolated worker: network {iso.get('network', '?')}, namespace {iso.get('netns', '?')}"
    extracted: list[str] = []
    for a in out.get("attachments") or []:
        sha = a.get("sha256")
        if not valid_sha256(sha):
            continue
        urls = [u for u in (a.get("urls") or []) if isinstance(u, str)]
        extracted.extend(urls)
        behavior = [str(b)[:200] for b in (a.get("behaviors") or [])][:10]
        behavior += [f"Embedded link: {u[:200]}" for u in urls[:5]]
        verdict = a.get("verdict") if a.get("verdict") in {"malicious", "suspicious", "clean"} else "unknown"
        _save(db, case, "file", sha, "static",
              Outcome(status="complete", verdict=verdict, categories=[str(a.get("kind") or "other")[:20]],
                      behavior=behavior, reason=note), label=str(a.get("filename") or "")[:200] or None)
    if extracted:
        merged = list(dict.fromkeys(list(art.get("detonation_urls") or []) + extracted))[:20]
        case.artifacts = {**art, "detonation_urls": merged}
        db.flush()


# ---- the case view ------------------------------------------------------------------------------


def _result_view(r: DetonationResult) -> dict:
    return {
        "id": str(r.id),
        "provider": r.provider,
        "status": r.status,
        "reason": r.reason,
        "verdict": r.verdict,
        "categories": list(r.categories or []),
        "detections": r.detections,
        "behavior": list(r.behavior or []),
        "report_url": r.report_ref,
        "screenshot_url": f"/api/detonation/{r.id}/screenshot" if r.screenshot_path else None,
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
    }


def case_view(db: Session, case: Case) -> dict:
    from app.links.tokens import link_views

    rows = _case_results(db, case)
    art = case.artifacts or {}
    links = link_views(db, case.account_id, list(art.get("link_hrefs") or []), case.id)
    by_url: dict[str, list[DetonationResult]] = {}
    for r in rows:
        if r.kind == "url":
            by_url.setdefault(r.key, []).append(r)
    extra = [u for u in (art.get("detonation_urls") or []) if normalize_url(u) not in {l["key"] for l in links}]
    if extra:
        links += [dict(l, from_attachment=True) for l in link_views(db, case.account_id, extra, case.id)]
    link_out = []
    for l in links:
        key = l.pop("key")
        link_out.append(l | {"results": [_result_view(r) for r in by_url.get(key, [])]})
    files: dict[str, dict] = {}
    for r in rows:
        if r.kind != "file":
            continue
        f = files.setdefault(r.key, {"sha256": r.key, "label": None, "results": []})
        f["label"] = f["label"] or r.label
        f["results"].append(_result_view(r))
    shas = list(art.get("attachment_sha256s") or [])
    names = list(art.get("attachment_names") or [])
    for i, sha in enumerate(shas):
        if valid_sha256(sha):
            f = files.setdefault(sha, {"sha256": sha, "label": None, "results": []})
            # Names are sanitized and can drop out, so they only line up when the counts match.
            f["label"] = f["label"] or (names[i] if len(names) == len(shas) else None)
    return {
        "providers": provider_status(),
        "eligible": wants_detonation(case),
        "pending": any(r.status == "pending" for r in rows),
        "detonation_points": int(case.detonation_points or 0),
        "links": link_out,
        "attachments": list(files.values()),
    }
