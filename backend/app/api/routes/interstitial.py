"""GET /r/{token}: the warning page in front of any link Cordon hands out. Public (it's opened from
the Gmail add-on and notice emails); the opaque token is the only identifier.

The page shows the destination defanged, Cordon's verdict for the email it came from and any
detonation verdicts, and a form button "I understand, continue". GET never redirects: no Location
header, no meta refresh, no script. Only POST /r/{token}/continue answers 303 to the destination,
so mail-security link scanners and prefetchers (which follow GETs) never reach it.
"""

from __future__ import annotations

import logging
from html import escape

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.auth.rate_limit import limiter
from app.core.defang import defang_url
from app.db.models import Case, DetonationResult
from app.db.session import get_db
from app.detonation.targets import host_of, normalize_url
from app.links.tokens import resolve

logger = logging.getLogger(__name__)

router = APIRouter(tags=["interstitial"])

_RATE = "60/minute"
_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    # No script at all. form-action must allow the destination: browsers apply it to the
    # redirect that follows the POST.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http: https:; "
                               "frame-ancestors 'none'; base-uri 'none'",
}
_PROVIDERS = {"urlscan": "urlscan.io", "virustotal": "VirusTotal", "static": "Cordon static analysis"}

_SHELL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>{title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a;
         color: #e2e8f0; margin: 0; padding: 16px; }}
  .card {{ max-width: 600px; margin: 8vh auto; background: #1e293b; border-radius: 16px; padding: 32px;
          box-shadow: 0 20px 60px rgba(0,0,0,0.4); }}
  h1 {{ color: #fff; font-size: 1.4rem; margin: 0 0 12px; }}
  .dest {{ font-family: ui-monospace, Menlo, monospace; background: #0f172a; border-radius: 8px; padding: 12px;
          word-break: break-all; color: #fbbf24; }}
  .verdict {{ display: inline-block; font-weight: 600; padding: 3px 10px; border-radius: 999px; font-size: .8rem;
             text-transform: uppercase; letter-spacing: .04em; }}
  .malicious {{ background: #7f1d1d; color: #fecaca; }} .suspicious {{ background: #78350f; color: #fde68a; }}
  .safe, .clean {{ background: #14532d; color: #bbf7d0; }} .unknown {{ background: #334155; color: #cbd5e1; }}
  ul {{ line-height: 1.6; padding-left: 20px; }}
  button {{ background: transparent; color: #fca5a5; border: 1px solid #fca5a5; padding: 10px 18px;
           border-radius: 8px; font-weight: 600; cursor: pointer; margin-top: 8px; }}
  .note {{ font-size: .85rem; color: #94a3b8; }}
</style>
</head>
<body><main class="card">
{body}
</main></body>
</html>
"""


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(_SHELL.format(title=escape(title), body=body), status_code=status, headers=_HEADERS)


def _invalid() -> HTMLResponse:
    return _page("Link unavailable", "<h1>This link is no longer available</h1>"
                 "<p class=\"note\">It may have expired. Open the email in Cordon to see its links.</p>", 404)


def _pill(verdict: str | None) -> str:
    v = (verdict or "unknown").lower()
    cls = v if v in {"malicious", "suspicious", "safe", "clean"} else "unknown"
    return f'<span class="verdict {cls}">{escape(v)}</span>'


def render_warning(token: str, url: str, case: Case | None, results: list[DetonationResult]) -> str:
    rows = []
    for r in results:
        if r.status == "complete" and r.verdict:
            extra = f" ({r.detections} engines)" if r.detections else ""
            cats = f" · {escape(', '.join((r.categories or [])[:3]))}" if r.categories else ""
            rows.append(f"<li>{escape(_PROVIDERS.get(r.provider, r.provider))}: {_pill(r.verdict)}{escape(extra)}{cats}</li>")
        elif r.status == "pending":
            rows.append(f"<li>{escape(_PROVIDERS.get(r.provider, r.provider))}: scan in progress</li>")
    det = f"<h2 style=\"font-size:1rem\">Detonation</h2><ul>{''.join(rows)}</ul>" if rows else ""
    verdict = ""
    if case is not None:
        verdict = (f"<p>Cordon rated the email this link came from {_pill(case.verdict)} "
                   f"({int(case.score)}/100).</p>")
    return (
        "<h1>You're about to leave Cordon</h1>"
        "<p>This link came from an email Cordon analyzed. Its real destination is:</p>"
        f"<p class=\"dest\">{escape(defang_url(url))}</p>"
        f"<p class=\"note\">Domain: {escape(defang_url(host_of(url)))}</p>"
        f"{verdict}{det}"
        "<p>If you didn't expect this email, close this tab. Never enter a password or payment "
        "details on a page you reached from a suspicious email.</p>"
        f"<form method=\"post\" action=\"/r/{escape(token)}/continue\">"
        "<button type=\"submit\">I understand the risk, continue</button></form>"
    )


def _results_for(db: Session, account_id, url: str) -> list[DetonationResult]:
    return (db.query(DetonationResult)
            .filter(DetonationResult.account_id == account_id, DetonationResult.kind == "url",
                    DetonationResult.key == url).all())


@router.get("/r/{token}", response_class=HTMLResponse)
@limiter.limit(_RATE)
def interstitial(request: Request, token: str, db: Session = Depends(get_db)) -> HTMLResponse:
    row = resolve(db, token)
    if row is None or normalize_url(row.url) is None:
        return _invalid()
    case = db.get(Case, row.case_id) if row.case_id else None
    if case is not None and case.account_id != row.account_id:
        case = None
    html = render_warning(token, row.url, case, _results_for(db, row.account_id, row.url))
    return _page("Check this link before you continue", html)


@router.post("/r/{token}/continue", response_model=None)
@limiter.limit(_RATE)
def interstitial_continue(request: Request, token: str, db: Session = Depends(get_db)) -> HTMLResponse | RedirectResponse:
    row = resolve(db, token)
    url = normalize_url(row.url) if row is not None else None
    if url is None:
        return _invalid()
    logger.info("Interstitial continue: token %s…", token[:6])
    return RedirectResponse(url, status_code=303, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
