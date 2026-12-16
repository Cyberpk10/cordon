"""ADVANCE_FEE_LURE: advance-fee / fake-fund wording ("FAST FUND ( BIS AID )", "release of
your compensation fund", "next of kin to the deceased").

Checked over the subject and body, which includes OCR'd image text when ENABLE_IMAGE_OCR is
on. Two tiers, so ordinary mail doesn't match:
- one STRONG phrase is enough (phrases that only occur in this kind of scam);
- GENERIC words (grant, compensation, inheritance, beneficiary...) only count when two or more
  different ones appear together. One "compensation" in an HR email never fires.

Weak alone (8 points, the same as SOCIAL_ENGINEERING_THEME): it escalates only in combination
(app.indicators.combinations), e.g. with IMAGE_ONLY_BODY, a hidden link or a hijacked sender.
"""

from __future__ import annotations

import re

from app.channels.message import Message
from app.indicators.base import make_indicator
from app.models.schemas import Indicator, Severity
from app.sender_history.aggregation import SenderHistorySnapshot

INDICATOR_ID = "ADVANCE_FEE_LURE"
SCORE = 8
MIN_GENERIC_TERMS = 2

STRONG_PHRASES = [
    r"\bfast\s+funds?\b",
    r"\bbis\s+aid\b",
    r"\b(?:aid|relief|grant|compensation|inheritance|covid|un|imf|world bank)\s+funds?\s+(?:release|payment|transfer|approval)",
    r"\b(?:release|transfer|disbursement) of (?:your|the) (?:\w+ )?(?:funds?|grant|compensation|inheritance|payment)\b",
    r"\bfunds? release\b",
    r"\bnext of kin\b",
    r"\bunclaimed (?:funds?|inheritance|estate|sum|payment|consignment)\b",
    r"\bbeneficiary (?:of|to) (?:the|this|a|an) (?:funds?|estate|sum|grant|inheritance|compensation|will)\b",
    r"\b(?:consignment|trunk) box\b",
    r"\batm (?:master ?)?card (?:worth|valued|loaded|containing)\b",
    r"\b(?:you have|you've) been (?:selected|chosen|approved|nominated) (?:to receive|for (?:a|the) (?:grant|donation|compensation|fund|award))\b",
    r"\b(?:sum|amount|fund) of (?:usd|us\$|\$|€|£|eur|gbp)\s?[\d,.]+\s?(?:million|m)\b",
    r"\b(?:diplomatic|diplomat) (?:courier|agent|delivery)\b",
    r"\bscam victims? compensation\b",
]
GENERIC_TERMS = {
    "grant": r"\bgrants?\b",
    "compensation": r"\bcompensation\b",
    "inheritance": r"\binheritance\b",
    "beneficiary": r"\bbeneficiar(?:y|ies)\b",
    "award": r"\bawarded\b|\baward (?:letter|notification|winner)\b",
    "donation": r"\bdonation\b",
    "aid fund": r"\baid\b.{0,20}\bfund",
    "claim": r"\bclaim (?:your|the) (?:fund|payment|grant|money|sum)",
    "processing fee": r"\b(?:processing|release|clearance|transfer) fee\b",
}

_STRONG_RE = re.compile("|".join(f"(?:{p})" for p in STRONG_PHRASES), re.IGNORECASE)
_GENERIC_RES = {name: re.compile(p, re.IGNORECASE) for name, p in GENERIC_TERMS.items()}


def detect(email: Message) -> tuple[list[str], list[str]]:
    """(strong phrases matched, generic terms matched), each sorted and unique."""
    text = " ".join(" ".join(filter(None, [email.subject, email.body_text])).split())
    strong = sorted({m.group(0).strip().lower() for m in _STRONG_RE.finditer(text)})
    generic = sorted(name for name, rx in _GENERIC_RES.items() if rx.search(text))
    return strong, generic


def fires(strong: list[str], generic: list[str]) -> bool:
    return bool(strong) or len(generic) >= MIN_GENERIC_TERMS


def evaluate(email: Message, sender_history: SenderHistorySnapshot | None = None) -> list[Indicator]:
    strong, generic = detect(email)
    if not fires(strong, generic):
        return []
    evidence = []
    if strong:
        evidence.append("Advance-fee phrases: " + ", ".join(repr(p) for p in strong[:5]))
    if generic:
        evidence.append("Fund/grant wording: " + ", ".join(generic[:6]))
    if email.ocr_text:
        evidence.append("Includes text read from images (OCR)")
    return [
        make_indicator(
            id=INDICATOR_ID,
            category="content",
            title="Advance-fee or fake-fund lure",
            description=(
                "The message offers money that needs to be claimed or released (a fund, grant, "
                "aid payment or inheritance), the classic advance-fee scam. Weak on its own; it "
                "becomes strong together with an image-only body, a hidden link or an unusual sender."
            ),
            evidence=evidence,
            severity=Severity.MEDIUM,
            score=SCORE,
        )
    ]
