"""Detonation findings: what hosted URL scanners, a VirusTotal hash lookup and the isolated static
attachment worker (app.detonation) concluded. Pure: takes already-fetched results, makes no call.

Not registered in engine._RULES: analysis never waits on a scanner. app.detonation.service folds
these into a saved Case once results exist (from the cache at save time, or when a background
job finishes). Additive only: a clean or unknown result yields no finding, so a scanner that was
cloaked against (phishing kits often show scanners a blank page) can never lower a score. The
total is capped by risk_engine.DETONATION_MAX_CONTRIBUTION_POINTS.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.indicators.base import make_indicator
from app.models.schemas import Indicator, Severity

URL_MALICIOUS = "URL_DETONATION_MALICIOUS"
URL_SUSPICIOUS = "URL_DETONATION_SUSPICIOUS"
ATTACHMENT_KNOWN_MALICIOUS = "ATTACHMENT_KNOWN_MALICIOUS"
ATTACHMENT_STATIC_MALICIOUS = "ATTACHMENT_STATIC_MALICIOUS"
DETONATION_IDS = frozenset({URL_MALICIOUS, URL_SUSPICIOUS, ATTACHMENT_KNOWN_MALICIOUS, ATTACHMENT_STATIC_MALICIOUS})

# VirusTotal: this many engines flagging a file/URL malicious counts as malicious; 1+ as suspicious.
VT_MALICIOUS_ENGINES = 3

_PROVIDER_NAMES = {"urlscan": "urlscan.io", "virustotal": "VirusTotal", "static": "Cordon static worker"}


@dataclass(frozen=True)
class Result:
    """One completed provider result, as the indicator needs it."""

    kind: str  # url | file
    key: str  # normalized URL or sha256
    provider: str
    verdict: str  # malicious | suspicious | clean | unknown
    categories: tuple[str, ...] = ()
    detections: int | None = None
    behavior: tuple[str, ...] = field(default_factory=tuple)
    label: str | None = None  # display name, e.g. the attachment filename


def _line(r: Result) -> str:
    who = _PROVIDER_NAMES.get(r.provider, r.provider)
    bits = [f"{r.label or r.key} — {who}: {r.verdict}"]
    if r.detections is not None:
        bits.append(f"{r.detections} engines")
    if r.categories:
        bits.append(", ".join(r.categories[:4]))
    if r.behavior:
        bits.append("; ".join(r.behavior[:3]))
    return " · ".join(bits)


def findings(results: list[Result]) -> list[Indicator]:
    url_mal = [r for r in results if r.kind == "url" and r.verdict == "malicious"]
    url_sus = [r for r in results if r.kind == "url" and r.verdict == "suspicious"
               and r.key not in {m.key for m in url_mal}]
    vt_file = [r for r in results if r.kind == "file" and r.provider == "virustotal" and r.verdict == "malicious"]
    static_file = [r for r in results if r.kind == "file" and r.provider == "static" and r.verdict == "malicious"]

    out: list[Indicator] = []
    if url_mal:
        out.append(make_indicator(
            id=URL_MALICIOUS, category="link",
            title="A link was detonated and judged malicious",
            description=(
                "A hosted URL scanner visited this link on its own infrastructure and judged the "
                "page malicious (e.g. credential phishing or malware delivery). Nothing was opened "
                "on Cordon's servers or your device."
            ),
            evidence=[_line(r) for r in url_mal], severity=Severity.HIGH, score=30,
        ))
    if url_sus:
        out.append(make_indicator(
            id=URL_SUSPICIOUS, category="link",
            title="A link was detonated and looked suspicious",
            description="A hosted URL scanner flagged this link's page as suspicious, short of malicious.",
            evidence=[_line(r) for r in url_sus], severity=Severity.MEDIUM, score=12,
        ))
    if vt_file:
        out.append(make_indicator(
            id=ATTACHMENT_KNOWN_MALICIOUS, category="attachment",
            title="Attachment is known malware (hash match)",
            description=(
                f"VirusTotal already knows this attachment's SHA-256 and at least "
                f"{VT_MALICIOUS_ENGINES} engines flag it malicious. Only the hash was looked up; "
                "the file was not uploaded."
            ),
            evidence=[_line(r) for r in vt_file], severity=Severity.HIGH, score=35,
        ))
    if static_file:
        out.append(make_indicator(
            id=ATTACHMENT_STATIC_MALICIOUS, category="attachment",
            title="Attachment contains active malicious content",
            description=(
                "Static analysis in an isolated, network-less worker found content built to run "
                "on open (e.g. an auto-run macro or PDF script that downloads or launches "
                "something). The file was inspected, not executed."
            ),
            evidence=[_line(r) for r in static_file], severity=Severity.HIGH, score=25,
        ))
    return out
