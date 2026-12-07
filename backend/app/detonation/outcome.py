"""The shape every provider call returns. Provider clients never raise: any failure is an Outcome
with status "error" (or "quota" on a rate limit), and the case keeps its existing score."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Outcome:
    status: str  # pending | complete | error | quota | not_found
    verdict: str | None = None  # malicious | suspicious | clean | unknown
    categories: list[str] = field(default_factory=list)
    detections: int | None = None
    behavior: list[str] = field(default_factory=list)
    report_ref: str | None = None
    provider_ref: str | None = None
    reason: str | None = None


def error(reason: str) -> Outcome:
    return Outcome(status="error", reason=reason[:200])


def from_status_code(code: int) -> Outcome:
    if code == 429:
        return Outcome(status="quota", reason="provider rate limit (429)")
    if code in (401, 403):
        return error(f"provider rejected the API key ({code})")
    return error(f"provider HTTP {code}")
