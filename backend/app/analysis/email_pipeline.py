"""Shared raw-bytes -> parsed -> indicators -> score -> framework-mappings pipeline (M8
Stage 3). Extracted out of app.api.routes.analyze so the new inbound-email webhook
(app.api.routes.inbound) doesn't need a third copy of this sequence. app.api.routes.messages
has its own independent, smaller pipeline (no eml parsing/raw storage/LLM narrative involved
there) — left as-is, out of scope.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from typing import Callable

from app.analysis.content import assess_content
from app.analysis.sender_ip import build_sender_ip_info
from app.geo.countries import COUNTRY_NAMES
from app.indicators import account_takeover
from app.core.config import settings
from app.indicators.engine import run_indicators
from app.investigation.artifacts import build_artifacts
from app.ml.classifier import predict as ml_predict
from app.mapping.framework_mapper import map_indicators
from app.models.schemas import FrameworkControlRef, Indicator, SenderIpInfo, Verdict
from app.parsing.eml_parser import ParsedEmail, parse_eml
from app.reasoning.llm_analyst import generate_llm_assessment
from app.scoring.risk_engine import fuse
from app.sender_baseline.aggregation import SenderBaseline, baseline_summary
from app.sender_baseline.signals import MessageSignals, extract_signals
from app.sender_history.aggregation import SenderHistorySnapshot, empty_sender_history

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PipelineResult:
    parsed: ParsedEmail
    indicators: list[Indicator]
    score: int
    verdict: Verdict
    framework_mappings: dict[str, list[FrameworkControlRef]]
    analyst_narrative: str | None
    analyst_model: str | None
    # Bounded, additive-only LLM intent signal (app.reasoning.llm_analyst,
    # app.scoring.risk_engine.LLM_INTENT_MAX_CONTRIBUTION_POINTS) — None across all four
    # fields together whenever no LLM assessment was obtained (disabled, no API key, call
    # failure, or output that failed strict schema validation), exactly mirroring how
    # analyst_narrative/analyst_model already behave.
    llm_intent_category: str | None
    llm_intent_risk: int | None
    llm_intent_confidence: str | None
    llm_intent_reasons: list[str] | None
    ml_probability: float | None
    ml_model_version: str | None
    # Display-only sending/originating IP + country (app.analysis.sender_ip). Computed after
    # scoring and from nothing scoring reads, so it can't influence the verdict. None when the
    # headers carry no IP information, or if building it failed.
    sender_ip_info: SenderIpInfo | None = None
    # Account-takeover detection (app.indicators.account_takeover, app.sender_baseline).
    # sender_signals: how this email was sent, recorded by the caller as a sender observation
    # after analysis. sender_baseline: the structured baseline summary the detector compared
    # against (None when the caller had no account context). account_takeover: the finding's
    # structured form ({kind, explanation, anomalies, intents}) when it fired.
    sender_signals: MessageSignals | None = None
    sender_baseline: dict | None = None
    account_takeover: dict | None = None
    # Links, sending IP/provider and campaign signature, persisted on Case.artifacts for the
    # investigation tools (app.investigation.artifacts).
    artifacts: dict | None = None
    # "insufficient" / "image_not_read" when a Safe verdict has low confidence because there was
    # little or no readable content (app.analysis.content). None otherwise.
    content_assessment: str | None = None


def run_email_pipeline(
    raw_bytes: bytes,
    sender_history: SenderHistorySnapshot | None = None,
    baseline_lookup: Callable[[str], SenderBaseline] | None = None,
    use_llm: bool = True,
) -> PipelineResult:
    """Parses raw .eml bytes and runs the full rule-based + optional ML + optional LLM analysis.
    Raises whatever parse_eml raises on malformed input — callers translate that into their own
    error response (a 400 for a direct upload, a quiet reject for a webhook). `sender_history`
    is the caller's pre-loaded per-account correspondence history (M8 Stage 3a,
    app.sender_history.aggregation) — None for callers with no account context.
    `baseline_lookup` (app.sender_baseline.loader.baseline_lookup_for) fetches the behavioral
    baseline for the parsed From address, for the account-takeover rule. `use_llm=False` skips
    the LLM assessment (D7 calibration: its backtest gate never counts LLM points anyway)."""
    parsed = parse_eml(raw_bytes)

    signals = extract_signals(parsed)
    baseline_info: dict | None = None
    if baseline_lookup is not None and signals is not None:
        baseline = baseline_lookup(signals.from_addr)
        sender_history = replace(sender_history or empty_sender_history(), sender_baseline=baseline)
        baseline_info = baseline_summary(baseline, lambda c: COUNTRY_NAMES.get(c, c))
        domain_origin = getattr(baseline_lookup, "domain_origin", None)
        if domain_origin is not None:
            sender_history = replace(sender_history, domain_origin_baseline=domain_origin(signals.from_domain))

    indicators = run_indicators(parsed, sender_history)

    ml_probability: float | None = None
    ml_model_version: str | None = None
    if settings.enable_ml_classifier:
        ml_probability, ml_model_version = ml_predict(parsed, indicators)

    # Pass 1: the deterministic rules + ML result. This is what the LLM (if enabled) is shown
    # as already-final context to react to, AND what the pipeline falls back to byte-for-byte
    # whenever the LLM is off, has no key, times out, or returns anything that fails strict
    # schema validation — "the deterministic rules remain authoritative" holds because this
    # value, not the LLM's opinion of it, is the baseline Pass 2 below can only ever add to.
    rule_score, rule_verdict = fuse(indicators, ml_probability)

    llm_assessment = None
    if settings.enable_llm_reasoning and use_llm:
        llm_assessment = generate_llm_assessment(parsed, indicators, rule_score, rule_verdict)

    # Pass 2: fold in the bounded, additive-only LLM intent signal. llm_intent_risk is None
    # (a no-op — see risk_engine.compute_score) whenever llm_assessment is None, so this is
    # exactly Pass 1's score/verdict, unchanged, whenever the LLM wasn't available or usable.
    llm_intent_risk = llm_assessment.intent_risk if llm_assessment else None
    score, verdict = fuse(indicators, ml_probability, llm_intent_risk)

    framework_mappings = map_indicators([i.id for i in indicators])
    # Same pure inputs as the indicator rule above, so this is the same decision, in the
    # structured form the Case, the analyze response and /v1 carry.
    takeover = account_takeover.assess(parsed, sender_history)

    # A display feature must never break analysis, same fail-soft contract as the optional
    # ML/LLM signals: any error here just means no sender-IP panel for this email.
    try:
        sender_ip_info = build_sender_ip_info(parsed)
    except Exception:  # noqa: BLE001
        logger.exception("Building sender IP info failed; continuing without it")
        sender_ip_info = None

    return PipelineResult(
        parsed=parsed,
        indicators=indicators,
        score=score,
        verdict=verdict,
        framework_mappings=framework_mappings,
        analyst_narrative=llm_assessment.narrative if llm_assessment else None,
        analyst_model=llm_assessment.model if llm_assessment else None,
        llm_intent_category=llm_assessment.intent_category if llm_assessment else None,
        llm_intent_risk=llm_assessment.intent_risk if llm_assessment else None,
        llm_intent_confidence=llm_assessment.confidence if llm_assessment else None,
        llm_intent_reasons=llm_assessment.brief_reasons if llm_assessment else None,
        ml_probability=ml_probability,
        ml_model_version=ml_model_version,
        sender_ip_info=sender_ip_info,
        sender_signals=signals,
        sender_baseline=baseline_info,
        account_takeover=takeover.as_dict() if takeover else None,
        artifacts=build_artifacts(parsed, signals),
        content_assessment=assess_content(parsed, indicators, verdict),
    )
