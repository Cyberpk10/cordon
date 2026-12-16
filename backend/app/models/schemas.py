"""Pydantic response/data models shared across the API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.events.schema import ActivityEvent


class AuthResultValue(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    UNKNOWN = "unknown"


class AuthResults(BaseModel):
    spf: AuthResultValue = AuthResultValue.UNKNOWN
    dkim: AuthResultValue = AuthResultValue.UNKNOWN
    dmarc: AuthResultValue = AuthResultValue.UNKNOWN
    raw_header: str | None = None


class LinkInfo(BaseModel):
    display_text: str
    href: str
    href_domain: str | None = None


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str | None = None
    size_bytes: int = 0


class EmailSummary(BaseModel):
    from_display: str | None = None
    from_address: str | None = None
    reply_to_address: str | None = None
    to: list[str] = Field(default_factory=list)
    subject: str | None = None
    date: str | None = None
    auth_results: AuthResults = Field(default_factory=AuthResults)
    link_count: int = 0
    attachment_count: int = 0


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Indicator(BaseModel):
    id: str
    category: str
    title: str
    description: str
    evidence: list[str] = Field(default_factory=list)
    severity: Severity
    score: float


class Verdict(str, Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class FrameworkControlRef(BaseModel):
    indicator_id: str
    control_id: str
    control_name: str
    url: str | None = None


class AnalyzeTextRequest(BaseModel):
    """Raw pasted email content for POST /api/analyze/text — full RFC822/MIME, or just a
    subject+body fragment, or plain unstructured text. Fed through the same parse_eml()/
    run_email_pipeline() as a file upload; missing headers simply degrade to empty fields."""

    raw_text: str


# ---- Source IP + country geolocation (display-only; never scored) -----------------------


class IpGeo(BaseModel):
    """Country-level geolocation from the bundled offline DB-IP Lite snapshot (app.geo).
    status: "resolved" (country known), "non_public" (private/reserved space, not on the
    internet), or "unknown" (no country in the dataset, or no dataset). Never guessed.
    `source` says where a country came from: "db-ip" (resolved from the IP by Cordon) or
    "log" (supplied by the activity log itself)."""

    status: Literal["resolved", "non_public", "unknown", "mail_provider"]
    country_code: str | None = None
    country_name: str | None = None
    source: Literal["db-ip", "log"] | None = None
    snapshot: str | None = None


class IpThreatIntel(BaseModel):
    feed: str
    label: str  # human-readable, e.g. "Tor exit node"
    snapshot_date: str


class IpContext(BaseModel):
    ip: str
    geo: IpGeo
    threat_intel: IpThreatIntel | None = None
    # Email sender-IP display only: the IP is a known mail provider's shared infrastructure
    # (app.geo.mail_providers), e.g. "Microsoft 365 mail infrastructure". When set, the country
    # is suppressed (geo.status == "mail_provider"): it would describe the provider's server,
    # not the sender. Display only; never scored.
    mail_provider: str | None = None


class ActorSourceIp(IpContext):
    """One distinct source IP across a set of activity events (app.geo.aggregation)."""

    event_count: int
    last_seen: datetime | None = None


class EvidenceEvent(ActivityEvent):
    """An incident's evidence event plus display context for its source IP. Output-only: the
    POST /api/events input schema (ActivityEvent) is unchanged."""

    source_ip_context: IpContext | None = None


class ReceivedHopInfo(BaseModel):
    index: int
    from_host: str | None = None
    by_host: str | None = None
    ip: str | None = None
    is_public: bool = False


class SenderIpInfo(BaseModel):
    """The email's sending IP(s) as recovered from its headers, for display only. Persisted
    on Case.sender_ip_info at analysis time so it survives raw-email purge.
    sending_ip_source: "spf_client_ip" (the receiving server's own SPF annotation, higher
    confidence) or "received_chain" (topmost external Received hop, lower confidence; the chain
    can be partially forged). originating_ip is X-Originating-IP, provider-reported."""

    sending_ip: IpContext | None = None
    sending_ip_source: Literal["spf_client_ip", "received_chain"] | None = None
    sending_ip_confidence: Literal["higher", "lower"] | None = None
    originating_ip: IpContext | None = None
    hops: list[ReceivedHopInfo] = Field(default_factory=list)


class AccountTakeoverFinding(BaseModel):
    """app.indicators.account_takeover's finding in structured form. `explanation` is the
    deterministic plain-English sentence (built from the sender's baseline and the matched
    evidence, never LLM text); `anomalies` are the evidence lines for what deviated; `intents`
    are the sensitive-ask keys that matched."""

    kind: Literal["external", "lateral"]
    explanation: str
    anomalies: list[str] = Field(default_factory=list)
    intents: list[str] = Field(default_factory=list)


class SenderBaselineSummary(BaseModel):
    """What Cordon knows about this exact From address for this account (app.sender_baseline).
    status: first_contact (no history), building (not enough clean, authenticated mail yet),
    established (a trusted baseline), flagged (this sender has sent malicious mail before)."""

    status: Literal["first_contact", "building", "established", "flagged"]
    summary: str
    message_count: int = 0
    trusted_message_count: int = 0
    auth_pass_count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    usual_countries: list[str] = Field(default_factory=list)
    usual_providers: list[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    id: UUID
    created_at: datetime
    verdict: Verdict
    score: int
    summary: EmailSummary
    indicators: list[Indicator]
    framework_mappings: dict[str, list[FrameworkControlRef]]
    analyst_narrative: str | None = None
    analyst_model: str | None = None
    # Bounded, additive-only LLM intent signal — see app.scoring.risk_engine.
    # LLM_INTENT_MAX_CONTRIBUTION_POINTS. llm_intent_risk is the number of points (0 to that
    # cap) actually folded into `score` above; all four fields are None together whenever no
    # LLM assessment was obtained.
    llm_intent_category: str | None = None
    llm_intent_risk: int | None = None
    llm_intent_confidence: str | None = None
    llm_intent_reasons: list[str] | None = None
    ml_probability: float | None = None
    ml_model_version: str | None = None
    sender_ip_info: SenderIpInfo | None = None
    account_takeover: AccountTakeoverFinding | None = None
    sender_baseline: SenderBaselineSummary | None = None
    # "insufficient" | "image_not_read": a Safe verdict with low confidence because there was
    # little or no readable content (app.analysis.content). None otherwise.
    content_assessment: Literal["insufficient", "image_not_read"] | None = None


# ---- Activity-log analyzer (pasted raw CSV, reuses the intrusion-detection engine) --------


class ActivityLogAnalyzeRequest(BaseModel):
    raw_text: str


class ActivityLogSummary(BaseModel):
    """The activity-log analog of EmailSummary — the input was a batch of events, not one
    message, so the useful "what did we just look at" facts are different in kind."""

    event_count: int
    distinct_actor_count: int
    primary_actor: str | None = None
    time_range_start: datetime
    time_range_end: datetime
    source_ips: list[str] = Field(default_factory=list)
    # The same IPs with country + threat-intel context (app.geo.aggregation), busiest first,
    # capped. `source_ips` above is kept unchanged for existing consumers.
    source_ip_details: list[ActorSourceIp] = Field(default_factory=list)
    # How many OTHER non-safe incidents this same paste also produced, beyond the one this
    # response reports on (the highest-scoring one) — the UI is a single-result view, same as
    # the email analyzer, so a log that happens to implicate multiple distinct actors still
    # gets one headline verdict; this is how that's surfaced instead of silently dropped.
    other_incidents_detected: int = 0


class ActivityLogAnalyzeResponse(BaseModel):
    """Deliberately the same field names as AnalyzeResponse (verdict/score/summary/
    indicators/framework_mappings/analyst_narrative/analyst_model) so the frontend can reuse
    VerdictBadge/IndicatorList/FrameworkMappingPanel/AIAnalystSummary unchanged — only
    `summary`'s own shape differs, since an activity log isn't an email."""

    id: UUID
    created_at: datetime
    verdict: Verdict
    score: int
    summary: ActivityLogSummary
    indicators: list[Indicator]
    framework_mappings: dict[str, list[FrameworkControlRef]]
    analyst_narrative: str | None = None
    analyst_model: str | None = None


class InboundEmailResponse(BaseModel):
    """Response for POST /api/inbound/email/mime (M8 Stage 3) — deliberately lighter than
    AnalyzeResponse: the provider (Mailgun) never reads this body, it only needs a 2xx, and
    the "duplicate" status is a short-circuit before a fresh EmailSummary would ever exist."""

    status: Literal["created", "duplicate", "rejected"]
    case_id: UUID | None = None
    verdict: Verdict | None = None
    score: int | None = None


class ChatMessageSummary(BaseModel):
    """The `summary` shape for a chat (Slack/Teams) analyze response — EmailSummary's
    email-only fields (reply_to_address, auth_results) don't apply here."""

    channel: Literal["slack", "teams"]
    channel_name: str | None = None
    from_display: str | None = None
    from_address: str | None = None
    is_direct_message: bool = False
    link_count: int = 0
    mentions_count: int = 0


class MessageAnalyzeResponse(BaseModel):
    id: UUID
    created_at: datetime
    verdict: Verdict
    score: int
    summary: ChatMessageSummary
    indicators: list[Indicator]
    framework_mappings: dict[str, list[FrameworkControlRef]]


class MessageLinkInput(BaseModel):
    display_text: str
    href: str


class MessageAnalyzeRequest(BaseModel):
    """An already-normalized chat message — the same shape
    app.channels.slack_adapter.normalize_slack_message / teams_adapter.normalize_teams_message
    produce. Source-agnostic: a caller runs the adapter first, then POSTs this."""

    channel: Literal["slack", "teams"]
    channel_name: str | None = None
    from_display: str | None = None
    from_address: str | None = None
    is_direct_message: bool = False
    is_external_sender: bool = False
    text: str
    links: list[MessageLinkInput] = Field(default_factory=list)
    mentions: list[str] = Field(default_factory=list)
    timestamp: datetime | None = None


class CaseSummary(BaseModel):
    """A single row in the paginated case list."""

    id: UUID
    created_at: datetime
    filename: str
    channel: str = "email"
    verdict: Verdict
    score: int
    from_addr: str | None = None
    subject: str | None = None
    # "external" | "lateral" when account-takeover detection fired for this case, else null.
    account_takeover_kind: str | None = None
    # D5 triage state (set by people or by reversible autonomy actions).
    status: str = "new"
    priority: str | None = None
    engine_tags: list[str] = Field(default_factory=list)
    campaign_id: UUID | None = None

    model_config = {"from_attributes": True}


class CaseListResponse(BaseModel):
    items: list[CaseSummary]
    total: int
    page: int
    page_size: int


class LabelRequest(BaseModel):
    analyst_verdict: Verdict
    note: str | None = Field(default=None, max_length=5000)


class LabelResponse(BaseModel):
    id: UUID
    case_id: UUID | None = None
    incident_id: UUID | None = None
    analyst_verdict: Verdict
    note: str | None = None
    labeled_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class CaseDetailResponse(BaseModel):
    """Everything persisted for a case, except the raw-email disk pointer (not exposed
    via the API)."""

    id: UUID
    created_at: datetime
    filename: str
    channel: str = "email"
    verdict: Verdict
    score: int
    from_addr: str | None = None
    subject: str | None = None
    indicators: list[Indicator]
    framework_mappings: dict[str, list[FrameworkControlRef]]
    analyst_narrative: str | None = None
    analyst_model: str | None = None
    llm_intent_category: str | None = None
    llm_intent_risk: int | None = None
    llm_intent_confidence: str | None = None
    llm_intent_reasons: list[str] | None = None
    ml_probability: float | None = None
    ml_model_version: str | None = None
    # Null for chat cases and for email cases analyzed before the source-IP feature existed.
    sender_ip_info: SenderIpInfo | None = None
    # Null for chat cases and for cases analyzed before account-takeover detection existed.
    account_takeover: AccountTakeoverFinding | None = None
    sender_baseline: SenderBaselineSummary | None = None
    latest_label: LabelResponse | None = None
    status: str = "new"
    priority: str | None = None
    engine_tags: list[str] = Field(default_factory=list)
    campaign_id: UUID | None = None

    # Points detonation findings added to `score` (additive only; see app.detonation).
    detonation_points: int = 0
    # Low-confidence clean (app.analysis.content); only meaningful while the verdict is Safe.
    content_assessment: Literal["insufficient", "image_not_read"] | None = None

    model_config = {"from_attributes": True}


class CaseTriageRequest(BaseModel):
    status: Literal["new", "triaged", "escalated", "resolved"] | None = None
    priority: Literal["low", "medium", "high", "critical"] | None = None


class PeriodCount(BaseModel):
    """A count for the current period alongside the prior period-of-equal-length, for
    the dashboard's period-over-period deltas."""

    current: int
    previous: int
    delta: int
    delta_pct: float | None = None


class VerdictCounts(BaseModel):
    malicious: PeriodCount
    suspicious: PeriodCount
    safe: PeriodCount


class TopIndicator(BaseModel):
    indicator_id: str
    title: str
    category: str
    severity: Severity
    count: int


class MonthlyThreatCount(BaseModel):
    month: str
    count: int


class FrameworkCoverage(BaseModel):
    framework_key: str
    framework_name: str
    total_controls: int
    covered_controls: int
    coverage_pct: float


class AgreementRate(BaseModel):
    rate_pct: float | None = None
    labeled_count: int
    agreeing_count: int


class KRIs(BaseModel):
    malicious_catch_rate_pct: float | None = None
    false_positive_rate_pct: float | None = None
    mean_unlabeled_backlog_days: float | None = None
    unlabeled_count: int
    labeled_count: int


class DashboardSummaryResponse(BaseModel):
    period_start: datetime
    period_end: datetime
    previous_period_start: datetime
    previous_period_end: datetime
    total_analyzed: PeriodCount
    verdict_counts: VerdictCounts
    analyst_agreement: AgreementRate
    top_indicators: list[TopIndicator]
    monthly_threat_trend: list[MonthlyThreatCount]
    kris: KRIs
    framework_coverage: list[FrameworkCoverage]


class AuditFramework(str, Enum):
    NIST = "nist"
    ISO = "iso"
    SOC2 = "soc2"
    MITRE = "mitre"


class AuditCaseRef(BaseModel):
    id: UUID
    verdict: Verdict
    created_at: datetime


class AuditControlEvidence(BaseModel):
    control_id: str
    control_name: str
    detection_count: int
    sample_cases: list[AuditCaseRef]
    operating: bool
    # M9 Stage 2 — populated only for the small, fixed set of controls in
    # app.human_risk.framework_mapping.HUMAN_RISK_CONTROL_IDS; None for every other control.
    human_risk_evidence: "HumanRiskEvidenceResponse | None" = None


class AuditEvidenceResponse(BaseModel):
    framework_key: str
    framework_name: str
    period_start: datetime
    period_end: datetime
    controls: list[AuditControlEvidence]
    total_controls: int
    operating_controls: int


class AuditReportRequest(BaseModel):
    framework: AuditFramework
    date_from: datetime | None = None
    date_to: datetime | None = None


class AuditReportSummary(BaseModel):
    id: UUID
    created_at: datetime
    framework_key: str
    framework_name: str
    period_start: datetime
    period_end: datetime
    total_controls: int
    operating_controls: int
    total_supporting_cases: int


class AuditReportListResponse(BaseModel):
    items: list[AuditReportSummary]
    total: int
    page: int
    page_size: int


# ---- Security & Compliance Report (M11 Stage 1) ------------------------------------------


class SecurityComplianceReportRequest(BaseModel):
    date_from: datetime | None = None
    date_to: datetime | None = None


class ReportVerdictBreakdown(BaseModel):
    malicious: int
    suspicious: int
    safe: int


class ReportExposureByAttackType(BaseModel):
    attack_type: str
    count: int
    avg_loss_usd: float
    subtotal_usd: float


class ReportHumanRiskSummary(BaseModel):
    campaigns_run: int
    employees_tested: int
    employees_clicked: int
    employees_reported: int
    employees_flagged_for_training: int


class ReportFrameworkCoverage(BaseModel):
    framework_key: str
    framework_name: str
    total_controls: int
    covered_controls: int
    coverage_pct: float


class ReportExecutiveSummary(BaseModel):
    text: str
    source: str  # "llm" | "deterministic"
    model: str | None = None


class SecurityComplianceReportDetail(BaseModel):
    id: UUID
    created_at: datetime
    account_name: str
    period_start: datetime
    period_end: datetime
    executive_summary: ReportExecutiveSummary
    emails_analyzed: int
    verdict_breakdown: ReportVerdictBreakdown
    threats_detected: int
    threats_contained: int
    exposure_avoided_usd: float
    exposure_by_attack_type: list[ReportExposureByAttackType]
    incidents_detected: int
    early_warning_alerts_raised: int
    human_risk: ReportHumanRiskSummary
    framework_coverage: list[ReportFrameworkCoverage]
    has_any_activity: bool


class SecurityComplianceReportSummary(BaseModel):
    id: UUID
    created_at: datetime
    period_start: datetime
    period_end: datetime
    emails_analyzed: int
    threats_detected: int
    threats_contained: int
    exposure_avoided_usd: float
    executive_summary_source: str


class SecurityComplianceReportListResponse(BaseModel):
    items: list[SecurityComplianceReportSummary]
    total: int
    page: int
    page_size: int


class RemediationStatus(str, Enum):
    RECOMMENDED = "recommended"
    APPROVED = "approved"
    DONE = "done"


class RemediationControlRef(BaseModel):
    framework_key: str
    control_id: str
    control_name: str


class PlaybookStepResponse(BaseModel):
    step_id: str
    title: str
    description: str
    category: str
    related_indicator_ids: list[str]
    control_refs: list[RemediationControlRef]
    status: RemediationStatus
    actor: str | None = None
    note: str | None = None
    acted_at: datetime | None = None


class RemediationPlaybookResponse(BaseModel):
    case_id: UUID
    generated_at: datetime
    steps: list[PlaybookStepResponse]


class RemediationActionRequest(BaseModel):
    status: Literal["approved", "done"]
    note: str | None = None


class RemediationActionResponse(BaseModel):
    id: UUID
    case_id: UUID | None = None
    incident_id: UUID | None = None
    step_id: str
    status: str
    actor: str
    note: str | None = None
    created_at: datetime


class TargetSummaryResponse(BaseModel):
    recipient: str
    hit_count: int
    flagged_for_training: bool
    top_indicator_id: str | None = None
    top_indicator_title: str | None = None
    recommendation: str | None = None
    sample_case_ids: list[UUID]
    first_flagged_at: datetime | None = None


class TargetsListResponse(BaseModel):
    threshold: int
    targets: list[TargetSummaryResponse]


class ThreatLevelSignalResponse(BaseModel):
    type: str
    stage: int
    points: float
    category: str
    timestamp: datetime
    description: str


class ThreatLevelEntryResponse(BaseModel):
    actor: str
    score: float
    level: str
    trend: str
    contributing_signals: list[ThreatLevelSignalResponse]


class ThreatLevelListResponse(BaseModel):
    actors: list[ThreatLevelEntryResponse]


class EarlyWarningActionResponse(BaseModel):
    step_id: str
    title: str
    description: str
    category: str


class EarlyWarningAlertResponse(BaseModel):
    id: UUID
    actor: str
    band: str
    score: float
    created_at: datetime
    signal_timeline: list[ThreatLevelSignalResponse]
    timeline_summary: str
    recommended_actions: list[EarlyWarningActionResponse]
    framework_mappings: dict[str, list[FrameworkControlRef]]
    # Distinct source IPs from the actor's events ingested within threat_level_chain_window_days
    # (the window a forming chain is assembled over). Derived at read time; the alert row itself
    # stores no IPs.
    source_ips: list[ActorSourceIp] = Field(default_factory=list)


class EarlyWarningListResponse(BaseModel):
    alerts: list[EarlyWarningAlertResponse]


class CopilotQueryRequest(BaseModel):
    # app.copilot.llm truncates to 500 chars before ever building a prompt; capping here
    # too means an oversized question is rejected with a 422 up front rather than fully
    # parsed/validated first and silently truncated later.
    question: str = Field(min_length=1, max_length=2000)


class CopilotTemplateUsed(BaseModel):
    template: str
    params: dict


class CopilotQueryResponse(BaseModel):
    question: str
    narrative: str
    template_used: CopilotTemplateUsed
    result: dict
    generated_at: datetime


class RiskAttackTypeBreakdown(BaseModel):
    attack_type: str
    count: int
    avg_loss_usd: float
    prevention_weight: float
    subtotal_usd: float


class RiskExposureAvoided(BaseModel):
    total_usd: float
    by_attack_type: list[RiskAttackTypeBreakdown]


class RiskResidualRisk(BaseModel):
    total_usd: float
    false_negative_count: int
    by_attack_type: list[RiskAttackTypeBreakdown]
    note: str


class RiskDetectionCounts(BaseModel):
    malicious: int
    suspicious: int
    safe: int


class RiskAssumption(BaseModel):
    value: float
    source: str


class FinancialRiskResponse(BaseModel):
    period_start: datetime
    period_end: datetime
    exposure_avoided: RiskExposureAvoided
    residual_risk: RiskResidualRisk
    detection_counts: RiskDetectionCounts
    assumptions: dict[str, RiskAssumption]
    generated_at: datetime


class Finding(BaseModel):
    """One detection rule firing over a window of activity events (M5 Stage 1) — the
    intrusion-detection analog of Indicator, with `points` instead of `score` and
    references to the actual triggering Event rows instead of free-text evidence."""

    id: str
    category: str
    title: str
    description: str
    severity: Severity
    points: float
    evidence_event_ids: list[UUID] = Field(default_factory=list)
    # Stage 1 cross-actor correlation: which actor this specific finding is about. None for
    # every finding produced by the single-actor engine (app.detections.engine) — those
    # already live inside a single-actor Incident and don't need self-description. Only set
    # (via .model_copy(update={"actor": ...})) when a finding is copied into a merged
    # multi-actor incident's unioned findings list.
    actor: str | None = None


class IncidentSummary(BaseModel):
    id: UUID
    created_at: datetime
    title: str
    actor: str
    verdict: Verdict
    score: int
    detection_types: list[str]
    window_start: datetime
    window_end: datetime
    # Populated only for a merged coordinated-attack or cross-actor-spray incident (Stage 1).
    related_actors: list[str] | None = None

    model_config = {"from_attributes": True}


class IncidentListResponse(BaseModel):
    items: list[IncidentSummary]
    total: int
    page: int
    page_size: int


class IncidentDetailResponse(BaseModel):
    id: UUID
    created_at: datetime
    title: str
    actor: str
    verdict: Verdict
    score: int
    detection_types: list[str]
    findings: list[Finding]
    framework_mappings: dict[str, list[FrameworkControlRef]]
    window_start: datetime
    window_end: datetime
    evidence_events: list[EvidenceEvent]
    latest_label: LabelResponse | None = None
    # Populated only for a merged coordinated-attack or cross-actor-spray incident (Stage 1).
    related_actors: list[str] | None = None


class EventBatchResponse(BaseModel):
    accepted: int
    incidents_created: list[IncidentSummary]


class AutonomyLevel(str, Enum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class AutonomyPolicyRuleSchema(BaseModel):
    action_type: str
    min_confidence: float
    scopes: list[str] | None = None
    full_auto: bool = False


class AutonomyPolicyRequest(BaseModel):
    # D5: `tier` (ceiling) and `shadow_mode` drive the engine. The kill switch has its own
    # endpoint. `level`/`rules` are the retired M6 fields, still accepted and stored.
    tier: AutonomyLevel | None = None
    shadow_mode: bool | None = None
    level: AutonomyLevel | None = None
    rules: list[AutonomyPolicyRuleSchema] | None = None
    exclusions: list[str] = Field(default_factory=list)
    blast_radius_limit: int = Field(default=10, ge=1)
    blast_radius_window_minutes: int = Field(default=60, ge=1)


class AutonomyPolicyResponse(BaseModel):
    account_id: UUID
    level: AutonomyLevel
    rules: list[AutonomyPolicyRuleSchema]
    exclusions: list[str]
    blast_radius_limit: int
    blast_radius_window_minutes: int
    halted_at: datetime | None = None
    updated_at: datetime
    tier: AutonomyLevel = AutonomyLevel("L1")
    shadow_mode: bool = True
    kill_switch: bool = False


class AutonomyActionResponse(BaseModel):
    id: UUID
    account_id: UUID
    created_at: datetime
    case_id: UUID | None = None
    incident_id: UUID | None = None
    trigger_finding_id: str
    action_type: str
    target: str
    confidence: float
    policy_rule: dict | None = None
    decision: str
    status: str
    result: dict | None = None
    reversible: bool
    mapped_controls: dict[str, list[FrameworkControlRef]]
    engine: str | None = None
    tier: str | None = None
    rule_id: str | None = None
    mode: str | None = None
    within_tier: bool | None = None
    undo: dict | None = None
    actor: str | None = None
    decided_by: str | None = None
    decided_at: datetime | None = None
    reversed_by: str | None = None
    reversed_at: datetime | None = None

    model_config = {"from_attributes": True}


class KillSwitchRequest(BaseModel):
    on: bool


class KillSwitchResponse(BaseModel):
    kill_switch: bool
    halted_at: datetime | None = None
    halted_pending_count: int


class CordonListEntryResponse(BaseModel):
    id: UUID
    kind: str
    list_name: str
    value: str
    active: bool
    added_by: str
    reason: str | None = None
    source_action_id: UUID | None = None
    created_at: datetime
    removed_at: datetime | None = None
    removed_by: str | None = None

    model_config = {"from_attributes": True}


class ShadowSummaryRow(BaseModel):
    action_type: str
    tier: str
    would_have: int
    within_tier: int
    later_labeled_safe: int


class ShadowSummaryResponse(BaseModel):
    days: int
    cases: int
    cases_later_labeled_safe: int
    rows: list[ShadowSummaryRow]


class NotificationResponse(BaseModel):
    id: UUID
    case_id: UUID | None = None
    action_id: UUID | None = None
    title: str
    body: str
    created_at: datetime
    read_at: datetime | None = None

    model_config = {"from_attributes": True}


class NotificationListResponse(BaseModel):
    items: list[NotificationResponse]
    unread: int


class AutonomyActionListResponse(BaseModel):
    items: list[AutonomyActionResponse]
    total: int
    page: int
    page_size: int


class AutonomyHaltResponse(BaseModel):
    account_id: UUID
    level: AutonomyLevel
    halted_at: datetime
    halted_pending_count: int


class GraphIntegrationRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=200)


class GraphIntegrationResponse(BaseModel):
    connected: bool
    tenant_id: str | None = None
    connected_at: datetime | None = None
    is_enabled: bool = False


class ControlHealthResponse(BaseModel):
    framework_key: str
    control_id: str
    control_name: str
    status: str
    last_evidence_at: datetime | None = None
    evidence_count: int
    expected_interval_days: int


class ControlHealthListResponse(BaseModel):
    items: list[ControlHealthResponse]
    total: int


class DriftAlertResponse(BaseModel):
    framework_key: str
    control_id: str
    control_name: str
    type: str
    since: datetime
    severity: str
    detail: str


class DriftAlertListResponse(BaseModel):
    items: list[DriftAlertResponse]
    total: int


class UserRole(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"


class UserResponse(BaseModel):
    id: UUID
    email: str
    role: UserRole
    account_id: UUID
    account_name: str
    # The account's inbound-email forwarding address (M8 Stage 3) — pilot-<token>@<domain>,
    # shown on the frontend onboarding/Settings screen with a copy-to-clipboard button.
    forwarding_address: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None

    model_config = {"from_attributes": True}


class SignupRequest(BaseModel):
    account_name: str = Field(min_length=1, max_length=200)
    email: str
    password: str = Field(min_length=12, max_length=200)


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    user: UserResponse


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class InviteRequest(BaseModel):
    email: str
    role: UserRole = UserRole.ANALYST


class InviteResponse(BaseModel):
    id: UUID
    email: str
    role: UserRole
    expires_at: datetime
    # Stubbed email delivery (M8 Stage 2) — the raw invite link is returned directly rather
    # than emailed; see app.api.routes.auth.
    invite_link: str


class InviteAcceptRequest(BaseModel):
    token: str
    password: str = Field(min_length=12, max_length=200)


class PasswordResetRequestRequest(BaseModel):
    email: str


class PasswordResetRequestResponse(BaseModel):
    message: str
    # Stubbed email delivery (M8 Stage 2), same as InviteResponse — only ever populated when
    # the email actually exists, otherwise the message is a generic no-enumeration response.
    reset_link: str | None = None


class PasswordResetConfirmRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=12, max_length=200)


class UserListResponse(BaseModel):
    items: list[UserResponse]


class UserRoleUpdateRequest(BaseModel):
    role: UserRole


# ---- Phishing simulation (M9 Stage 1) --------------------------------------------------


class TrustedVendorDomainCreateRequest(BaseModel):
    domain: str
    label: str | None = None


class TrustedVendorDomainResponse(BaseModel):
    id: UUID
    domain: str
    label: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class TrustedVendorDomainListResponse(BaseModel):
    items: list[TrustedVendorDomainResponse]


class SimulationDomainStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"


class DomainVerifyRequest(BaseModel):
    domain: str


class DomainVerifyResponse(BaseModel):
    domain: str
    status: SimulationDomainStatus
    verification_record_name: str
    verification_record_value: str
    verified_at: datetime | None = None
    checked_at: datetime


class SimulationTemplateResponse(BaseModel):
    id: str
    name: str
    category: str
    subject: str
    sender_display_name: str
    landing_page_headline: str
    landing_page_teaching_points: list[str]
    has_fake_login_form: bool


class TemplateListResponse(BaseModel):
    items: list[SimulationTemplateResponse]


class CampaignRecipientInput(BaseModel):
    email: str
    # Free text, admin-supplied (M9 Stage 2) — there is no employee directory in this
    # codebase, so this is whatever the admin types at campaign-creation time. Used for the
    # Human Risk view's department breakdown; see app.db.models.SimulationRecipient.
    department: str | None = None


class CampaignCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    template_id: str
    recipients: list[CampaignRecipientInput] = Field(min_length=1)


class SimulationCampaignStatus(str, Enum):
    DRAFT = "draft"
    AUTHORIZED = "authorized"
    SENDING = "sending"
    SENT = "sent"
    SEND_FAILED = "send_failed"


class SimulationRecipientStatus(str, Enum):
    PENDING = "pending"
    SENT = "sent"
    SEND_FAILED = "send_failed"
    CLICKED = "clicked"
    SUBMITTED = "submitted"


class CampaignRecipientSummary(BaseModel):
    id: UUID
    email: str
    department: str | None
    status: SimulationRecipientStatus
    sent_at: datetime | None
    clicked_at: datetime | None
    click_count: int
    submitted_at: datetime | None
    submit_count: int
    # M9 Stage 2 — independent of `status` (see app.db.models.SimulationRecipient).
    reported_at: datetime | None
    report_count: int
    # Only ever populated when the campaign was sent in dry-run mode (Mailgun unconfigured) —
    # lets a developer/demo user click through the real landing-page flow with no live
    # mailbox. Never populated for a real send, so a live campaign's per-employee tracking
    # links are never exposed back through this read API.
    dry_run_tracking_url: str | None = None


class CampaignDetailResponse(BaseModel):
    id: UUID
    name: str
    template_id: str
    status: SimulationCampaignStatus
    dry_run: bool
    from_address: str | None
    created_at: datetime
    created_by_user_id: UUID | None
    authorized_by_user_id: UUID | None
    authorized_at: datetime | None
    sent_at: datetime | None
    recipients: list[CampaignRecipientSummary]


class CampaignSendRequest(BaseModel):
    # Required, no default — omitting it entirely is a 422 (structurally can't be forgotten
    # by accident); present but false is an explicit 400 (see app.api.routes.simulation).
    authorization_accepted: bool


# ---- Human Risk (M9 Stage 2) ------------------------------------------------------------


class RiskiestUserResponse(BaseModel):
    email: str
    department: str
    risk_score: int
    click_count: int
    submit_count: int
    report_count: int
    last_failure_at: datetime | None


class ClickRatePeriodResponse(BaseModel):
    period_start: datetime
    period_end: datetime
    sent_count: int
    click_count: int
    submit_count: int
    report_count: int
    click_rate: float
    submit_rate: float


class LureEffectivenessResponse(BaseModel):
    template_id: str
    template_name: str
    sent_count: int
    click_count: int
    submit_count: int
    click_rate: float
    submit_rate: float


class DepartmentBreakdownResponse(BaseModel):
    department: str
    employees_tested: int
    click_count: int
    submit_count: int
    report_count: int
    avg_risk_score: float


class HumanRiskSummaryResponse(BaseModel):
    period_start: datetime
    period_end: datetime
    riskiest_users: list[RiskiestUserResponse]
    click_rate_over_time: list[ClickRatePeriodResponse]
    lure_effectiveness: list[LureEffectivenessResponse]
    department_breakdown: list[DepartmentBreakdownResponse]
    generated_at: datetime


class SimulationTrainingRecommendationResponse(BaseModel):
    recipient: str
    template_id: str
    template_name: str
    risk_score: int
    recommendation: str
    first_flagged_at: datetime
    updated_at: datetime


class SimulationTrainingRecommendationsListResponse(BaseModel):
    items: list[SimulationTrainingRecommendationResponse]
    total: int


class HumanRiskEvidenceResponse(BaseModel):
    campaigns_run: int
    distinct_employees_tested: int
    distinct_employees_trained: int
    sample_campaign_ids: list[UUID]


# ---- Agentic investigation layer (M10 Stage 1) ------------------------------------------


class InvestigationTimelineEntryResponse(BaseModel):
    timestamp: datetime
    type: str
    description: str
    source: Literal["case", "incident", "event"]
    source_id: str


class InvestigationSenderIntelligenceResponse(BaseModel):
    domain: str
    classification: Literal["established", "seen_before", "first_contact"]
    seen_count: int
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    is_trusted_vendor: bool


class InvestigationRelatedCaseResponse(BaseModel):
    id: UUID
    created_at: datetime
    verdict: Verdict
    score: int
    subject: str | None = None
    to_addresses: list[str] = Field(default_factory=list)
    # Why the agent linked it: "same sender", "same campaign signature", "shared link domain
    # x", "same sending IP y". Empty on investigations from before M10 Stage 2.
    match_reasons: list[str] = Field(default_factory=list)


class InvestigationRelatedIncidentResponse(BaseModel):
    id: UUID
    created_at: datetime
    title: str
    verdict: Verdict
    score: int


class InvestigationThreatIntelHitResponse(BaseModel):
    source: Literal["email_indicator", "activity_finding"]
    id: str
    title: str | None = None
    evidence: list[str] | None = None
    actor: str | None = None


class InvestigationThreatLevelResponse(BaseModel):
    score: float
    band: str
    trend: str


class InvestigationScopeResponse(BaseModel):
    targeted_recipients: list[str] = Field(default_factory=list)
    other_recipients_same_sender: list[str] = Field(default_factory=list)
    likely_same_campaign_case_ids: list[str] = Field(default_factory=list)
    possible_additional_targets: bool = False
    possible_account_compromise: bool = False
    compromise_signals: list[str] = Field(default_factory=list)


class InvestigationRecommendedStepResponse(BaseModel):
    step_id: str
    title: str
    description: str
    category: str
    related_indicator_ids: list[str]
    control_refs: list[RemediationControlRef]


class InvestigationResponse(BaseModel):
    id: UUID
    case_id: UUID | None = None
    incident_id: UUID | None = None
    created_at: datetime
    updated_at: datetime
    trigger: Literal["auto", "manual"]
    actor: str | None = None
    verdict: Verdict
    score: int
    sender_intelligence: InvestigationSenderIntelligenceResponse | None = None
    related_cases: list[InvestigationRelatedCaseResponse] = Field(default_factory=list)
    related_incidents: list[InvestigationRelatedIncidentResponse] = Field(default_factory=list)
    threat_intel_hits: list[InvestigationThreatIntelHitResponse] = Field(default_factory=list)
    threat_level: InvestigationThreatLevelResponse | None = None
    ueba_findings: list[Finding] = Field(default_factory=list)
    timeline: list[InvestigationTimelineEntryResponse] = Field(default_factory=list)
    scope: InvestigationScopeResponse
    recommended_steps: list[InvestigationRecommendedStepResponse] = Field(default_factory=list)
    summary: str | None = None
    summary_model: str | None = None
    summary_evidence_strength: Literal["strong", "moderate", "thin"] | None = None
    # M10 Stage 2 (app.investigation.agent). Null on investigations from before it and on
    # incident-triggered ones.
    report: "InvestigationReport | None" = None
    evidence: list["InvestigationEvidenceItem"] = Field(default_factory=list)
    tool_trace: list[dict] = Field(default_factory=list)
    engine: Literal["agent", "rules"] | None = None


class InvestigationEvidenceItem(BaseModel):
    id: str
    text: str
    source: str


class InvestigationClaim(BaseModel):
    text: str
    evidence_ids: list[str]


class InvestigationHypothesis(BaseModel):
    category: str
    label: str
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)
    uncertainty: Literal["low", "medium", "high"]


class InvestigationConfidence(BaseModel):
    level: Literal["high", "medium", "low"]
    score: float
    reasons: list[str] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)


class InvestigationCampaign(BaseModel):
    status: Literal["one_off", "possible_campaign", "wave"]
    linked_case_ids: list[str] = Field(default_factory=list)
    cases_in_window: int
    recipients_in_window: int
    window_days: int


class InvestigationBlastRadius(BaseModel):
    recipients: list[str] = Field(default_factory=list)
    exposed_recipients: list[str] = Field(default_factory=list)
    related_case_count: int = 0
    possible_account_compromise: bool = False
    compromise_signals: list[str] = Field(default_factory=list)


class InvestigationRecommendation(BaseModel):
    action: str | None = None
    title: str
    suggested_tier: Literal["L0", "L1", "L2", "L3"] | None = None
    secondary_actions: list[str] = Field(default_factory=list)
    applies_to_case_ids: list[str] = Field(default_factory=list)
    rationale: str
    # Always false: the investigation recommends; nothing executes it.
    executed: Literal[False] = False


class InvestigationReport(BaseModel):
    engine: Literal["agent", "rules"]
    llm_status: str
    narrative: str
    claims: list[InvestigationClaim] = Field(default_factory=list)
    hypothesis: InvestigationHypothesis
    confidence: InvestigationConfidence
    campaign: InvestigationCampaign
    blast_radius: InvestigationBlastRadius
    recommendation: InvestigationRecommendation
    unsupported_claims_removed: int = 0
    removed_claims: list[dict] = Field(default_factory=list)
    tokens_used: int = 0
    stop_reason: str | None = None
    evidence_strength: Literal["strong", "moderate", "thin"]
    model: str | None = None


InvestigationResponse.model_rebuild()


# ---- Public /v1 API (programmatic callers: Gmail add-on, scripts) -----------------------


class V1AnalyzeEmailRequest(BaseModel):
    """POST /v1/analyze/email: the full RFC-822 message as text (e.g. Gmail's
    getRawContent()). Same input the web app's paste box accepts."""

    raw_email: str = Field(min_length=1)
    # "always" (default): every analyzed email becomes a Case, same as the web app.
    # "if_not_clean": same pipeline and same response, but a clean result is returned without
    # saving anything. The Gmail add-on auto-analyzes on open with this, so ordinary mail
    # doesn't fill the Cases list.
    persist: Literal["always", "if_not_clean"] = "always"


class V1AuthSummary(BaseModel):
    spf: Literal["pass", "fail", "none"]
    dkim: Literal["pass", "fail", "none"]
    dmarc: Literal["pass", "fail", "none"]


class V1SenderBaseline(BaseModel):
    status: Literal["first_contact", "building", "established", "flagged"]
    summary: str


class V1Investigation(BaseModel):
    """Compact view of the case's investigation (app.investigation.agent). Recommend-only:
    nothing in it has been executed."""

    engine: Literal["agent", "rules"]
    narrative: str
    confidence: Literal["high", "medium", "low"]
    confidence_note: str | None = None
    hypothesis: str
    campaign: Literal["one_off", "possible_campaign", "wave"]
    recommended_action: str
    suggested_tier: Literal["L0", "L1", "L2", "L3"] | None = None
    executed: Literal[False] = False


class V1AnalyzeEmailResponse(BaseModel):
    """Stable public contract. Keys must not change; see app.analysis.public_contract for
    how each field is derived from the shared pipeline's result."""

    verdict: Literal["malicious", "suspicious", "clean"]
    score: int = Field(ge=0, le=100)
    category: str
    summary: str
    top_indicators: list[str]
    auth: V1AuthSummary
    frameworks: list[str]
    # Additive (existing keys unchanged). Null when the finding didn't fire / when there is
    # no baseline information (e.g. a Case saved before this existed).
    account_takeover: AccountTakeoverFinding | None = None
    sender_baseline: V1SenderBaseline | None = None
    # Additive. Present when the email was saved as a Case and investigated (auto-runs for
    # suspicious/malicious); null for clean mail and unsaved results.
    investigation: V1Investigation | None = None
    # Additive. The email's links, defanged, each with an interstitial URL (a warning page that
    # needs an explicit click before it redirects). Empty for clean mail that wasn't saved.
    links: list["V1Link"] = Field(default_factory=list)
    # Additive. "insufficient" (too little content: send the full source) or "image_not_read"
    # (the content is an image Cordon couldn't read): a clean verdict with low confidence.
    content_assessment: Literal["insufficient", "image_not_read"] | None = None


class V1Link(BaseModel):
    defanged: str
    domain: str
    interstitial_url: str | None = None


class V1AssistantTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class V1AssistantRequest(BaseModel):
    """POST /v1/assistant: one question about one email, plus the client's prior turns.
    `history` is client-supplied and untrusted (see app.assistant.llm)."""

    model_config = ConfigDict(extra="forbid")

    raw_email: str = Field(min_length=1)
    question: str = Field(min_length=1, max_length=1000)
    history: list[V1AssistantTurn] = Field(default_factory=list, max_length=20)


class V1GroundedOn(BaseModel):
    verdict: Literal["malicious", "suspicious", "clean"]
    score: int = Field(ge=0, le=100)


class V1AssistantResponse(BaseModel):
    """`grounded_on` is always Cordon's deterministic analysis, never LLM output."""

    answer: str
    grounded_on: V1GroundedOn
    refused: bool


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(default="API key", min_length=1, max_length=80)


class ApiKeySummary(BaseModel):
    id: UUID
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiKeyCreatedResponse(ApiKeySummary):
    """Returned once, at creation. `key` is never retrievable again; only its hash is stored."""

    key: str


class ApiKeyListResponse(BaseModel):
    keys: list[ApiKeySummary]


class MultiAgentResponse(BaseModel):
    """D6 multi-agent assessment for a case (app.orchestration). Recommend-only."""

    case_id: UUID
    stored: bool  # False when computed on the fly (the case has no investigation row yet)
    version: str
    generated_at: str
    agents: list[dict]
    synthesis: dict
    narrative: dict
    engine: str
    llm_status: str
    model: str | None = None
    usage: dict
    caps: dict
    stop_reason: str | None = None
    executed: bool = False


# ---- D7 live auto-quarantine (app.remediation_d7) -------------------------------------------
# Strict (extra="forbid") so the executor protocol can't grow a list-of-ids or query field by
# accident: a request carrying one is rejected outright.

_GMAIL_ID = r"^[0-9a-f]{10,32}$"
_SHA256 = r"^[0-9a-f]{64}$"


class D7Directive(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: Literal["move", "undo"]
    gmail_message_id: str = Field(pattern=_GMAIL_ID)
    fingerprint: str = Field(pattern=_SHA256)
    label: str
    nonce: str
    expires_at: str
    mailbox: str
    sig: str


class D7InboundRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_email: str = Field(min_length=1)
    gmail_message_id: str = Field(pattern=_GMAIL_ID)
    mailbox: str = Field(min_length=3, max_length=320)
    # sha256(lowercase From address + "\n" + Subject), computed by the add-on when it read the
    # message; it recomputes it from the live message before acting and aborts on a mismatch.
    fingerprint: str = Field(pattern=_SHA256)
    from_addr: str = Field(max_length=320)
    # Set when the add-on found this message through a campaign sweep or retro-hunt. The gate is
    # the same; the move counts against the campaign cap and that sweep's budget.
    sweep_id: UUID | None = None


class D7SweepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)
    case_id: UUID


class D7RetroHuntIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["from_addr", "sender_domain", "url", "url_domain"]
    value: str = Field(min_length=3, max_length=500)


class D7RetroHuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)
    indicator: D7RetroHuntIndicator | None = None
    lookback_days: int | None = Field(default=None, ge=1, le=90)


class D7SweepPredicate(BaseModel):
    kind: str
    query: str


class D7SweepPlan(BaseModel):
    """Search criteria and limits only. There is deliberately no message id, list of ids or
    directive here: every candidate goes back through /v1/remediation/inbound."""

    model_config = ConfigDict(extra="forbid")

    sweep_id: str | None
    kind: Literal["campaign", "retrohunt"] | None
    predicates: list[D7SweepPredicate]
    budget: int
    max_results_per_predicate: int
    max_candidates: int
    lookback_days: int | None
    expires_at: str | None
    reason: str | None


class D7SweepCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)


class D7InboundResponse(BaseModel):
    verdict: str
    score: int
    case_id: str | None
    gate: dict | None
    directive: D7Directive | None
    withheld: list[str] = []


class D7ClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directive: D7Directive


class D7ResultRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directive: D7Directive
    status: Literal["executed", "aborted", "failed"]
    detail: str | None = Field(default=None, max_length=500)


class D7AddonUndoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gmail_message_id: str = Field(pattern=_GMAIL_ID)
    mailbox: str = Field(min_length=3, max_length=320)


class D7ManualRestoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    gmail_message_id: str = Field(pattern=_GMAIL_ID)
    mailbox: str = Field(min_length=3, max_length=320)


class D7HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)


class D7CalibrationStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)


class D7CalibrationMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_email: str = Field(min_length=1)
    gmail_message_id: str = Field(pattern=_GMAIL_ID)
    received_at: str | None = Field(default=None, max_length=40)


class D7CalibrationBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox: str = Field(min_length=3, max_length=320)
    messages: list[D7CalibrationMessage] = Field(min_length=1, max_length=10)


class D7PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox_address: str | None = Field(default=None, max_length=320)
    score_floor: int | None = Field(default=None, ge=55, le=100)
    max_moves_per_hour: int | None = Field(default=None, ge=1, le=50)
    max_campaign_moves_per_hour: int | None = Field(default=None, ge=1, le=50)
    notify_email: bool | None = None
