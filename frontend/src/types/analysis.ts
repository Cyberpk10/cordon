export type AuthResultValue =
  | "pass"
  | "fail"
  | "softfail"
  | "neutral"
  | "none"
  | "temperror"
  | "permerror"
  | "unknown";

export interface AuthResults {
  spf: AuthResultValue;
  dkim: AuthResultValue;
  dmarc: AuthResultValue;
  raw_header: string | null;
}

export interface EmailSummary {
  from_display: string | null;
  from_address: string | null;
  reply_to_address: string | null;
  to: string[];
  subject: string | null;
  date: string | null;
  auth_results: AuthResults;
  link_count: number;
  attachment_count: number;
}

export type Severity = "low" | "medium" | "high";

export interface Indicator {
  id: string;
  category: string;
  title: string;
  description: string;
  evidence: string[];
  severity: Severity;
  score: number;
}

export type Verdict = "safe" | "suspicious" | "malicious";

export interface FrameworkControlRef {
  indicator_id: string;
  control_id: string;
  control_name: string;
  url: string | null;
}

// ---- Source IP + country (display-only; never affects a score) --------------------------

export interface IpGeo {
  /** "resolved" = country known; "non_public" = private/reserved space; "unknown" = no country;
   * "mail_provider" = a known mail provider's shared infrastructure (country deliberately omitted). */
  status: "resolved" | "non_public" | "unknown" | "mail_provider";
  country_code: string | null;
  country_name: string | null;
  /** "db-ip" = resolved by Cordon from the IP; "log" = supplied by the activity log itself. */
  source: "db-ip" | "log" | null;
  snapshot: string | null;
}

export interface IpThreatIntel {
  feed: string;
  label: string;
  snapshot_date: string;
}

export interface IpContext {
  ip: string;
  geo: IpGeo;
  threat_intel: IpThreatIntel | null;
  /** Email sender-IP fields only, e.g. "Microsoft 365 mail infrastructure". */
  mail_provider?: string | null;
}

export interface ActorSourceIp extends IpContext {
  event_count: number;
  last_seen: string | null;
}

export interface ReceivedHopInfo {
  index: number;
  from_host: string | null;
  by_host: string | null;
  ip: string | null;
  is_public: boolean;
}

/** app.indicators.account_takeover's finding. `explanation` is deterministic, built from the
 * sender's baseline and the matched evidence. */
export interface AccountTakeoverFinding {
  kind: "external" | "lateral";
  explanation: string;
  anomalies: string[];
  intents: string[];
}

/** What Cordon knows about this exact From address for this account. */
export interface SenderBaselineSummary {
  status: "first_contact" | "building" | "established" | "flagged";
  summary: string;
  message_count: number;
  trusted_message_count: number;
  auth_pass_count: number;
  first_seen: string | null;
  last_seen: string | null;
  usual_countries: string[];
  usual_providers: string[];
}

export interface SenderIpInfo {
  sending_ip: IpContext | null;
  sending_ip_source: "spf_client_ip" | "received_chain" | null;
  sending_ip_confidence: "higher" | "lower" | null;
  originating_ip: IpContext | null;
  hops: ReceivedHopInfo[];
}

export interface AnalyzeResponse {
  id: string;
  created_at: string;
  verdict: Verdict;
  score: number;
  summary: EmailSummary;
  indicators: Indicator[];
  framework_mappings: Record<string, FrameworkControlRef[]>;
  analyst_narrative: string | null;
  analyst_model: string | null;
  sender_ip_info?: SenderIpInfo | null;
  account_takeover?: AccountTakeoverFinding | null;
  sender_baseline?: SenderBaselineSummary | null;
  /** Set only on a Safe verdict with low confidence (little or no readable content). */
  content_assessment?: ContentAssessment | null;
}

export type ContentAssessment = "insufficient" | "image_not_read";

// ---- Activity-log analyzer (pasted raw CSV, reuses the intrusion-detection engine) ------

export interface ActivityLogSummary {
  event_count: number;
  distinct_actor_count: number;
  primary_actor: string | null;
  time_range_start: string;
  time_range_end: string;
  source_ips: string[];
  source_ip_details?: ActorSourceIp[];
  other_incidents_detected: number;
}

export interface ActivityLogAnalyzeResponse {
  id: string;
  created_at: string;
  verdict: Verdict;
  score: number;
  summary: ActivityLogSummary;
  indicators: Indicator[];
  framework_mappings: Record<string, FrameworkControlRef[]>;
  analyst_narrative: string | null;
  analyst_model: string | null;
}

export type MessageChannel = "email" | "slack" | "teams";

export interface CaseSummary {
  id: string;
  created_at: string;
  filename: string;
  channel: MessageChannel;
  verdict: Verdict;
  score: number;
  from_addr: string | null;
  subject: string | null;
  account_takeover_kind?: "external" | "lateral" | null;
  status?: CaseStatus;
  priority?: CasePriority | null;
  engine_tags?: string[];
  campaign_id?: string | null;
}

export type CaseStatus = "new" | "triaged" | "escalated" | "resolved";
export type CasePriority = "low" | "medium" | "high" | "critical";

export interface CaseListResponse {
  items: CaseSummary[];
  total: number;
  page: number;
  page_size: number;
}

export interface Label {
  id: string;
  case_id: string | null;
  incident_id: string | null;
  analyst_verdict: Verdict;
  note: string | null;
  labeled_by: string;
  created_at: string;
}

export interface CaseDetail {
  id: string;
  created_at: string;
  filename: string;
  channel: MessageChannel;
  verdict: Verdict;
  score: number;
  from_addr: string | null;
  subject: string | null;
  indicators: Indicator[];
  framework_mappings: Record<string, FrameworkControlRef[]>;
  analyst_narrative: string | null;
  analyst_model: string | null;
  sender_ip_info?: SenderIpInfo | null;
  account_takeover?: AccountTakeoverFinding | null;
  sender_baseline?: SenderBaselineSummary | null;
  content_assessment?: ContentAssessment | null;
  latest_label: Label | null;
  status?: CaseStatus;
  priority?: CasePriority | null;
  engine_tags?: string[];
  campaign_id?: string | null;
}

export interface PeriodCount {
  current: number;
  previous: number;
  delta: number;
  delta_pct: number | null;
}

export interface VerdictCounts {
  malicious: PeriodCount;
  suspicious: PeriodCount;
  safe: PeriodCount;
}

export interface TopIndicator {
  indicator_id: string;
  title: string;
  category: string;
  severity: Severity;
  count: number;
}

export interface MonthlyThreatCount {
  month: string;
  count: number;
}

export interface FrameworkCoverage {
  framework_key: string;
  framework_name: string;
  total_controls: number;
  covered_controls: number;
  coverage_pct: number;
}

export interface AgreementRate {
  rate_pct: number | null;
  labeled_count: number;
  agreeing_count: number;
}

export interface KRIs {
  malicious_catch_rate_pct: number | null;
  false_positive_rate_pct: number | null;
  mean_unlabeled_backlog_days: number | null;
  unlabeled_count: number;
  labeled_count: number;
}

export interface DashboardSummary {
  period_start: string;
  period_end: string;
  previous_period_start: string;
  previous_period_end: string;
  total_analyzed: PeriodCount;
  verdict_counts: VerdictCounts;
  analyst_agreement: AgreementRate;
  top_indicators: TopIndicator[];
  monthly_threat_trend: MonthlyThreatCount[];
  kris: KRIs;
  framework_coverage: FrameworkCoverage[];
}

export type AuditFrameworkAlias = "nist" | "iso" | "soc2" | "mitre";

export interface AuditCaseRef {
  id: string;
  verdict: Verdict;
  created_at: string;
}

export interface AuditControlEvidence {
  control_id: string;
  control_name: string;
  detection_count: number;
  sample_cases: AuditCaseRef[];
  operating: boolean;
}

export interface AuditEvidenceResponse {
  framework_key: string;
  framework_name: string;
  period_start: string;
  period_end: string;
  controls: AuditControlEvidence[];
  total_controls: number;
  operating_controls: number;
}

export interface AuditReportSummary {
  id: string;
  created_at: string;
  framework_key: string;
  framework_name: string;
  period_start: string;
  period_end: string;
  total_controls: number;
  operating_controls: number;
  total_supporting_cases: number;
}

export interface AuditReportListResponse {
  items: AuditReportSummary[];
  total: number;
  page: number;
  page_size: number;
}

// ---- Security & Compliance Report ----------------------------------------------------

export interface ReportVerdictBreakdown {
  malicious: number;
  suspicious: number;
  safe: number;
}

export interface ReportExposureByAttackType {
  attack_type: string;
  count: number;
  avg_loss_usd: number;
  subtotal_usd: number;
}

export interface ReportHumanRiskSummary {
  campaigns_run: number;
  employees_tested: number;
  employees_clicked: number;
  employees_reported: number;
  employees_flagged_for_training: number;
}

export interface ReportFrameworkCoverage {
  framework_key: string;
  framework_name: string;
  total_controls: number;
  covered_controls: number;
  coverage_pct: number;
}

export interface ReportExecutiveSummary {
  text: string;
  source: "llm" | "deterministic";
  model: string | null;
}

export interface SecurityComplianceReportDetail {
  id: string;
  created_at: string;
  account_name: string;
  period_start: string;
  period_end: string;
  executive_summary: ReportExecutiveSummary;
  emails_analyzed: number;
  verdict_breakdown: ReportVerdictBreakdown;
  threats_detected: number;
  threats_contained: number;
  exposure_avoided_usd: number;
  exposure_by_attack_type: ReportExposureByAttackType[];
  incidents_detected: number;
  early_warning_alerts_raised: number;
  human_risk: ReportHumanRiskSummary;
  framework_coverage: ReportFrameworkCoverage[];
  has_any_activity: boolean;
}

export interface SecurityComplianceReportSummary {
  id: string;
  created_at: string;
  period_start: string;
  period_end: string;
  emails_analyzed: number;
  threats_detected: number;
  threats_contained: number;
  exposure_avoided_usd: number;
  executive_summary_source: "llm" | "deterministic";
}

export interface SecurityComplianceReportListResponse {
  items: SecurityComplianceReportSummary[];
  total: number;
  page: number;
  page_size: number;
}

export type RemediationStatus = "recommended" | "approved" | "done";

export interface RemediationControlRef {
  framework_key: string;
  control_id: string;
  control_name: string;
}

export interface PlaybookStep {
  step_id: string;
  title: string;
  description: string;
  category: string;
  related_indicator_ids: string[];
  control_refs: RemediationControlRef[];
  status: RemediationStatus;
  actor: string | null;
  note: string | null;
  acted_at: string | null;
}

export interface RemediationPlaybook {
  case_id: string;
  generated_at: string;
  steps: PlaybookStep[];
}

export interface TargetSummary {
  recipient: string;
  hit_count: number;
  flagged_for_training: boolean;
  top_indicator_id: string | null;
  top_indicator_title: string | null;
  recommendation: string | null;
  sample_case_ids: string[];
  first_flagged_at: string | null;
}

export interface TargetsListResponse {
  threshold: number;
  targets: TargetSummary[];
}

export interface ThreatLevelSignal {
  type: string;
  stage: number;
  points: number;
  category: string;
  timestamp: string;
  description: string;
}

export type ThreatLevel = "normal" | "elevated" | "attack_forming" | "active_incident";
export type ThreatTrend = "rising" | "steady" | "falling";

export interface ThreatLevelEntry {
  actor: string;
  score: number;
  level: ThreatLevel;
  trend: ThreatTrend;
  contributing_signals: ThreatLevelSignal[];
}

export interface ThreatLevelListResponse {
  actors: ThreatLevelEntry[];
}

export interface EarlyWarningAction {
  step_id: string;
  title: string;
  description: string;
  category: string;
}

export interface EarlyWarningAlertEntry {
  id: string;
  actor: string;
  band: ThreatLevel;
  score: number;
  created_at: string;
  signal_timeline: ThreatLevelSignal[];
  timeline_summary: string;
  recommended_actions: EarlyWarningAction[];
  framework_mappings: Record<string, FrameworkControlRef[]>;
  source_ips?: ActorSourceIp[];
}

export interface EarlyWarningListResponse {
  alerts: EarlyWarningAlertEntry[];
}

export interface CopilotTemplateUsed {
  template: string;
  params: Record<string, unknown>;
}

export interface CopilotQueryResponse {
  question: string;
  narrative: string;
  template_used: CopilotTemplateUsed;
  result: Record<string, unknown>;
  generated_at: string;
}

export interface RiskAttackTypeBreakdown {
  attack_type: string;
  count: number;
  avg_loss_usd: number;
  prevention_weight: number;
  subtotal_usd: number;
}

export interface RiskExposureAvoided {
  total_usd: number;
  by_attack_type: RiskAttackTypeBreakdown[];
}

export interface RiskResidualRisk {
  total_usd: number;
  false_negative_count: number;
  by_attack_type: RiskAttackTypeBreakdown[];
  note: string;
}

export interface RiskDetectionCounts {
  malicious: number;
  suspicious: number;
  safe: number;
}

export interface RiskAssumption {
  value: number;
  source: string;
}

export interface FinancialRiskResponse {
  period_start: string;
  period_end: string;
  exposure_avoided: RiskExposureAvoided;
  residual_risk: RiskResidualRisk;
  detection_counts: RiskDetectionCounts;
  assumptions: Record<string, RiskAssumption>;
  generated_at: string;
}

export type EventAction =
  | "login"
  | "logout"
  | "auth_fail"
  | "file_access"
  | "file_download"
  | "db_query"
  | "privilege_change"
  | "config_change"
  | "data_transfer";

export interface GeoLocation {
  country: string | null;
  region: string | null;
  lat: number | null;
  lon: number | null;
}

export interface ActivityEvent {
  id: string | null;
  timestamp: string;
  actor: string;
  source_ip: string | null;
  geo: GeoLocation | null;
  action: EventAction;
  target: string | null;
  bytes: number | null;
  device: string | null;
  outcome: string | null;
  raw: Record<string, unknown> | null;
  /** Present on incident evidence events (output-only). */
  source_ip_context?: IpContext | null;
}

export interface Finding {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  points: number;
  evidence_event_ids: string[];
}

export interface IncidentSummary {
  id: string;
  created_at: string;
  title: string;
  actor: string;
  verdict: Verdict;
  score: number;
  detection_types: string[];
  window_start: string;
  window_end: string;
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  page: number;
  page_size: number;
}

export interface IncidentDetail {
  id: string;
  created_at: string;
  title: string;
  actor: string;
  verdict: Verdict;
  score: number;
  detection_types: string[];
  findings: Finding[];
  framework_mappings: Record<string, FrameworkControlRef[]>;
  window_start: string;
  window_end: string;
  evidence_events: ActivityEvent[];
  latest_label: Label | null;
}

export interface EventBatchResponse {
  accepted: number;
  incidents_created: IncidentSummary[];
}

export type AutonomyLevel = "L0" | "L1" | "L2" | "L3";

export interface AutonomyPolicyRule {
  action_type: string;
  min_confidence: number;
  scopes: string[] | null;
  full_auto: boolean;
}

export interface AutonomyPolicy {
  tenant_id: string;
  level: AutonomyLevel;
  rules: AutonomyPolicyRule[];
  exclusions: string[];
  blast_radius_limit: number;
  blast_radius_window_minutes: number;
  halted_at: string | null;
  updated_at: string;
  // D5 graduated autonomy
  tier: AutonomyLevel;
  shadow_mode: boolean;
  kill_switch: boolean;
}

export interface AutonomyHaltResponse {
  tenant_id: string;
  level: AutonomyLevel;
  halted_at: string;
  halted_pending_count: number;
}

export type AutonomyDecision =
  | "auto_execute"
  | "require_approval"
  | "skip"
  | "performed"
  | "shadow"
  | "awaiting_approval"
  | "above_tier"
  | "halted";
export type AutonomyActionStatus =
  | "executed"
  | "reversed"
  | "pending_approval"
  | "skipped"
  | "halted"
  | "execution_failed"
  | "shadow"
  | "above_tier"
  | "approved"
  | "dismissed";

export interface AutonomyActionLogEntry {
  id: string;
  tenant_id: string;
  created_at: string;
  case_id: string | null;
  incident_id: string | null;
  trigger_finding_id: string;
  action_type: string;
  target: string;
  confidence: number;
  policy_rule: Record<string, unknown> | null;
  decision: AutonomyDecision;
  status: AutonomyActionStatus;
  result: { description?: string; rule?: string; params?: Record<string, unknown>; [k: string]: unknown } | null;
  reversible: boolean;
  mapped_controls: Record<string, FrameworkControlRef[]>;
  // D5 (null on rows from the earlier engine)
  engine: string | null;
  tier: AutonomyLevel | null;
  rule_id: string | null;
  mode: "shadow" | "active" | null;
  within_tier: boolean | null;
  undo: { kind: string; description: string; before?: Record<string, unknown> } | null;
  actor: string | null;
  decided_by: string | null;
  decided_at: string | null;
  reversed_by: string | null;
  reversed_at: string | null;
}

export interface KillSwitchResponse {
  kill_switch: boolean;
  halted_at: string | null;
  halted_pending_count: number;
}

export interface CordonListEntry {
  id: string;
  kind: "sender" | "domain" | "ip";
  list_name: "watch" | "block";
  value: string;
  active: boolean;
  added_by: string;
  reason: string | null;
  source_action_id: string | null;
  created_at: string;
  removed_at: string | null;
  removed_by: string | null;
}

export interface ShadowSummaryRow {
  action_type: string;
  tier: AutonomyLevel;
  would_have: number;
  within_tier: number;
  later_labeled_safe: number;
}

export interface ShadowSummary {
  days: number;
  cases: number;
  cases_later_labeled_safe: number;
  rows: ShadowSummaryRow[];
}

export interface AppNotification {
  id: string;
  case_id: string | null;
  action_id: string | null;
  title: string;
  body: string;
  created_at: string;
  read_at: string | null;
}

export interface NotificationList {
  items: AppNotification[];
  unread: number;
}

export interface AutonomyActionListResponse {
  items: AutonomyActionLogEntry[];
  total: number;
  page: number;
  page_size: number;
}

export type ControlHealthStatus = "operating" | "degraded" | "stale" | "no_evidence";

export interface ControlHealth {
  framework_key: string;
  control_id: string;
  control_name: string;
  status: ControlHealthStatus;
  last_evidence_at: string | null;
  evidence_count: number;
  expected_interval_days: number;
}

export interface ControlHealthListResponse {
  items: ControlHealth[];
  total: number;
}

export type DriftAlertType = "went_quiet" | "auth_pass_rate_drop" | "coverage_drop";
export type DriftAlertSeverity = "medium" | "high" | "critical";

export interface DriftAlert {
  framework_key: string;
  control_id: string;
  control_name: string;
  type: DriftAlertType;
  since: string;
  severity: DriftAlertSeverity;
  detail: string;
}

export interface DriftAlertListResponse {
  items: DriftAlert[];
  total: number;
}

// ---- Phishing simulation (M9 Stage 1) ----------------------------------------------------

export type SimulationDomainStatus = "pending" | "verified";

export interface DomainVerifyResponse {
  domain: string;
  status: SimulationDomainStatus;
  verification_record_name: string;
  verification_record_value: string;
  verified_at: string | null;
  checked_at: string;
}

export interface SimulationTemplateSummary {
  id: string;
  name: string;
  category: string;
  subject: string;
  sender_display_name: string;
  landing_page_headline: string;
  landing_page_teaching_points: string[];
  has_fake_login_form: boolean;
}

export interface TemplateListResponse {
  items: SimulationTemplateSummary[];
}

export interface CampaignRecipientInput {
  email: string;
  department?: string | null;
}

export type SimulationCampaignStatus = "draft" | "authorized" | "sending" | "sent" | "send_failed";
export type SimulationRecipientStatus = "pending" | "sent" | "send_failed" | "clicked" | "submitted";

export interface CampaignRecipientSummary {
  id: string;
  email: string;
  department: string | null;
  status: SimulationRecipientStatus;
  sent_at: string | null;
  clicked_at: string | null;
  click_count: number;
  submitted_at: string | null;
  submit_count: number;
  reported_at: string | null;
  report_count: number;
  dry_run_tracking_url: string | null;
}

export interface CampaignDetailResponse {
  id: string;
  name: string;
  template_id: string;
  status: SimulationCampaignStatus;
  dry_run: boolean;
  from_address: string | null;
  created_at: string;
  created_by_user_id: string | null;
  authorized_by_user_id: string | null;
  authorized_at: string | null;
  sent_at: string | null;
  recipients: CampaignRecipientSummary[];
}

// ---- Human Risk (M9 Stage 2) --------------------------------------------------------------

export interface RiskiestUser {
  email: string;
  department: string;
  risk_score: number;
  click_count: number;
  submit_count: number;
  report_count: number;
  last_failure_at: string | null;
}

export interface ClickRatePeriod {
  period_start: string;
  period_end: string;
  sent_count: number;
  click_count: number;
  submit_count: number;
  report_count: number;
  click_rate: number;
  submit_rate: number;
}

export interface LureEffectiveness {
  template_id: string;
  template_name: string;
  sent_count: number;
  click_count: number;
  submit_count: number;
  click_rate: number;
  submit_rate: number;
}

export interface DepartmentBreakdown {
  department: string;
  employees_tested: number;
  click_count: number;
  submit_count: number;
  report_count: number;
  avg_risk_score: number;
}

export interface HumanRiskSummaryResponse {
  period_start: string;
  period_end: string;
  riskiest_users: RiskiestUser[];
  click_rate_over_time: ClickRatePeriod[];
  lure_effectiveness: LureEffectiveness[];
  department_breakdown: DepartmentBreakdown[];
  generated_at: string;
}

export interface SimulationTrainingRecommendation {
  recipient: string;
  template_id: string;
  template_name: string;
  risk_score: number;
  recommendation: string;
  first_flagged_at: string;
  updated_at: string;
}

export interface SimulationTrainingRecommendationsListResponse {
  items: SimulationTrainingRecommendation[];
  total: number;
}

// ---- Agentic investigation layer (M10 Stage 1) -----------------------------------------

export interface InvestigationTimelineEntry {
  timestamp: string;
  type: string;
  description: string;
  source: "case" | "incident" | "event";
  source_id: string;
}

export interface InvestigationSenderIntelligence {
  domain: string;
  classification: "established" | "seen_before" | "first_contact";
  seen_count: number;
  first_seen: string | null;
  last_seen: string | null;
  is_trusted_vendor: boolean;
}

export interface InvestigationRelatedCase {
  id: string;
  created_at: string;
  verdict: Verdict;
  score: number;
  subject: string | null;
  to_addresses: string[];
  match_reasons?: string[];
}

export interface InvestigationRelatedIncident {
  id: string;
  created_at: string;
  title: string;
  verdict: Verdict;
  score: number;
}

export interface InvestigationThreatIntelHit {
  source: "email_indicator" | "activity_finding";
  id: string;
  title: string | null;
  evidence: string[] | null;
  actor: string | null;
}

export interface InvestigationThreatLevel {
  score: number;
  band: string;
  trend: string;
}

export interface InvestigationScope {
  targeted_recipients: string[];
  other_recipients_same_sender: string[];
  likely_same_campaign_case_ids: string[];
  possible_additional_targets: boolean;
  possible_account_compromise: boolean;
  compromise_signals: string[];
}

export interface InvestigationRecommendedStep {
  step_id: string;
  title: string;
  description: string;
  category: string;
  related_indicator_ids: string[];
  control_refs: RemediationControlRef[];
}

export interface Investigation {
  id: string;
  case_id: string | null;
  incident_id: string | null;
  created_at: string;
  updated_at: string;
  trigger: "auto" | "manual";
  actor: string | null;
  verdict: Verdict;
  score: number;
  sender_intelligence: InvestigationSenderIntelligence | null;
  related_cases: InvestigationRelatedCase[];
  related_incidents: InvestigationRelatedIncident[];
  threat_intel_hits: InvestigationThreatIntelHit[];
  threat_level: InvestigationThreatLevel | null;
  ueba_findings: Finding[];
  timeline: InvestigationTimelineEntry[];
  scope: InvestigationScope;
  recommended_steps: InvestigationRecommendedStep[];
  summary: string | null;
  summary_model: string | null;
  summary_evidence_strength: "strong" | "moderate" | "thin" | null;
  // M10 Stage 2 (bounded investigation agent). Null on older and incident investigations.
  report?: InvestigationReport | null;
  evidence?: InvestigationEvidenceItem[];
  tool_trace?: { tool: string; args: Record<string, unknown>; evidence_ids: string[]; ms: number; cached?: boolean }[];
  engine?: "agent" | "rules" | null;
}

export interface InvestigationEvidenceItem {
  id: string;
  text: string;
  source: string;
}

export interface InvestigationClaim {
  text: string;
  evidence_ids: string[];
}

export interface InvestigationReport {
  engine: "agent" | "rules";
  llm_status: string;
  narrative: string;
  claims: InvestigationClaim[];
  hypothesis: {
    category: string;
    label: string;
    rationale: string;
    evidence_ids: string[];
    uncertainty: "low" | "medium" | "high";
  };
  confidence: { level: "high" | "medium" | "low"; score: number; reasons: string[]; families: string[] };
  campaign: {
    status: "one_off" | "possible_campaign" | "wave";
    linked_case_ids: string[];
    cases_in_window: number;
    recipients_in_window: number;
    window_days: number;
  };
  blast_radius: {
    recipients: string[];
    exposed_recipients: string[];
    related_case_count: number;
    possible_account_compromise: boolean;
    compromise_signals: string[];
  };
  recommendation: {
    action: string | null;
    title: string;
    suggested_tier: "L0" | "L1" | "L2" | "L3" | null;
    secondary_actions: string[];
    applies_to_case_ids: string[];
    rationale: string;
    executed: false;
  };
  unsupported_claims_removed: number;
  removed_claims: { text: string; reason: string }[];
  tokens_used: number;
  stop_reason: string | null;
  evidence_strength: "strong" | "moderate" | "thin";
  model?: string | null;
}

// --- D6 multi-agent orchestration ---------------------------------------------------------

export type MultiAgentName = "detection" | "threat_intel" | "identity" | "investigation" | "response";

export interface MultiAgentFinding {
  id: string;
  text: string;
  kind: string;
  refs: string[];
  meta: Record<string, unknown>;
}

export interface MultiAgentContribution {
  agent: MultiAgentName;
  label: string;
  round: number;
  status: "ok" | "no_data" | "error" | "skipped";
  stance: "supports_threat" | "supports_benign" | "neutral";
  weight: "strong" | "moderate" | "weak";
  summary: string;
  findings: MultiAgentFinding[];
  cross_check_of: string | null;
}

export interface MultiAgentConflict {
  id: string;
  title: string;
  agents: MultiAgentName[];
  refs: string[];
  cross_check: string | null;
  resolution: string;
  effect: Record<string, unknown>;
}

export interface MultiAgentSynthesis {
  verdict: Verdict;
  score: number;
  confidence: { level: "low" | "medium" | "high"; score: number; base_level: string; change: number; reasons: string[] };
  hypothesis: { category: string; label: string };
  recommended_action: {
    action: string | null;
    title: string;
    suggested_tier: string | null;
    rationale: string;
    source: string;
    executed: boolean;
  };
  escalation_advised: boolean;
  would_d5_act: { summary: string; outcomes: Record<string, number>; mode: "shadow" | "active" };
  conflicts: MultiAgentConflict[];
  agreement: Record<string, { stance?: string; weight?: string; status: string }>;
  citations: Record<string, string[]>;
}

export interface MultiAgentNarrativeItem {
  agent?: MultiAgentName;
  text: string;
  finding_ids: string[];
}

export interface MultiAgentAssessment {
  case_id: string;
  stored: boolean;
  version: string;
  generated_at: string;
  agents: MultiAgentContribution[];
  synthesis: MultiAgentSynthesis;
  narrative: {
    agent_summaries: MultiAgentNarrativeItem[];
    synthesis: MultiAgentNarrativeItem;
    dropped_agent_summaries?: string[];
  };
  engine: "rules" | "llm";
  llm_status: string;
  model: string | null;
  usage: { rounds: number; steps: number; llm_calls: number; tokens: number; est_cost_usd: number };
  caps: Record<string, number>;
  stop_reason: string | null;
  executed: boolean;
}
