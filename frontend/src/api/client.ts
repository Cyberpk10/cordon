import type {
  ActivityEvent,
  ActivityLogAnalyzeResponse,
  AnalyzeResponse,
  AuditEvidenceResponse,
  AuditFrameworkAlias,
  AuditReportListResponse,
  AuditReportSummary,
  AutonomyActionListResponse,
  AutonomyActionLogEntry,
  AutonomyHaltResponse,
  AutonomyPolicy,
  CordonListEntry,
  KillSwitchResponse,
  NotificationList,
  ShadowSummary,
  CampaignDetailResponse,
  CampaignRecipientInput,
  CaseDetail,
  CaseListResponse,
  ControlHealthListResponse,
  CopilotQueryResponse,
  DashboardSummary,
  DomainVerifyResponse,
  DriftAlertListResponse,
  EarlyWarningAlertEntry,
  EarlyWarningListResponse,
  EventBatchResponse,
  FinancialRiskResponse,
  HumanRiskSummaryResponse,
  IncidentDetail,
  IncidentListResponse,
  Investigation,
  MultiAgentAssessment,
  Label,
  MessageChannel,
  RemediationPlaybook,
  SecurityComplianceReportDetail,
  SecurityComplianceReportListResponse,
  SimulationTrainingRecommendationsListResponse,
  TargetsListResponse,
  TemplateListResponse,
  ThreatLevelListResponse,
  Verdict,
} from "../types/analysis";
import { apiFetch } from "./authClient";

export class AnalyzeError extends Error {}

async function parseErrorOrThrow(response: Response): Promise<never> {
  const body = await response.json().catch(() => null);
  throw new AnalyzeError(body?.detail ?? `Request failed with status ${response.status}`);
}

export async function postAnalyze(file: File): Promise<AnalyzeResponse> {
  const formData = new FormData();
  formData.append("file", file, file.name);

  const response = await apiFetch(`/api/analyze`, {
    method: "POST",
    body: formData,
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }

  return response.json();
}

export async function postAnalyzeText(rawText: string): Promise<AnalyzeResponse> {
  const response = await apiFetch(`/api/analyze/text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_text: rawText }),
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }

  return response.json();
}

export async function postActivityLog(rawText: string): Promise<ActivityLogAnalyzeResponse> {
  const response = await apiFetch(`/api/activity-log/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_text: rawText }),
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }

  return response.json();
}

export interface ListCasesParams {
  page?: number;
  pageSize?: number;
  verdict?: Verdict | "";
  channel?: MessageChannel | "";
  dateFrom?: string;
  dateTo?: string;
}

export async function getCases(params: ListCasesParams = {}): Promise<CaseListResponse> {
  const query = new URLSearchParams();
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.pageSize ?? 20));
  if (params.verdict) query.set("verdict", params.verdict);
  if (params.channel) query.set("channel", params.channel);
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);

  const response = await apiFetch(`/api/cases?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getCase(id: string): Promise<CaseDetail> {
  const response = await apiFetch(`/api/cases/${id}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function deleteCase(id: string): Promise<void> {
  const response = await apiFetch(`/api/cases/${id}`, { method: "DELETE" });
  if (!response.ok && response.status !== 204) {
    return parseErrorOrThrow(response);
  }
}

export interface SubmitLabelParams {
  analyst_verdict: Verdict;
  note?: string;
}

export async function submitLabel(caseId: string, params: SubmitLabelParams): Promise<Label> {
  const response = await apiFetch(`/api/cases/${caseId}/label`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface GetDashboardSummaryParams {
  dateFrom?: string;
  dateTo?: string;
  topN?: number;
}

export async function getDashboardSummary(
  params: GetDashboardSummaryParams = {}
): Promise<DashboardSummary> {
  const query = new URLSearchParams();
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);
  if (params.topN) query.set("top_n", String(params.topN));

  const response = await apiFetch(`/api/dashboard/summary?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface GetAuditEvidenceParams {
  framework: AuditFrameworkAlias;
  dateFrom?: string;
  dateTo?: string;
}

export async function getAuditEvidence(
  params: GetAuditEvidenceParams
): Promise<AuditEvidenceResponse> {
  const query = new URLSearchParams();
  query.set("framework", params.framework);
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);

  const response = await apiFetch(`/api/audit/evidence?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface GenerateAuditReportParams {
  framework: AuditFrameworkAlias;
  dateFrom?: string;
  dateTo?: string;
}

export async function generateAuditReport(
  params: GenerateAuditReportParams
): Promise<AuditReportSummary> {
  const response = await apiFetch(`/api/audit/report`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      framework: params.framework,
      date_from: params.dateFrom,
      date_to: params.dateTo,
    }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface ListAuditReportsParams {
  page?: number;
  pageSize?: number;
}

export async function listAuditReports(
  params: ListAuditReportsParams = {}
): Promise<AuditReportListResponse> {
  const query = new URLSearchParams();
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.pageSize ?? 20));

  const response = await apiFetch(`/api/audit/reports?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function downloadAuditReport(id: string, format: "pdf" | "json"): Promise<void> {
  const response = await apiFetch(`/api/audit/reports/${id}/download?format=${format}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cordon-audit-report.${format}`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export interface GenerateSecurityComplianceReportParams {
  dateFrom?: string;
  dateTo?: string;
}

export async function generateSecurityComplianceReport(
  params: GenerateSecurityComplianceReportParams = {}
): Promise<SecurityComplianceReportDetail> {
  const response = await apiFetch(`/api/reports/security-compliance`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      date_from: params.dateFrom,
      date_to: params.dateTo,
    }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface ListSecurityComplianceReportsParams {
  page?: number;
  pageSize?: number;
}

export async function listSecurityComplianceReports(
  params: ListSecurityComplianceReportsParams = {}
): Promise<SecurityComplianceReportListResponse> {
  const query = new URLSearchParams();
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.pageSize ?? 20));

  const response = await apiFetch(`/api/reports/security-compliance?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getSecurityComplianceReport(id: string): Promise<SecurityComplianceReportDetail> {
  const response = await apiFetch(`/api/reports/security-compliance/${id}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function downloadSecurityComplianceReport(
  id: string,
  format: "pdf" | "json"
): Promise<void> {
  const response = await apiFetch(`/api/reports/security-compliance/${id}/download?format=${format}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cordon-security-compliance-report.${format}`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export async function getRemediationPlaybook(caseId: string): Promise<RemediationPlaybook> {
  const response = await apiFetch(`/api/cases/${caseId}/remediate`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface SubmitRemediationActionParams {
  status: "approved" | "done";
  note?: string;
}

export async function submitRemediationAction(
  caseId: string,
  stepId: string,
  params: SubmitRemediationActionParams
): Promise<void> {
  const response = await apiFetch(`/api/cases/${caseId}/remediate/${stepId}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
}

export async function getTargets(): Promise<TargetsListResponse> {
  const response = await apiFetch(`/api/targets`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getThreatLevels(): Promise<ThreatLevelListResponse> {
  const response = await apiFetch(`/api/threat-level`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getEarlyWarnings(): Promise<EarlyWarningListResponse> {
  const response = await apiFetch(`/api/early-warnings`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function acknowledgeEarlyWarning(id: string): Promise<EarlyWarningAlertEntry> {
  const response = await apiFetch(`/api/early-warnings/${id}/ack`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface GetFinancialRiskParams {
  dateFrom?: string;
  dateTo?: string;
}

export async function getFinancialRisk(
  params: GetFinancialRiskParams = {}
): Promise<FinancialRiskResponse> {
  const query = new URLSearchParams();
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);

  const response = await apiFetch(`/api/risk/financial?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function postEventsBatch(
  events: Omit<ActivityEvent, "id">[]
): Promise<EventBatchResponse> {
  const response = await apiFetch(`/api/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ events }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface ListIncidentsParams {
  page?: number;
  pageSize?: number;
  verdict?: Verdict | "";
  actor?: string;
  dateFrom?: string;
  dateTo?: string;
}

export async function getIncidents(
  params: ListIncidentsParams = {}
): Promise<IncidentListResponse> {
  const query = new URLSearchParams();
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.pageSize ?? 20));
  if (params.verdict) query.set("verdict", params.verdict);
  if (params.actor) query.set("actor", params.actor);
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);

  const response = await apiFetch(`/api/incidents?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getIncident(id: string): Promise<IncidentDetail> {
  const response = await apiFetch(`/api/incidents/${id}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function deleteIncident(id: string): Promise<void> {
  const response = await apiFetch(`/api/incidents/${id}`, { method: "DELETE" });
  if (!response.ok && response.status !== 204) {
    return parseErrorOrThrow(response);
  }
}

export async function submitIncidentLabel(
  incidentId: string,
  params: SubmitLabelParams
): Promise<Label> {
  const response = await apiFetch(`/api/incidents/${incidentId}/label`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getIncidentRemediationPlaybook(
  incidentId: string
): Promise<RemediationPlaybook> {
  const response = await apiFetch(`/api/incidents/${incidentId}/remediate`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function submitIncidentRemediationAction(
  incidentId: string,
  stepId: string,
  params: SubmitRemediationActionParams
): Promise<void> {
  const response = await apiFetch(`/api/incidents/${incidentId}/remediate/${stepId}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
}

export async function getCaseInvestigation(caseId: string): Promise<Investigation> {
  const response = await apiFetch(`/api/cases/${caseId}/investigation`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function investigateCase(caseId: string): Promise<Investigation> {
  const response = await apiFetch(`/api/cases/${caseId}/investigate`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getCaseMultiAgent(caseId: string): Promise<MultiAgentAssessment> {
  return jsonOrThrow(await apiFetch(`/api/cases/${caseId}/multi-agent`));
}

export async function runCaseMultiAgent(caseId: string): Promise<MultiAgentAssessment> {
  return jsonOrThrow(await apiFetch(`/api/cases/${caseId}/multi-agent/run`, { method: "POST" }));
}

export async function getIncidentInvestigation(incidentId: string): Promise<Investigation> {
  const response = await apiFetch(`/api/incidents/${incidentId}/investigation`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function investigateIncident(incidentId: string): Promise<Investigation> {
  const response = await apiFetch(`/api/incidents/${incidentId}/investigate`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function queryCopilot(question: string): Promise<CopilotQueryResponse> {
  const response = await apiFetch(`/api/copilot/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getAutonomyPolicy(): Promise<AutonomyPolicy> {
  const response = await apiFetch(`/api/autonomy/policy`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export type PutAutonomyPolicyParams = Pick<
  AutonomyPolicy,
  "tier" | "shadow_mode" | "exclusions" | "blast_radius_limit" | "blast_radius_window_minutes"
>;

export async function putAutonomyPolicy(
  params: PutAutonomyPolicyParams
): Promise<AutonomyPolicy> {
  const response = await apiFetch(`/api/autonomy/policy`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function haltAutonomy(): Promise<AutonomyHaltResponse> {
  const response = await apiFetch(`/api/autonomy/halt`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface ListAutonomyActionsParams {
  page?: number;
  pageSize?: number;
  actionType?: string;
  decision?: string;
  status?: string;
  caseId?: string;
}

export async function getAutonomyActions(
  params: ListAutonomyActionsParams = {}
): Promise<AutonomyActionListResponse> {
  const query = new URLSearchParams();
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.pageSize ?? 20));
  if (params.actionType) query.set("action_type", params.actionType);
  if (params.decision) query.set("decision", params.decision);
  if (params.status) query.set("status", params.status);
  if (params.caseId) query.set("case_id", params.caseId);

  const response = await apiFetch(`/api/autonomy/actions?${query.toString()}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

async function jsonOrThrow<T>(response: Response): Promise<T> {
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function setKillSwitch(on: boolean): Promise<KillSwitchResponse> {
  return jsonOrThrow(
    await apiFetch(`/api/autonomy/kill-switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ on }),
    })
  );
}

export type AutonomyDecisionVerb = "undo" | "approve" | "dismiss";

export async function decideAutonomyAction(id: string, verb: AutonomyDecisionVerb): Promise<AutonomyActionLogEntry> {
  return jsonOrThrow(await apiFetch(`/api/autonomy/actions/${id}/${verb}`, { method: "POST" }));
}

export async function getShadowSummary(days = 30): Promise<ShadowSummary> {
  return jsonOrThrow(await apiFetch(`/api/autonomy/shadow-summary?days=${days}`));
}

export async function getCordonLists(): Promise<CordonListEntry[]> {
  return jsonOrThrow(await apiFetch(`/api/autonomy/lists`));
}

export async function removeCordonListEntry(id: string): Promise<CordonListEntry> {
  return jsonOrThrow(await apiFetch(`/api/autonomy/lists/${id}`, { method: "DELETE" }));
}

export async function getNotifications(): Promise<NotificationList> {
  return jsonOrThrow(await apiFetch(`/api/notifications`));
}

export async function markAllNotificationsRead(): Promise<NotificationList> {
  return jsonOrThrow(await apiFetch(`/api/notifications/read-all`, { method: "POST" }));
}

export async function setCaseTriage(
  caseId: string,
  body: { status?: string; priority?: string }
): Promise<void> {
  const response = await apiFetch(`/api/cases/${caseId}/triage`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
}

export async function reverseAutonomyAction(id: string): Promise<void> {
  const response = await apiFetch(`/api/autonomy/actions/${id}/reverse`, { method: "POST" });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
}

export async function getMonitoringControls(
  framework?: string
): Promise<ControlHealthListResponse> {
  const query = new URLSearchParams();
  if (framework) query.set("framework", framework);
  const suffix = query.toString() ? `?${query.toString()}` : "";

  const response = await apiFetch(`/api/monitoring/controls${suffix}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getMonitoringDrift(): Promise<DriftAlertListResponse> {
  const response = await apiFetch(`/api/monitoring/drift`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

// ---- Phishing simulation ------------------------------------------------------------------

export async function verifySimulationDomain(domain: string): Promise<DomainVerifyResponse> {
  const response = await apiFetch(`/api/sim/domains/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getSimulationTemplates(): Promise<TemplateListResponse> {
  const response = await apiFetch(`/api/sim/templates`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export interface CreateSimulationCampaignParams {
  name: string;
  template_id: string;
  recipients: CampaignRecipientInput[];
}

export async function createSimulationCampaign(
  params: CreateSimulationCampaignParams
): Promise<CampaignDetailResponse> {
  const response = await apiFetch(`/api/sim/campaigns`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getSimulationCampaign(id: string): Promise<CampaignDetailResponse> {
  const response = await apiFetch(`/api/sim/campaigns/${id}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function sendSimulationCampaign(
  id: string,
  authorizationAccepted: boolean
): Promise<CampaignDetailResponse> {
  const response = await apiFetch(`/api/sim/campaigns/${id}/send`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ authorization_accepted: authorizationAccepted }),
  });
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

// ---- Human Risk -----------------------------------------------------------------------------

export interface GetHumanRiskSummaryParams {
  dateFrom?: string;
  dateTo?: string;
}

export async function getHumanRiskSummary(
  params: GetHumanRiskSummaryParams = {}
): Promise<HumanRiskSummaryResponse> {
  const query = new URLSearchParams();
  if (params.dateFrom) query.set("date_from", params.dateFrom);
  if (params.dateTo) query.set("date_to", params.dateTo);
  const suffix = query.toString() ? `?${query.toString()}` : "";

  const response = await apiFetch(`/api/human-risk/summary${suffix}`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

export async function getTrainingRecommendations(): Promise<SimulationTrainingRecommendationsListResponse> {
  const response = await apiFetch(`/api/human-risk/recommendations`);
  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return response.json();
}

// ---- API keys (public /v1 API, e.g. the Gmail add-on) ------------------------------------

export interface ApiKeySummary {
  id: string;
  name: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface ApiKeyCreated extends ApiKeySummary {
  /** Shown once; the server keeps only a hash. */
  key: string;
}

export async function listApiKeys(): Promise<ApiKeySummary[]> {
  const response = await apiFetch(`/v1/keys`);
  if (!response.ok) return parseErrorOrThrow(response);
  return (await response.json()).keys;
}

export async function createApiKey(name: string): Promise<ApiKeyCreated> {
  const response = await apiFetch(`/v1/keys`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
  if (!response.ok) return parseErrorOrThrow(response);
  return response.json();
}

export async function revokeApiKey(id: string): Promise<void> {
  const response = await apiFetch(`/v1/keys/${id}`, { method: "DELETE" });
  if (!response.ok) return parseErrorOrThrow(response);
}

// ---- D7 auto-quarantine (owner's own mailbox) ------------------------------------------------

export interface MailboxGateCheck {
  id: string;
  label: string;
  ok: boolean;
}

export interface MailboxGate {
  passed: boolean;
  decision: "auto_move" | "recommend_only";
  checks: MailboxGateCheck[];
  reasons: string[];
  score: number;
  floor: number;
}

export interface MailboxAction {
  id: string;
  kind: "move" | "undo";
  status: "issued" | "claimed" | "executed" | "aborted" | "failed" | "expired" | "undone";
  case_id: string | null;
  parent_id: string | null;
  gmail_message_id: string;
  label: string;
  gate: MailboxGate | null;
  issued_at: string | null;
  executed_at: string | null;
  undone_at: string | null;
  undo_source: "addon" | "app" | "manual" | null;
  detail: string | null;
  actor: string;
  from_addr: string | null;
  subject: string | null;
  /** Set on a move found by a campaign sweep or retro-hunt. */
  sweep_id?: string | null;
}

/** A campaign sweep or retro-hunt that moved something; members are MailboxAction ids. */
export interface MailboxSweep {
  id: string;
  kind: "campaign" | "retrohunt";
  status: "open" | "complete" | "expired";
  created_at: string | null;
  seed_action_id: string | null;
  seed_subject: string | null;
  seed_from: string | null;
  member_action_ids: string[];
  executed: number;
  undone: number;
  withheld: number;
  lookback_days: number | null;
}

export interface MailboxPolicy {
  enabled: boolean;
  mailbox_address: string | null;
  owner_user_id: string | null;
  score_floor: number;
  max_moves_per_hour: number;
  notify_email: boolean;
  calibrated_at: string | null;
  calibrated_floor: number | null;
  halted_at: string | null;
  halt_reason: string | null;
  mailbox_allowlisted: boolean;
  enable_blockers: string[];
  moves_last_hour: number;
  max_campaign_moves_per_hour?: number;
  campaign_moves_last_hour?: number;
  last_retrohunt_at?: string | null;
  /** Null until the add-on's first completed tick. */
  last_heartbeat_at?: string | null;
  heartbeat_age_seconds?: number | null;
  /** Enabled and the add-on finished a tick within the last 2 hours. */
  healthy?: boolean;
}

export interface CalibrationSummary {
  id: string;
  status: "running" | "complete";
  score_floor: number;
  started_at: string | null;
  completed_at: string | null;
  total: number;
  would_move: number;
  near_misses: number;
  errors: number;
}

export interface CalibrationRow {
  gmail_message_id: string;
  received_at: string | null;
  from_addr?: string | null;
  subject?: string;
  verdict?: string;
  score?: number;
  rule_score?: number;
  checks?: Record<string, boolean>;
  would_move: boolean;
  reasons?: string[];
  error?: string;
}

export interface MailboxRemediationState {
  policy: MailboxPolicy | null;
  server: { secret_set: boolean; label: string; calibration_max_age_days: number };
  calibration: CalibrationSummary | null;
  actions: MailboxAction[];
  feedback: { indicator_id: string; false_positives: number }[];
  kill_switch: boolean;
  sweeps?: MailboxSweep[];
}

export interface MailboxPolicyUpdate {
  mailbox_address?: string;
  score_floor?: number;
  max_moves_per_hour?: number;
  max_campaign_moves_per_hour?: number;
  notify_email?: boolean;
}

const MAILBOX_BASE = "/api/remediation/mailbox";

export async function getMailboxRemediation(): Promise<MailboxRemediationState> {
  return jsonOrThrow(await apiFetch(MAILBOX_BASE));
}

export async function updateMailboxRemediation(update: MailboxPolicyUpdate): Promise<MailboxRemediationState> {
  return jsonOrThrow(
    await apiFetch(MAILBOX_BASE, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(update),
    }),
  );
}

export async function setMailboxRemediation(
  op: "enable" | "disable" | "resume",
): Promise<MailboxRemediationState> {
  return jsonOrThrow(await apiFetch(`${MAILBOX_BASE}/${op}`, { method: "POST" }));
}

export async function getMailboxCalibration(): Promise<{ summary: CalibrationSummary | null; rows: CalibrationRow[] }> {
  return jsonOrThrow(await apiFetch(`${MAILBOX_BASE}/calibration`));
}

export async function getCaseMailboxActions(caseId: string): Promise<{ actions: MailboxAction[] }> {
  return jsonOrThrow(await apiFetch(`${MAILBOX_BASE}/cases/${caseId}`));
}

export async function undoMailboxAction(actionId: string): Promise<{ queued: boolean; detail: string }> {
  return jsonOrThrow(await apiFetch(`${MAILBOX_BASE}/actions/${actionId}/undo`, { method: "POST" }));
}

/** Undo all in this campaign: one single-message undo per moved message, run by the add-on. */
export async function undoMailboxSweep(sweepId: string): Promise<{ queued: number; detail: string }> {
  return jsonOrThrow(await apiFetch(`${MAILBOX_BASE}/sweeps/${sweepId}/undo`, { method: "POST" }));
}

// ---- Detonation (app/detonation) -------------------------------------------------------------

export type DetonationProviderState = "off" | "no_key" | "dry_run" | "on";

export interface DetonationResultView {
  id: string;
  provider: "urlscan" | "virustotal" | "static";
  status: "pending" | "complete" | "error" | "dry_run" | "quota" | "skipped";
  reason: string | null;
  verdict: "malicious" | "suspicious" | "clean" | "unknown" | null;
  categories: string[];
  detections: number | null;
  behavior: string[];
  report_url: string | null;
  screenshot_url: string | null;
  completed_at: string | null;
}

export interface DetonationLink {
  /** Already defanged by the backend; never a live link. */
  defanged: string;
  domain: string;
  /** Cordon's warning page; it needs an explicit click before it redirects. */
  interstitial_url: string | null;
  from_attachment?: boolean;
  results: DetonationResultView[];
}

export interface DetonationAttachment {
  sha256: string;
  label: string | null;
  results: DetonationResultView[];
}

export interface CaseDetonation {
  providers: { urlscan: DetonationProviderState; virustotal: DetonationProviderState; static: "off" | "on" };
  eligible: boolean;
  pending: boolean;
  detonation_points: number;
  links: DetonationLink[];
  attachments: DetonationAttachment[];
  started?: boolean;
}

export async function getCaseDetonation(caseId: string): Promise<CaseDetonation> {
  return jsonOrThrow(await apiFetch(`/api/cases/${caseId}/detonation`));
}

export async function detonateCase(caseId: string): Promise<CaseDetonation> {
  return jsonOrThrow(await apiFetch(`/api/cases/${caseId}/detonate`, { method: "POST" }));
}

/** The scanner's screenshot as an object URL (fetched with auth). Revoke it when done. */
export async function fetchDetonationScreenshot(path: string): Promise<string | null> {
  const response = await apiFetch(path);
  if (!response.ok) return null;
  const blob = await response.blob();
  return blob.type === "image/png" ? URL.createObjectURL(blob) : null;
}

// ---- Takedown reporting (app/takedown) --------------------------------------------------------

export type TakedownReporter = "phishtank" | "google_webrisk" | "apwg" | "registrar";
export type TakedownMode = "account_off" | "dry_run" | "live" | "off" | "no_key";

export interface TakedownReporterStatus {
  label: string;
  /** Backend readiness: off (flag off) | no_key | ready. */
  env: "off" | "no_key" | "ready";
  account_enabled: boolean;
  mode: TakedownMode;
  env_flag: string;
  needs: string;
}

export interface TakedownPolicy {
  enabled: boolean;
  confidence_threshold: "high" | "medium";
  reporters: Record<TakedownReporter, TakedownReporterStatus>;
  dry_run: boolean;
  globally_enabled: boolean;
  kill_switch: boolean;
  hold_minutes: number;
  cooldown_days: number;
  updated_by: string | null;
  updated_at: string | null;
  controls: string[];
}

export type TakedownTargetStatus =
  | "queued"
  | "deferred"
  | "dry_run"
  | "sent"
  | "skipped"
  | "halted"
  | "error"
  | "cancelled"
  | "expired";

export interface TakedownTarget {
  reporter: TakedownReporter;
  label: string;
  status: TakedownTargetStatus;
  mode?: "dry_run" | "live";
  reason?: string | null;
  recipient?: string;
  submitted_at?: string | null;
  response?: string | null;
  registrar?: string | null;
  payload?:
    | { kind: "email"; to: string; from: string; reply_to: string; subject: string; text: string }
    | { kind: "api"; endpoint: string; body: unknown };
}

export interface TakedownReport {
  id: string;
  case_id: string | null;
  /** Defanged by the backend. */
  indicator: string;
  domain: string | null;
  basis: { id: string; label: string }[];
  status: "queued" | "deferred" | "done" | "halted" | "cancelled" | "expired";
  targets: TakedownTarget[];
  created_at: string | null;
  not_before: string | null;
  processed_at: string | null;
  submitted_at: string | null;
  cancelled_by: string | null;
  controls: string[];
}

export async function getTakedownPolicy(): Promise<TakedownPolicy> {
  return jsonOrThrow(await apiFetch("/api/takedown/policy"));
}

export async function updateTakedownPolicy(body: {
  enabled?: boolean;
  confidence_threshold?: "high" | "medium";
  reporters?: Partial<Record<TakedownReporter, boolean>>;
}): Promise<TakedownPolicy> {
  return jsonOrThrow(
    await apiFetch("/api/takedown/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
  );
}

export async function listTakedownReports(limit = 50): Promise<{ reports: TakedownReport[] }> {
  return jsonOrThrow(await apiFetch(`/api/takedown/reports?limit=${limit}`));
}

export async function getCaseTakedown(caseId: string): Promise<{ reports: TakedownReport[]; policy: TakedownPolicy }> {
  return jsonOrThrow(await apiFetch(`/api/cases/${caseId}/takedown`));
}

export async function cancelTakedownReport(id: string): Promise<TakedownReport> {
  return jsonOrThrow(await apiFetch(`/api/takedown/reports/${id}/cancel`, { method: "POST" }));
}

// ---- Deception layer (canaries + honeytokens) ----------------------------------------------

export type CanaryType = "url" | "cred_string" | "honeytoken_address" | "decoy_doc";

export interface CanaryTrip {
  id: string;
  at: string;
  source: "http" | "email";
  ip: string | null;
  forwarded_for: string | null;
  user_agent: string | null;
  referer: string | null;
  automated: boolean;
  case_id: string | null;
  detail: { from?: string; subject?: string };
}

export interface Canary {
  id: string;
  type: CanaryType;
  type_label: string;
  label: string;
  planted_at: string | null;
  created_at: string;
  retired_at: string | null;
  active: boolean;
  trip_count: number;
  last_trip_at: string | null;
  tripped: boolean;
  format: string | null;
  filename: string | null;
  /** Admins only: what to plant. Null for analysts. */
  trip_url: string | null;
  plant_value: string | null;
  trips: CanaryTrip[];
}

export interface CanaryList {
  canaries: Canary[];
  suggested_decoy: string | null;
}

export interface MintCanaryInput {
  type: CanaryType;
  label: string;
  planted_at?: string;
  cred_format?: "aws" | "api_token";
  address?: string;
  doc_format?: "docx" | "html";
  filename?: string;
}

export async function listCanaries(): Promise<CanaryList> {
  return jsonOrThrow(await apiFetch("/api/deception/canaries"));
}

export async function mintCanary(input: MintCanaryInput): Promise<Canary> {
  return jsonOrThrow(
    await apiFetch("/api/deception/canaries", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    })
  );
}

export async function retireCanary(id: string): Promise<Canary> {
  return jsonOrThrow(await apiFetch(`/api/deception/canaries/${id}`, { method: "DELETE" }));
}

/** Download a decoy document (fetched with auth, saved via a temporary object URL). */
export async function downloadDecoyDocument(c: Canary): Promise<void> {
  const response = await apiFetch(`/api/deception/canaries/${c.id}/document`);
  if (!response.ok) throw new Error("Couldn't download the document.");
  const url = URL.createObjectURL(await response.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = c.filename ?? "document";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
