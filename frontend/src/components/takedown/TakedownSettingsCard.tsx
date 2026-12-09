import { useCallback, useEffect, useState } from "react";
import { Megaphone } from "lucide-react";
import {
  getTakedownPolicy,
  listTakedownReports,
  updateTakedownPolicy,
  type TakedownPolicy,
  type TakedownReport,
  type TakedownReporter,
} from "../../api/client";
import { useAuth } from "../../auth/AuthContext";
import { Alert, Badge, Card, CardBody, CardHeader, Field, Select, useToast, type BadgeTone } from "../ui";
import TakedownReportList from "./TakedownReportList";

const ORDER: TakedownReporter[] = ["phishtank", "google_webrisk", "apwg", "registrar"];

const MODE: Record<string, { label: string; tone: BadgeTone }> = {
  live: { label: "live", tone: "danger" },
  dry_run: { label: "dry run", tone: "warning" },
  account_off: { label: "off for this account", tone: "neutral" },
  off: { label: "disabled on the backend", tone: "neutral" },
  no_key: { label: "not configured", tone: "neutral" },
};

const ENV: Record<string, string> = {
  ready: "Backend: configured, can go live",
  off: "Backend: flag off",
  no_key: "Backend: flag on, key or address missing",
};

function Toggle({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  label: string;
}) {
  return (
    <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-fg">
      <input
        type="checkbox"
        className="h-4 w-4"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      {label}
    </label>
  );
}

/** Account settings for takedown reporting, plus the recent log so an admin can review what dry run
 * would have sent before any reporter goes live. */
export default function TakedownSettingsCard() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const toast = useToast();
  const [policy, setPolicy] = useState<TakedownPolicy | null>(null);
  const [reports, setReports] = useState<TakedownReport[]>([]);
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    getTakedownPolicy().then(setPolicy).catch(() => setPolicy(null));
    listTakedownReports(20)
      .then((d) => setReports(d.reports))
      .catch(() => setReports([]));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  if (!policy) return null;

  const save = async (body: Parameters<typeof updateTakedownPolicy>[0]) => {
    setSaving(true);
    try {
      setPolicy(await updateTakedownPolicy(body));
    } catch (err) {
      toast({ title: err instanceof Error ? err.message : "Couldn't save.", tone: "danger" });
    } finally {
      setSaving(false);
    }
  };

  const halted = !policy.globally_enabled || policy.kill_switch;

  return (
    <Card padding="none" aria-labelledby="takedown-settings-heading">
      <CardHeader
        title={
          <span id="takedown-settings-heading" className="inline-flex items-center gap-2">
            <Megaphone size={16} aria-hidden /> Takedown reporting
            {policy.dry_run ? (
              <Badge tone="warning" caps>
                dry run
              </Badge>
            ) : (
              <Badge tone="danger" caps>
                live
              </Badge>
            )}
          </span>
        }
        description="When a case is confirmed malicious at high confidence, its phishing URLs are reported to the bodies that take them down. Reporting only."
      />
      <CardBody className="flex flex-col gap-5">
        {halted ? (
          <Alert tone="danger" title="Takedown reporting is stopped on the backend">
            {policy.kill_switch ? "The global kill switch is on." : "TAKEDOWN_ENABLED is off."} Nothing is queued or sent.
          </Alert>
        ) : policy.dry_run ? (
          <Alert tone="warning" title="Dry run: nothing is sent">
            Every report records exactly what would be sent. Review the log below; once it shows only genuine phishing,
            turn dry run off on the backend and enable PhishTank and Google Web Risk before registrar abuse email.
          </Alert>
        ) : (
          <Alert tone="info" title="Live">
            Reports are sent {policy.hold_minutes} minutes after a case is confirmed, unless cancelled. The same URL is
            reported at most once every {policy.cooldown_days} days.
          </Alert>
        )}

        <div className="flex flex-wrap items-end gap-6">
          <Toggle
            label="Report for this account"
            checked={policy.enabled}
            disabled={!isAdmin || saving}
            onChange={(v) => save({ enabled: v })}
          />
          <Field label="Confidence needed" hint="Cordon's own confidence in a malicious verdict.">
            <Select
              value={policy.confidence_threshold}
              disabled={!isAdmin || saving}
              onChange={(e) => save({ confidence_threshold: e.target.value as "high" | "medium" })}
            >
              <option value="high">High (recommended)</option>
              <option value="medium">Medium</option>
            </Select>
          </Field>
        </div>

        <ul className="flex flex-col gap-2">
          {ORDER.map((rep) => {
            const r = policy.reporters[rep];
            const m = MODE[r.mode] ?? MODE.off;
            return (
              <li
                key={rep}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-surface-raised px-3 py-2"
              >
                <div className="flex flex-col gap-0.5">
                  <Toggle
                    label={r.label}
                    checked={r.account_enabled}
                    disabled={!isAdmin || saving || !policy.enabled}
                    onChange={(v) => save({ reporters: { [rep]: v } })}
                  />
                  <span className="pl-6 text-xs text-fg-muted" title={`${r.env_flag}; needs ${r.needs}`}>
                    {ENV[r.env]}
                  </span>
                </div>
                <Badge tone={m.tone}>{m.label}</Badge>
              </li>
            );
          })}
        </ul>
        <p className="text-xs text-fg-muted">
          PhishTank reports go to your PhishTank account's reporting address (it has no submission API). Google Web Risk
          needs submission access granted by Google. Registrar reports go only to look-alike or newly registered
          domains; victims' addresses and message bodies are never included.
        </p>

        <section className="flex flex-col gap-3">
          <h4 className="text-sm font-semibold text-fg">Recent reports</h4>
          {reports.length === 0 ? (
            <p className="text-xs text-fg-muted">Nothing reported yet.</p>
          ) : (
            <TakedownReportList reports={reports} isAdmin={isAdmin} onChanged={load} showCaseLink />
          )}
        </section>
      </CardBody>
    </Card>
  );
}
