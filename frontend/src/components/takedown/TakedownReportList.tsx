import { useState } from "react";
import { ChevronDown, ChevronRight, XCircle } from "lucide-react";
import { cancelTakedownReport, type TakedownReport, type TakedownTarget } from "../../api/client";
import { defangText } from "../../lib/defang";
import { Badge, Button, useConfirm, useToast, type BadgeTone } from "../ui";

const STATUS: Record<TakedownTarget["status"], { label: string; tone: BadgeTone }> = {
  queued: { label: "queued", tone: "neutral" },
  deferred: { label: "deferred", tone: "caution" },
  dry_run: { label: "dry run: not sent", tone: "warning" },
  sent: { label: "sent", tone: "success" },
  skipped: { label: "skipped", tone: "neutral" },
  halted: { label: "halted", tone: "danger" },
  error: { label: "error", tone: "danger" },
  cancelled: { label: "cancelled", tone: "neutral" },
  expired: { label: "expired", tone: "neutral" },
};

function time(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleString() : "";
}

function Payload({ t }: { t: TakedownTarget }) {
  const [open, setOpen] = useState(false);
  if (!t.payload) return null;
  const p = t.payload;
  return (
    <div className="flex flex-col gap-1">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1 self-start text-xs font-medium text-accent hover:underline"
        aria-expanded={open}
      >
        {open ? <ChevronDown size={12} aria-hidden /> : <ChevronRight size={12} aria-hidden />}
        {t.status === "dry_run" ? "Exactly what would be sent" : "Exactly what was sent"}
      </button>
      {open && (
        <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line bg-surface px-3 py-2 font-mono text-[11px] leading-relaxed text-fg-secondary">
          {p.kind === "email"
            ? `To: ${p.to}\nFrom: ${p.from}\nReply-To: ${p.reply_to}\nSubject: ${defangText(p.subject)}\n\n${defangText(p.text)}`
            : `POST ${p.endpoint}\n\n${defangText(JSON.stringify(p.body, null, 2))}`}
        </pre>
      )}
    </div>
  );
}

function TargetRow({ t }: { t: TakedownTarget }) {
  const s = STATUS[t.status] ?? STATUS.skipped;
  return (
    <li className="flex flex-col gap-1 rounded-md bg-surface-raised px-3 py-2">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium text-fg">{t.label}</span>
        <Badge tone={s.tone}>{s.label}</Badge>
        {t.recipient && <span className="text-xs text-fg-secondary">→ {t.recipient}</span>}
        {t.submitted_at && <span className="text-xs text-fg-muted">{time(t.submitted_at)}</span>}
      </div>
      {t.reason && t.status !== "dry_run" && <p className="text-xs text-fg-muted">{defangText(t.reason)}</p>}
      {t.response && <p className="text-xs text-fg-secondary">Response: {defangText(t.response)}</p>}
      <Payload t={t} />
    </li>
  );
}

export default function TakedownReportList({
  reports,
  isAdmin,
  onChanged,
  showCaseLink,
}: {
  reports: TakedownReport[];
  isAdmin: boolean;
  onChanged: () => void;
  showCaseLink?: boolean;
}) {
  const confirm = useConfirm();
  const toast = useToast();

  const cancel = async (r: TakedownReport) => {
    const ok = await confirm({
      title: "Cancel this report?",
      description: "Nothing will be sent to any reporter for this URL from this case.",
      confirmLabel: "Cancel report",
      tone: "danger",
    });
    if (!ok) return;
    try {
      await cancelTakedownReport(r.id);
      toast({ title: "Report cancelled" });
      onChanged();
    } catch (err) {
      toast({ title: err instanceof Error ? err.message : "Couldn't cancel it.", tone: "danger" });
    }
  };

  return (
    <ul className="flex flex-col gap-4">
      {reports.map((r) => {
        const pending = r.status === "queued" || r.status === "deferred";
        return (
          <li key={r.id} className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <code className="break-all font-mono text-xs text-fg">{defangText(r.indicator)}</code>
              {r.basis.map((b) => (
                <Badge key={b.id} tone="danger" title={b.label}>
                  {b.label}
                </Badge>
              ))}
              {pending && (
                <span className="text-xs text-fg-muted">
                  {r.status === "deferred" ? "Deferred (rate limit) until " : "Held until "}
                  {time(r.not_before)}
                </span>
              )}
              {r.status === "halted" && <Badge tone="danger">halted by a kill switch</Badge>}
              {r.status === "cancelled" && r.cancelled_by && (
                <span className="text-xs text-fg-muted">Cancelled by {r.cancelled_by}</span>
              )}
              {showCaseLink && r.case_id && (
                <span className="text-xs text-fg-muted">case {r.case_id.slice(0, 8)}</span>
              )}
              {isAdmin && pending && (
                <Button size="sm" variant="ghost" icon={XCircle} onClick={() => cancel(r)}>
                  Cancel
                </Button>
              )}
            </div>
            <ul className="flex flex-col gap-2">
              {r.targets.map((t) => (
                <TargetRow key={t.reporter} t={t} />
              ))}
            </ul>
          </li>
        );
      })}
    </ul>
  );
}
