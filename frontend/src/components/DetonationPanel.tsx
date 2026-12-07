import { useCallback, useEffect, useRef, useState } from "react";
import { ExternalLink, FileWarning, FlaskConical, Link2, RefreshCw } from "lucide-react";
import {
  detonateCase,
  fetchDetonationScreenshot,
  getCaseDetonation,
  type CaseDetonation,
  type DetonationResultView,
} from "../api/client";
import { defangText } from "../lib/defang";
import { Badge, Button, Card, CardBody, CardHeader, type BadgeTone } from "./ui";

const PROVIDER: Record<DetonationResultView["provider"], string> = {
  urlscan: "urlscan.io",
  virustotal: "VirusTotal",
  static: "Static analysis",
};

const VERDICT_TONE: Record<string, BadgeTone> = {
  malicious: "danger",
  suspicious: "warning",
  clean: "success",
  unknown: "neutral",
};

function statusText(r: DetonationResultView): string {
  switch (r.status) {
    case "pending":
      return "Scanning…";
    case "dry_run":
      return "Dry run: not submitted";
    case "quota":
      return "Skipped: daily budget used up";
    case "error":
      return "Scanner error: score unchanged";
    default:
      return r.reason ? defangText(r.reason) : "";
  }
}

function Screenshot({ path }: { path: string }) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    let url: string | null = null;
    let cancelled = false;
    fetchDetonationScreenshot(path).then((u) => {
      if (cancelled) {
        if (u) URL.revokeObjectURL(u);
        return;
      }
      url = u;
      setSrc(u);
    });
    return () => {
      cancelled = true;
      if (url) URL.revokeObjectURL(url);
    };
  }, [path]);
  if (!src) return null;
  return (
    <img
      src={src}
      alt="Screenshot of the page, taken by the scanner"
      className="mt-2 max-h-64 w-full max-w-md rounded-md border border-line object-cover object-top"
    />
  );
}

function ResultRow({ r }: { r: DetonationResultView }) {
  return (
    <li className="flex flex-col gap-1 rounded-md bg-surface-raised px-3 py-2">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium text-fg">{PROVIDER[r.provider]}</span>
        {r.status === "complete" && r.verdict && (
          <Badge tone={VERDICT_TONE[r.verdict] ?? "neutral"} caps>
            {r.verdict}
          </Badge>
        )}
        {r.detections != null && r.detections > 0 && (
          <span className="text-xs text-fg-secondary">{r.detections} engines</span>
        )}
        <span className="text-xs text-fg-muted">{statusText(r)}</span>
        {r.report_url && (
          <a
            href={r.report_url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-xs text-accent hover:underline"
          >
            Scanner report <ExternalLink size={12} aria-hidden />
          </a>
        )}
      </div>
      {r.categories.length > 0 && (
        <p className="text-xs text-fg-secondary">{r.categories.map(defangText).join(" · ")}</p>
      )}
      {r.behavior.length > 0 && (
        <ul className="list-inside list-disc text-xs text-fg-secondary">
          {r.behavior.map((b, i) => (
            <li key={i}>{defangText(b)}</li>
          ))}
        </ul>
      )}
      {r.screenshot_url && <Screenshot path={r.screenshot_url} />}
    </li>
  );
}

/** Detonation verdicts for a case's links and attachments. Links are shown defanged and only
 * reachable through Cordon's warning page (it needs an explicit click before it redirects). */
export default function DetonationPanel({ caseId }: { caseId: string }) {
  const [data, setData] = useState<CaseDetonation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const timer = useRef<number | null>(null);

  const load = useCallback(() => {
    getCaseDetonation(caseId)
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(e instanceof Error ? e.message : "Couldn't load detonation results."));
  }, [caseId]);

  useEffect(() => {
    load();
  }, [load]);

  // While a scan is running, check back every 10 seconds.
  useEffect(() => {
    if (timer.current) window.clearTimeout(timer.current);
    if (data?.pending) timer.current = window.setTimeout(load, 10000);
    return () => {
      if (timer.current) window.clearTimeout(timer.current);
    };
  }, [data, load]);

  if (error) return null;
  if (!data || (data.links.length === 0 && data.attachments.length === 0)) return null;

  const anyOn = Object.values(data.providers).some((s) => s === "on" || s === "dry_run");
  const scanned = [...data.links, ...data.attachments].some((x) => x.results.length > 0);

  const runNow = async () => {
    setBusy(true);
    try {
      setData(await detonateCase(caseId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't start the scan.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card padding="none" aria-labelledby="detonation-heading">
      <CardHeader
        title={
          <span id="detonation-heading" className="inline-flex items-center gap-2">
            <FlaskConical size={16} aria-hidden /> Links, attachments and detonation
          </span>
        }
        description={
          data.detonation_points > 0
            ? `Detonation added ${data.detonation_points} points to this case's score.`
            : "Links are shown defanged. Open one only through Cordon's warning page."
        }
        actions={
          data.eligible && anyOn ? (
            <Button size="sm" variant="secondary" icon={RefreshCw} onClick={runNow} loading={busy} loadingText="Starting…">
              {scanned ? "Re-check" : "Scan now"}
            </Button>
          ) : undefined
        }
      />
      <CardBody className="flex flex-col gap-5">
        {!anyOn && data.eligible && (
          <p className="text-xs text-fg-muted">
            Detonation is off. An admin can enable urlscan.io, VirusTotal or the static attachment sandbox on the
            backend.
          </p>
        )}

        {data.links.length > 0 && (
          <section className="flex flex-col gap-3">
            <h4 className="inline-flex items-center gap-2 text-sm font-semibold text-fg">
              <Link2 size={14} aria-hidden /> Links ({data.links.length})
            </h4>
            <ul className="flex flex-col gap-3">
              {data.links.map((l, i) => (
                <li key={i} className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="break-all font-mono text-xs text-fg">{defangText(l.defanged)}</code>
                    {l.from_attachment && <Badge tone="violet">from an attachment</Badge>}
                    {l.interstitial_url && (
                      <a
                        href={l.interstitial_url}
                        target="_blank"
                        rel="noopener noreferrer nofollow"
                        referrerPolicy="no-referrer"
                        className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
                      >
                        Open safely <ExternalLink size={12} aria-hidden />
                      </a>
                    )}
                  </div>
                  {l.results.length > 0 && (
                    <ul className="flex flex-col gap-2">
                      {l.results.map((r) => (
                        <ResultRow key={r.id} r={r} />
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}

        {data.attachments.length > 0 && (
          <section className="flex flex-col gap-3">
            <h4 className="inline-flex items-center gap-2 text-sm font-semibold text-fg">
              <FileWarning size={14} aria-hidden /> Attachments ({data.attachments.length})
            </h4>
            <ul className="flex flex-col gap-3">
              {data.attachments.map((a) => (
                <li key={a.sha256} className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-baseline gap-2">
                    <span className="text-sm font-medium text-fg">{defangText(a.label ?? "Attachment")}</span>
                    <code className="font-mono text-[11px] text-fg-muted">sha256 {a.sha256.slice(0, 16)}…</code>
                  </div>
                  {a.results.length > 0 && (
                    <ul className="flex flex-col gap-2">
                      {a.results.map((r) => (
                        <ResultRow key={r.id} r={r} />
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
            <p className="text-xs text-fg-muted">
              Static analysis runs in an isolated worker with no network access; files are inspected, never executed.
              VirusTotal is checked by hash only, and files are never uploaded.
            </p>
          </section>
        )}
      </CardBody>
    </Card>
  );
}
