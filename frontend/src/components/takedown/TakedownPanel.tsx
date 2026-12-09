import { useCallback, useEffect, useState } from "react";
import { Megaphone } from "lucide-react";
import { getCaseTakedown, type TakedownPolicy, type TakedownReport } from "../../api/client";
import { useAuth } from "../../auth/AuthContext";
import { Alert, Badge, Card, CardBody, CardHeader } from "../ui";
import TakedownReportList from "./TakedownReportList";

/** Takedown log for one case: which phishing URLs were (or, in dry run, would have been)
 * reported, to whom, and what came back. Hidden when the case queued nothing. */
export default function TakedownPanel({ caseId }: { caseId: string }) {
  const { user } = useAuth();
  const [reports, setReports] = useState<TakedownReport[] | null>(null);
  const [policy, setPolicy] = useState<TakedownPolicy | null>(null);

  const load = useCallback(() => {
    getCaseTakedown(caseId)
      .then((d) => {
        setReports(d.reports);
        setPolicy(d.policy);
      })
      .catch(() => setReports(null));
  }, [caseId]);

  useEffect(() => {
    load();
  }, [load]);

  if (!reports || reports.length === 0 || !policy) return null;
  const anyDry = reports.some((r) => r.targets.some((t) => t.mode === "dry_run")) || policy.dry_run;

  return (
    <Card padding="none" aria-labelledby="takedown-heading">
      <CardHeader
        title={
          <span id="takedown-heading" className="inline-flex items-center gap-2">
            <Megaphone size={16} aria-hidden /> Takedown reports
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
        description="Confirmed phishing URLs reported to the bodies that take them down. Reporting only: Cordon never contacts the attacker's site."
      />
      <CardBody className="flex flex-col gap-4">
        {anyDry && (
          <Alert tone="warning" title="Dry run: nothing was sent">
            Each entry shows exactly what would be sent. Reporters go live only when an admin turns dry run off on the
            backend and enables each one.
          </Alert>
        )}
        <TakedownReportList reports={reports} isAdmin={user?.role === "admin"} onChanged={load} />
        <p className="text-xs text-fg-muted">Control context: {policy.controls.join(" · ")}</p>
      </CardBody>
    </Card>
  );
}
