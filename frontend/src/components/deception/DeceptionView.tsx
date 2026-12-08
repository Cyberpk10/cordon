import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  AlertOctagon,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileText,
  KeyRound,
  Link2,
  Mail,
  Plus,
  ShieldAlert,
  Trash2,
  type LucideIcon,
} from "lucide-react";
import { useAuth } from "../../auth/AuthContext";
import {
  downloadDecoyDocument,
  listCanaries,
  mintCanary,
  retireCanary,
  type Canary,
  type CanaryTrip,
  type CanaryType,
  type MintCanaryInput,
} from "../../api/client";
import { defangText } from "../../lib/defang";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  Field,
  Input,
  LoadingState,
  Select,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Table,
  TableContainer,
  useConfirm,
  useToast,
} from "../ui";

const TYPE_META: Record<CanaryType, { label: string; icon: LucideIcon; blurb: string }> = {
  url: {
    label: "Trip URL",
    icon: Link2,
    blurb: "A link that alerts you when anything loads it. Put it where only an intruder would look.",
  },
  cred_string: {
    label: "Fake credential",
    icon: KeyRound,
    blurb:
      "A realistic but non-functional key in a config snippet. Alerts if a tool tries its endpoint, or if it shows up in mail Cordon analyzes.",
  },
  honeytoken_address: {
    label: "Decoy address",
    icon: Mail,
    blurb:
      "An email address no real correspondent knows. Any mail to it opens a maximum-severity case, and is quarantined when auto-quarantine is on.",
  },
  decoy_doc: {
    label: "Decoy document",
    icon: FileText,
    blurb:
      "A document that phones home when opened. Word's Protected View blocks it until editing is enabled; the HTML version trips in any browser.",
  },
};

function when(iso: string | null): string {
  if (!iso) return "never";
  return new Date(iso).toLocaleString();
}

function CopyBlock({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the text is still selectable */
    }
  };
  return (
    <div className="flex items-start gap-2">
      <pre className="min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap break-all rounded-control border border-line bg-surface-raised px-3 py-2 font-mono text-xs text-fg">
        {value}
      </pre>
      <Button size="sm" variant="secondary" icon={copied ? Check : Copy} onClick={copy} aria-label="Copy">
        {copied ? "Copied" : "Copy"}
      </Button>
    </div>
  );
}

function PlantInstructions({ c }: { c: Canary }) {
  if (c.type === "decoy_doc") {
    return (
      <Button size="sm" variant="secondary" icon={Download} onClick={() => downloadDecoyDocument(c)}>
        Download {c.filename}
      </Button>
    );
  }
  return c.plant_value ? <CopyBlock value={c.plant_value} /> : null;
}

function MintForm({ suggestedDecoy, onMinted }: { suggestedDecoy: string | null; onMinted: (c: Canary) => void }) {
  const toast = useToast();
  const [type, setType] = useState<CanaryType>("url");
  const [label, setLabel] = useState("");
  const [plantedAt, setPlantedAt] = useState("");
  const [credFormat, setCredFormat] = useState<"aws" | "api_token">("aws");
  const [address, setAddress] = useState("");
  const [docFormat, setDocFormat] = useState<"docx" | "html">("docx");
  const [filename, setFilename] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const input: MintCanaryInput = { type, label: label.trim(), planted_at: plantedAt.trim() || undefined };
    if (type === "cred_string") input.cred_format = credFormat;
    if (type === "honeytoken_address") input.address = address.trim();
    if (type === "decoy_doc") {
      input.doc_format = docFormat;
      input.filename = filename.trim() || undefined;
    }
    try {
      const c = await mintCanary(input);
      onMinted(c);
      setLabel("");
      setPlantedAt("");
      setAddress("");
      setFilename("");
      toast({ title: `${TYPE_META[type].label} created` });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't create the canary.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Type" hint={TYPE_META[type].blurb}>
          <Select value={type} onChange={(e) => setType(e.target.value as CanaryType)}>
            {(Object.keys(TYPE_META) as CanaryType[]).map((t) => (
              <option key={t} value={t}>
                {TYPE_META[t].label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Label" hint="For you only. Never shown to whoever trips it.">
          <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. IT runbook link" required maxLength={120} />
        </Field>
        <Field label="Where it's planted" hint="So you know what was read when it trips.">
          <Input value={plantedAt} onChange={(e) => setPlantedAt(e.target.value)} placeholder="e.g. Confluence › IT › Backups" maxLength={300} />
        </Field>

        {type === "cred_string" && (
          <Field label="Format">
            <Select value={credFormat} onChange={(e) => setCredFormat(e.target.value as "aws" | "api_token")}>
              <option value="aws">AWS access key</option>
              <option value="api_token">API token</option>
            </Select>
          </Field>
        )}
        {type === "honeytoken_address" && (
          <Field
            label="Decoy address"
            hint={
              suggestedDecoy ? (
                <>
                  A plus-address on your mailbox needs no setup, e.g.{" "}
                  <button type="button" className="font-mono text-accent hover:underline" onClick={() => setAddress(suggestedDecoy)}>
                    {suggestedDecoy}
                  </button>
                  . Real users' addresses are refused.
                </>
              ) : (
                "An alias that delivers to a mailbox Cordon sees. Real users' addresses are refused."
              )
            }
          >
            <Input type="email" value={address} onChange={(e) => setAddress(e.target.value)} required maxLength={254} />
          </Field>
        )}
        {type === "decoy_doc" && (
          <>
            <Field label="Format">
              <Select value={docFormat} onChange={(e) => setDocFormat(e.target.value as "docx" | "html")}>
                <option value="docx">Word document (.docx)</option>
                <option value="html">Web page (.html)</option>
              </Select>
            </Field>
            <Field label="File name" hint="Make it tempting.">
              <Input value={filename} onChange={(e) => setFilename(e.target.value)} placeholder="Q4-payroll-credentials" maxLength={80} />
            </Field>
          </>
        )}
      </div>
      {error && <Alert tone="danger">{error}</Alert>}
      <div>
        <Button type="submit" icon={Plus} loading={busy} loadingText="Creating…">
          Create canary
        </Button>
      </div>
    </form>
  );
}

function TripTable({ trips }: { trips: CanaryTrip[] }) {
  if (trips.length === 0) return <p className="text-xs text-fg-muted">No trips recorded.</p>;
  return (
    <TableContainer>
      <Table>
        <THead>
          <tr>
            <TH>Time</TH>
            <TH>Source</TH>
            <TH>IP / X-Forwarded-For</TH>
            <TH>User-agent</TH>
            <TH>Referer / message</TH>
          </tr>
        </THead>
        <TBody>
          {trips.map((t) => (
            <TR key={t.id}>
              <TD className="whitespace-nowrap">{when(t.at)}</TD>
              <TD>
                <div className="flex flex-col items-start gap-1">
                  <span>{t.source === "email" ? "Email" : "HTTP"}</span>
                  {t.automated && <Badge tone="warning">automated client</Badge>}
                </div>
              </TD>
              <TD className="font-mono text-xs">
                {t.ip ?? "—"}
                {t.forwarded_for && <div className="text-fg-muted">{defangText(t.forwarded_for)}</div>}
              </TD>
              <TD className="max-w-xs break-all font-mono text-xs">{t.user_agent ? defangText(t.user_agent) : "—"}</TD>
              <TD className="max-w-xs break-all text-xs">
                {t.source === "email" ? (
                  <>
                    <div>From {defangText(t.detail.from || "unknown")}</div>
                    <div className="text-fg-muted">{defangText(t.detail.subject || "(no subject)")}</div>
                    {t.case_id && <div className="font-mono text-fg-muted">case {t.case_id.slice(0, 8)}</div>}
                  </>
                ) : (
                  <span className="font-mono">{t.referer ? defangText(t.referer) : "—"}</span>
                )}
              </TD>
            </TR>
          ))}
        </TBody>
      </Table>
    </TableContainer>
  );
}

function CanaryRow({ c, isAdmin, onRetired }: { c: Canary; isAdmin: boolean; onRetired: () => void }) {
  const [open, setOpen] = useState(c.tripped && c.active);
  const [showPlant, setShowPlant] = useState(false);
  const confirm = useConfirm();
  const toast = useToast();
  const Icon = TYPE_META[c.type].icon;

  const retire = async () => {
    const ok = await confirm({
      title: `Retire "${c.label}"?`,
      description: "It stops alerting. Its trip history is kept. A retired token can't be revived.",
      confirmLabel: "Retire",
      tone: "danger",
    });
    if (!ok) return;
    try {
      await retireCanary(c.id);
      toast({ title: "Canary retired" });
      onRetired();
    } catch (err) {
      toast({ title: err instanceof Error ? err.message : "Couldn't retire it.", tone: "danger" });
    }
  };

  return (
    <Card padding="none" tone={c.tripped && c.active ? "danger" : "default"} className={c.active ? "" : "opacity-70"}>
      <div className="flex flex-wrap items-center gap-3 px-4 py-3">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          {open ? <ChevronDown size={16} aria-hidden /> : <ChevronRight size={16} aria-hidden />}
          <Icon size={16} aria-hidden className={c.tripped ? "text-danger" : "text-fg-muted"} />
          <span className="min-w-0">
            <span className="block truncate font-semibold text-fg">{c.label}</span>
            <span className="block truncate text-xs text-fg-muted">
              {TYPE_META[c.type].label}
              {c.planted_at ? ` · planted at ${c.planted_at}` : " · location not recorded"}
            </span>
          </span>
        </button>
        <div className="flex flex-wrap items-center gap-2">
          {c.tripped ? (
            <Badge tone="danger" icon={AlertOctagon} caps>
              Tripped · {c.trip_count}
            </Badge>
          ) : (
            <Badge tone="neutral">Not tripped</Badge>
          )}
          {!c.active && <Badge tone="neutral">Retired</Badge>}
          <span className="text-xs text-fg-muted">Last trip: {when(c.last_trip_at)}</span>
        </div>
      </div>
      {open && (
        <div className="flex flex-col gap-4 border-t border-line px-4 py-4">
          {isAdmin && c.active && (
            <div className="flex flex-col gap-2">
              {showPlant ? (
                <PlantInstructions c={c} />
              ) : (
                <div>
                  <Button size="sm" variant="ghost" onClick={() => setShowPlant(true)}>
                    Show what to plant
                  </Button>
                </div>
              )}
            </div>
          )}
          <TripTable trips={c.trips} />
          {c.trips.length > 0 && (
            <p className="text-xs text-fg-muted">
              IP and user-agent are what the client claimed and can be spoofed. Cordon recorded these and sent nothing back.
            </p>
          )}
          {isAdmin && c.active && (
            <div>
              <Button size="sm" variant="danger" icon={Trash2} onClick={retire}>
                Retire
              </Button>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

/** Deception: decoys that only an attacker would touch. Cordon records interaction with its own
 * tokens and never contacts whoever tripped one. */
export default function DeceptionView() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [canaries, setCanaries] = useState<Canary[] | null>(null);
  const [suggested, setSuggested] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [justMinted, setJustMinted] = useState<Canary | null>(null);

  const load = useCallback(() => {
    listCanaries()
      .then((d) => {
        setCanaries(d.canaries);
        setSuggested(d.suggested_decoy);
        setError(null);
      })
      .catch((e) => setError(e instanceof Error ? e.message : "Couldn't load canaries."));
  }, []);

  useEffect(() => {
    load();
    const t = window.setInterval(load, 30000);
    return () => window.clearInterval(t);
  }, [load]);

  const tripped = (canaries ?? []).filter((c) => c.tripped && c.active);

  return (
    <div className="flex flex-col gap-6">
      {tripped.length > 0 && (
        <Alert tone="danger" title={`${tripped.length} canar${tripped.length === 1 ? "y has" : "ies have"} been tripped`}>
          Only someone who found a decoy could have touched it. Review the trips below.
        </Alert>
      )}

      {isAdmin && (
        <Card padding="none">
          <CardHeader
            title={
              <span className="inline-flex items-center gap-2">
                <ShieldAlert size={16} aria-hidden /> Plant a canary
              </span>
            }
            description="Decoys only an attacker would touch, so a trip is a near-certain sign of intrusion. Cordon only records the interaction; it never contacts the source."
          />
          <CardBody className="flex flex-col gap-4">
            <MintForm
              suggestedDecoy={suggested}
              onMinted={(c) => {
                setJustMinted(c);
                load();
              }}
            />
            {justMinted && (
              <Alert tone="success" title={`Plant this: ${justMinted.label}`}>
                <div className="mt-2 flex flex-col gap-2 text-fg">
                  <PlantInstructions c={justMinted} />
                </div>
              </Alert>
            )}
          </CardBody>
        </Card>
      )}

      <section className="flex flex-col gap-3" aria-label="Canaries">
        <h2 className="text-sm font-semibold text-fg-secondary">Canaries</h2>
        {error && <ErrorState message={error} onRetry={load} />}
        {!error && canaries === null && <LoadingState />}
        {canaries && canaries.length === 0 && (
          <EmptyState
            icon={ShieldAlert}
            title="No canaries yet"
            description={isAdmin ? "Plant one above." : "An admin can plant canaries here."}
          />
        )}
        {canaries?.map((c) => (
          <CanaryRow key={c.id} c={c} isAdmin={isAdmin} onRetired={load} />
        ))}
      </section>
    </div>
  );
}
