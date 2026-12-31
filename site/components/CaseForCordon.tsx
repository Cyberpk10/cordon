import { ClipboardCheck, Hand, ScanSearch, Timer } from "lucide-react";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";
import { AUTONOMY_SCOPE_NOTE } from "@/lib/claims";

// Industry figures only: none of these describe Cordon's own performance.
const STATS: { value: string; unit?: string; line: string; source?: string }[] = [
  { value: "60%", line: "of breaches involve the human element, most often email.", source: "Verizon DBIR, 2025" },
  { value: "16%", line: "of breaches start with phishing — the top initial attack vector.", source: "IBM, 2025" },
  { value: "$4.44M", line: "average cost of a data breach ($10.22M in the US).", source: "IBM, 2025" },
  { value: "241", unit: "days", line: "average time to identify and contain a breach.", source: "IBM, 2025" },
  { value: "$2.77B", line: "lost to business email compromise in a single year.", source: "FBI IC3, 2024" },
];

const RESPONSES = [
  {
    icon: ScanSearch,
    title: "Catches what filters miss.",
    body: "Layered rules + ML + bounded AI detect phishing, BEC, and image-based scams — including attacks from compromised, authenticated senders that pass SPF/DKIM/DMARC.",
  },
  {
    icon: Timer,
    title: "Acts in minutes, not months.",
    body: "The average breach takes 241 days to identify and contain. On connected Gmail, Cordon checks new mail every few minutes and quarantines a confirmed threat on its next pass, then campaign clawback pulls the rest of the wave and retro-hunt cleans what slipped in earlier.",
    earlyAccess: true,
  },
  {
    icon: ClipboardCheck,
    title: "Turns response into audit evidence.",
    body: "Every detection and action maps to MITRE ATT&CK, NIST, ISO 27001, and SOC 2, exportable as an audit-ready evidence pack.",
  },
  {
    icon: Hand,
    title: "Keeps humans in control.",
    body: "Every quarantine is signed, logged, reversible in one tap, and one button from a full stop.",
  },
];

export default function CaseForCordon() {
  return (
    <section
      id="case-for-cordon"
      aria-labelledby="case-for-cordon-title"
      className="bg-surface-page section-y"
    >
      <div className="mx-auto max-w-7xl px-6">
        <Reveal className="max-w-3xl">
          <p className="eyebrow">The case for Cordon</p>
          <div className="mt-4">
            <SectionHeading
              align="left"
              title={
                <span id="case-for-cordon-title">
                  Email is where the breach{" "}
                  <span className="display-italic">starts.</span>
                </span>
              }
            />
          </div>
        </Reveal>

        <ul className="mt-12 grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-5">
          {STATS.map((stat, i) => (
            <Reveal
              as="li"
              key={stat.value}
              delay={Math.min(i * 0.06, 0.3)}
              y={16}
              className="card flex flex-col p-5 last:col-span-2 sm:p-6 lg:last:col-span-1"
            >
              <p className="font-display text-[1.7rem] leading-tight font-semibold whitespace-nowrap tracking-[-0.02em] text-fg sm:text-4xl lg:text-[2.1rem] xl:text-[2.6rem] xl:leading-none">
                {stat.value}
                {stat.unit && (
                  <span className="ml-1.5 text-lg font-medium tracking-normal text-fg-secondary sm:text-xl">
                    {stat.unit}
                  </span>
                )}
              </p>
              <div aria-hidden className="mt-5 h-px w-10 bg-accent" />
              <p className="mt-4 text-sm leading-relaxed text-fg-secondary">{stat.line}</p>
              {stat.source && (
                <p className="mt-auto pt-3 text-[11px] tracking-wide text-fg-muted">
                  Source: {stat.source}
                </p>
              )}
            </Reveal>
          ))}
        </ul>

        <Reveal className="mt-24 max-w-3xl">
          <h3 className="font-display text-3xl font-semibold tracking-[-0.02em] text-fg sm:text-4xl">
            How Cordon responds
          </h3>
        </Reveal>

        <ul className="mt-10 grid gap-4 md:grid-cols-2">
          {RESPONSES.map((item, i) => (
            <Reveal
              as="li"
              key={item.title}
              delay={Math.min(i * 0.06, 0.3)}
              y={16}
              className="card card-hover flex gap-5 p-6 sm:p-8"
            >
              <span
                aria-hidden
                className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-line-strong bg-white/[0.03]"
              >
                <item.icon className="h-4.5 w-4.5 text-accent-text" strokeWidth={1.75} />
              </span>
              <div>
                <h4 className="flex flex-wrap items-center gap-x-3 gap-y-2 text-lg font-semibold text-fg">
                  {item.title}
                  {item.earlyAccess && <EarlyAccessTag />}
                </h4>
                <p className="mt-2 text-sm leading-relaxed text-fg-secondary">{item.body}</p>
              </div>
            </Reveal>
          ))}
        </ul>

        <Reveal y={12}>
          <p className="mt-8 max-w-3xl text-sm leading-relaxed text-fg-muted">
            {AUTONOMY_SCOPE_NOTE}
          </p>
        </Reveal>
      </div>
    </section>
  );
}

export function EarlyAccessTag() {
  return (
    <span className="inline-flex items-center rounded-full border border-warning/30 bg-warning/10 px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-warning uppercase">
      Early access
    </span>
  );
}
