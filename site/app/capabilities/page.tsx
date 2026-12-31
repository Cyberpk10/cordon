import type { Metadata } from "next";
import {
  ShieldCheck,
  Network,
  History,
  Fingerprint,
  Link2Off,
  Layers,
  FileCheck2,
} from "lucide-react";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import Reveal from "@/components/motion/Reveal";
import { DEMO_MAILTO } from "@/components/navLinks";
import { EarlyAccessTag } from "@/components/CaseForCordon";
import { AUTONOMY_SCOPE_NOTE } from "@/lib/claims";

export const metadata: Metadata = {
  title: "Capabilities — Cordon",
  description: "Aggressive, auditable AI defense against phishing and BEC.",
};

const CAPABILITIES = [
  {
    icon: ShieldCheck,
    title: "Autonomous quarantine",
    description:
      "On connected Gmail, Cordon moves confirmed phishing out of the inbox on its own. Every action is cryptographically signed, scoped to a single message, rate-limited, reversible in one tap, and killable instantly. It never deletes.",
  },
  {
    icon: Network,
    title: "Campaign clawback",
    description:
      "Catch one phish and Cordon hunts down its siblings across the inbox automatically — each one independently re-checked and moved on its own verified decision, never a blind bulk action.",
  },
  {
    icon: History,
    title: "Retro-hunt",
    description:
      "When a new malicious indicator comes to light, Cordon sweeps recent history for anything that slipped in before it was known, and cleans it up.",
  },
  {
    icon: Fingerprint,
    title: "Deception & canaries",
    description:
      "Plant decoy addresses and canary tokens across your environment. Any attacker who touches one trips a high-confidence alert — early warning with almost no false positives.",
  },
  {
    icon: Link2Off,
    title: "Safe link handling",
    description:
      "No live attacker link ever appears in Cordon. Every URL is defanged, and risky links open through a warning page that shows the destination and verdict before you ever reach them.",
  },
  {
    icon: Layers,
    title: "Layered detection",
    description:
      "Deterministic rules set the verdict, while a machine-learning classifier and a bounded, injection-hardened language model adjust the risk score within strict limits — so no single layer, and no attacker-supplied text, can force a clean result.",
  },
  {
    icon: FileCheck2,
    title: "Compliance built in",
    description:
      "Every finding maps automatically to MITRE ATT&CK, NIST, ISO 27001, and SOC 2 controls.",
  },
];

// The first three cards are the autonomous-remediation ones; the availability note sits
// directly beneath them, before the rest of the grid.
const REMEDIATION_COUNT = 3;


function CapabilityGrid({ items, offset }: { items: typeof CAPABILITIES; offset: number }) {
  return (
    <ul className="grid border-t border-line sm:grid-cols-2">
      {items.map((item, i) => (
        <Reveal as="li" key={item.title} delay={Math.min(i * 0.06, 0.3)} y={16}>
          <div
            className={`flex h-full gap-6 border-b border-line py-10 sm:px-10 ${
              i % 2 === 0 ? "sm:border-r sm:pl-0" : "sm:pl-10"
            }`}
          >
            <div className="flex shrink-0 flex-col items-start gap-4">
              <span aria-hidden className="font-mono text-xs text-fg-muted">
                {String(offset + i + 1).padStart(2, "0")}
              </span>
              <item.icon aria-hidden className="h-5 w-5 text-accent-text" strokeWidth={1.5} />
            </div>
            <div>
              <h3 className="flex flex-wrap items-center gap-x-3 gap-y-2 text-base font-semibold text-fg">
                {item.title}
                {offset + i < REMEDIATION_COUNT && <EarlyAccessTag />}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-fg-secondary">
                {item.description}
              </p>
            </div>
          </div>
        </Reveal>
      ))}
    </ul>
  );
}

export default function CapabilitiesPage() {
  return (
    <>
      <Nav />
      <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
        <section className="relative overflow-hidden bg-surface-page">
          <div
            className="glow-blob glow-breathe pointer-events-none absolute -top-32 left-1/2 h-96 w-96 -translate-x-1/2 bg-accent/15"
            aria-hidden
          />
          <Reveal className="relative mx-auto max-w-3xl px-6 py-24 text-center">
            <h1 className="text-4xl font-semibold tracking-tight text-fg sm:text-5xl">
              Aggressive defense you can audit.
            </h1>
            <p className="mx-auto mt-6 max-w-2xl text-lg leading-relaxed text-fg-secondary">
              Cordon doesn&rsquo;t just flag phishing — on connected Gmail in early access, it
              acts on it, inside least-privilege limits, with every quarantine signed, logged,
              and reversible.
            </p>
          </Reveal>
        </section>

        <section aria-labelledby="capabilities-list" className="bg-surface-page section-y">
          <div className="mx-auto max-w-7xl px-6">
            <h2 id="capabilities-list" className="sr-only">
              Capabilities
            </h2>
            <CapabilityGrid items={CAPABILITIES.slice(0, REMEDIATION_COUNT)} offset={0} />
            <Reveal y={12}>
              <p className="py-8 text-sm leading-relaxed text-fg-muted">{AUTONOMY_SCOPE_NOTE}</p>
            </Reveal>
            <CapabilityGrid
              items={CAPABILITIES.slice(REMEDIATION_COUNT)}
              offset={REMEDIATION_COUNT}
            />
          </div>
        </section>

        <section className="relative overflow-hidden bg-surface-page section-y">
          <Reveal
            y={24}
            className="relative mx-auto max-w-4xl overflow-hidden card px-8 py-16 text-center sm:px-16"
          >
            <div
              className="glow-blob glow-breathe pointer-events-none absolute -bottom-24 left-1/2 h-72 w-72 -translate-x-1/2 bg-accent/25"
              aria-hidden
            />
            <div className="relative">
              <h2 className="text-3xl font-semibold tracking-tight text-fg sm:text-4xl">
                Aggressive, and fully auditable.
              </h2>
              <p className="mx-auto mt-4 max-w-xl text-lg text-fg-secondary">
                Signed actions. Least privilege. Full audit trail. Nothing executed blindly,
                nothing you can&rsquo;t undo. Defensive AI that holds up to scrutiny.
              </p>
              <a href={DEMO_MAILTO} className="btn btn-primary btn-lg mt-8">
                Get a demo
              </a>
            </div>
          </Reveal>
        </section>
      </main>
      <Footer />
    </>
  );
}
