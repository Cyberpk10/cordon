import {
  Mail,
  BrainCircuit,
  EyeOff,
  Globe,
  ShieldCheck,
  Network,
  FileCheck2,
  FileBarChart,
} from "lucide-react";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";
import ScreenshotFrame from "@/components/ScreenshotFrame";
import { EarlyAccessTag } from "@/components/CaseForCordon";
import { AUTONOMY_SCOPE_NOTE } from "@/lib/claims";

// The core only: detect email threats, contain them, prove it. Secondary features live in the
// Roadmap section (components/Roadmap.tsx), not here.
const CARDS: {
  icon: typeof Mail;
  title: string;
  description: string;
  tagline?: string;
  earlyAccess?: boolean;
}[] = [
  {
    icon: Mail,
    title: "Phishing & BEC Analysis",
    description:
      "Deterministic and LLM-assisted analysis of headers, links, attachments, and auth results, including compromised senders that pass SPF/DKIM/DMARC. Verdicts typically arrive in under 2 seconds in our own testing.",
  },
  {
    icon: BrainCircuit,
    title: "AI-Attack Detection",
    description:
      "Cordon's AI reasons about the intent behind a message, catching AI-generated and polished social-engineering lures that pattern-matching misses, as a bounded signal that supports the verdict without ever overriding the deterministic core.",
  },
  {
    icon: EyeOff,
    title: "Hidden AI-Injection Attacks",
    description:
      "Attackers now hide instructions inside emails — invisible text, zero-width characters, and encoded payloads — to hijack the AI assistants that read your inbox. Cordon inspects the raw email, flags these hidden-instruction payloads, and maps them to MITRE ATT&CK.",
  },
  {
    icon: Globe,
    title: "Threat Intelligence",
    description:
      "Every sender, link, domain, and IP is checked against known-bad threat-intel feeds. A match against real attacker infrastructure raises the verdict on its own, with the feed and date cited as evidence.",
  },
  {
    icon: ShieldCheck,
    title: "Autonomous Quarantine",
    description:
      "Confirmed phishing is moved out of the inbox on its own, behind a hard confidence floor: one message per signed decision, rate-limited, reversible in one tap, and never deleted.",
    earlyAccess: true,
  },
  {
    icon: Network,
    title: "Campaign Clawback & Retro-Hunt",
    description:
      "Catch one phish and Cordon finds its siblings, each re-checked on its own; when a new indicator turns up, it sweeps recent mail for anything that slipped in earlier.",
    earlyAccess: true,
  },
  {
    icon: FileCheck2,
    title: "Compliance Evidence",
    description:
      "Every detection auto-maps to MITRE ATT&CK, NIST CSF 2.0, ISO 27001, and SOC 2 controls, exportable as an audit-ready evidence pack.",
  },
  {
    icon: FileBarChart,
    title: "Security & Compliance Reporting",
    description:
      "One click turns Cordon's detections, risk, and control coverage into a board- and auditor-ready report, mapped to ISO 27001, NIST CSF, SOC 2, and MITRE ATT&CK, and exportable as a branded PDF. The work that protects you, packaged as the evidence that proves it.",
    tagline: "Catches phishing like a top analyst. Reports it like an auditor.",
  },
];

export default function PlatformCards({
  hasSecurityComplianceReportSample,
}: {
  hasSecurityComplianceReportSample: boolean;
}) {
  return (
    <section id="platform" className="bg-surface-page section-y">
      <div className="mx-auto max-w-7xl px-6">
        <Reveal className="mx-auto max-w-2xl text-center">
          <SectionHeading
            title={<>Detect. Contain. Prove it.</>}
            lede={<>The core of Cordon: email threat detection, autonomous containment, and evidence your auditors can use, on one reasoning engine and one evidence trail.</>}
          />
        </Reveal>

        <div className="mt-12 grid border-t border-line sm:grid-cols-2">
          {CARDS.map((card, i) => (
            <Reveal key={card.title} delay={Math.min(i * 0.06, 0.3)} y={16}>
              <div
                className={`group flex h-full gap-6 border-b border-line py-10 sm:px-10 ${
                  i % 2 === 0 ? "sm:border-r sm:pl-0" : "sm:pl-10"
                }`}
              >
                <div className="flex shrink-0 flex-col items-start gap-4">
                  <span className="font-mono text-xs text-fg-muted">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                  <card.icon
                    className="h-5 w-5 text-accent-text"
                    strokeWidth={1.5}
                  />
                </div>
                <div>
                  <h3 className="flex flex-wrap items-center gap-x-3 gap-y-2 text-base font-semibold text-fg">
                    {card.title}
                    {card.earlyAccess && <EarlyAccessTag />}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-fg-secondary">
                    {card.description}
                  </p>
                  {card.tagline && (
                    <p className="mt-3 text-xs font-semibold tracking-wide text-accent-text">
                      {card.tagline}
                    </p>
                  )}
                </div>
              </div>
            </Reveal>
          ))}
        </div>

        <Reveal y={12}>
          <p className="mt-8 max-w-3xl text-sm leading-relaxed text-fg-muted">
            {AUTONOMY_SCOPE_NOTE}
          </p>
        </Reveal>

        {hasSecurityComplianceReportSample && (
          <Reveal className="mt-16 flex flex-col items-center" y={20}>
            <p className="text-sm font-normal text-fg-secondary">
              What a Security &amp; Compliance Report looks like
            </p>
            <div className="mt-6 w-full max-w-sm">
              <ScreenshotFrame
                src="/screenshots/security-compliance-report-sample.png"
                alt="Sample Cordon Security and Compliance Report showing headline metrics and control-framework coverage"
                filename="security-compliance-report-sample.png"
                aspectClass="aspect-[1275/1650]"
              />
            </div>
            <p className="mt-4 text-xs text-fg-muted">
              Sample report. Illustrative data.
            </p>
          </Reveal>
        )}
      </div>
    </section>
  );
}
