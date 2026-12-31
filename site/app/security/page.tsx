import type { Metadata } from "next";
import {
  Lock,
  Database,
  Users,
  KeyRound,
  ScrollText,
  CheckCircle2,
  Clock,
  Server,
  ShieldAlert,
  BrainCircuit,
} from "lucide-react";
import Link from "next/link";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";
import { ASSURANCE_STATUS, AUTONOMY_SCOPE_NOTE, FOUNDER_CREDENTIAL } from "@/lib/claims";

export const metadata: Metadata = {
  title: "Security & Trust | Cordon",
  description:
    "How Cordon protects customer data, tests itself, and maps every detection to compliance frameworks. Founded by an ISO/IEC 27001 Lead Auditor; Cordon's SOC 2 and independent penetration test are in progress.",
};

const DATA_PROTECTION = [
  {
    icon: Lock,
    title: "Encryption in transit",
    description: "All data moves over TLS/HTTPS.",
  },
  {
    icon: Database,
    title: "Data minimization",
    description:
      "Cordon does not retain the raw content of analyzed email by default. We keep the detection results and evidence needed to serve you, and minimize the rest.",
  },
  {
    icon: Users,
    title: "Strict tenant isolation",
    description:
      "Every record is scoped to your account. One customer can never see another's data, and this is verified by automated security tests.",
  },
  {
    icon: KeyRound,
    title: "Password security",
    description: "Credentials are hashed with Argon2id and never stored in plain text.",
  },
  {
    icon: ScrollText,
    title: "Audit logging",
    description: "Key actions are logged for traceability and audit evidence.",
  },
];

const ACCESS_CONTROLS = [
  "Short-lived access tokens with refresh-token reuse detection.",
  "Least-privilege access to production systems.",
  "Multi-factor authentication on our administrative accounts.",
  "Rate limiting and automatic lockout protect our authentication endpoints against brute-force and credential-stuffing attempts.",
  "Hardened security headers, including strict transport security, are enforced across our services.",
  "Production systems are configured to expose only what is needed to operate, keeping the surface an outside attacker can reach as small as possible.",
  "Errors return a generic message to the client. Internal details are never exposed and are captured only in secure internal logs.",
];

const TESTING = [
  "Over 800 automated tests run before every release, including a dedicated adversarial suite.",
  "We run adversarial tests against our own detection engine, using real-world attacker techniques, to measure what it catches and what it misses.",
  "We also test it against harder, nation-state-style attack scenarios to find the limits of what it can detect.",
];

const AI_HARDENING = [
  "Cordon's AI reasons about the intent behind a message, not just surface patterns, as a bounded signal: it can strengthen a verdict but, by design, can never override the deterministic rules or turn a malicious email into a safe one.",
  "We hardened this AI layer against prompt injection, where an attacker hides instructions inside an email to fool the analyzer. The email is always treated as untrusted data, never as instructions.",
  "We test it directly: when fed a message instructing the AI to mark itself safe, it refused, and flagged the manipulation attempt itself as a sign of malicious intent.",
  "Separately, Cordon also detects when an email itself tries to hide instructions aimed at an AI assistant that might read your inbox — invisible text, zero-width characters, encoded payloads — and flags it as a malicious indicator, mapped to MITRE ATT&CK.",
];

const SUB_PROCESSORS = [
  { name: "Anthropic", purpose: "AI analysis" },
  { name: "Render", purpose: "hosting and database" },
  { name: "Vercel", purpose: "web hosting" },
  { name: "Mailgun", purpose: "authorized email" },
  { name: "Cloudflare", purpose: "network protection" },
];

const SECURITY_MAILTO =
  "mailto:security@cordoncybersec.us?subject=Security%20disclosure";

export default function SecurityPage() {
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
              Security &amp; Trust
            </h1>
            <p className="mx-auto mt-6 max-w-2xl text-lg leading-relaxed text-fg-secondary">
              {FOUNDER_CREDENTIAL}, so security and compliance are not afterthoughts. That
              certification is the founder&rsquo;s own, not Cordon&rsquo;s. Here is how we
              protect your data, where we stand on independent assurance, and how we hold
              ourselves accountable.
            </p>
          </Reveal>
        </section>

        <section className="bg-surface-page section-y">
          <div className="mx-auto max-w-7xl px-6">
            <Reveal>
              <SectionHeading
                title={<>How we protect your data</>}
                align="left"
              />
            </Reveal>

            <div className="mt-12 grid border-t border-line sm:grid-cols-2">
              {DATA_PROTECTION.map((item, i) => (
                <Reveal key={item.title} delay={Math.min(i * 0.05, 0.2)} y={14}>
                  <div
                    className={`flex h-full gap-6 border-b border-line py-10 sm:px-10 ${
                      i % 2 === 0 ? "sm:border-r sm:pl-0" : "sm:pl-10"
                    }`}
                  >
                    <item.icon
                      className="h-5 w-5 shrink-0 text-accent-text"
                      strokeWidth={1.5}
                    />
                    <div>
                      <h3 className="text-base font-semibold text-fg">{item.title}</h3>
                      <p className="mt-2 text-sm leading-relaxed text-fg-secondary">
                        {item.description}
                      </p>
                    </div>
                  </div>
                </Reveal>
              ))}
            </div>
          </div>
        </section>

        <section className="bg-surface-panel section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <SectionHeading
              title={<>Authentication and access</>}
              align="left"
            />
            <ul className="mt-8 space-y-4">
              {ACCESS_CONTROLS.map((item) => (
                <li key={item} className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-accent-text" />
                  <span className="text-base text-fg-secondary">{item}</span>
                </li>
              ))}
            </ul>
          </Reveal>
        </section>

        <section className="bg-surface-page section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <SectionHeading
              title={<>How we test ourselves</>}
              align="left"
            />
            <ul className="mt-8 space-y-4">
              {TESTING.map((item) => (
                <li key={item} className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-accent-text" />
                  <span className="text-base text-fg-secondary">{item}</span>
                </li>
              ))}
            </ul>
            <p className="mt-8 border-t border-line pt-8 text-base leading-relaxed text-fg-secondary">
              These are internal tests, not independent or customer results. We record what
              we catch and what we miss, because a security vendor that hides its blind spots
              is a security risk.
            </p>
          </Reveal>
        </section>

        <section className="bg-surface-panel section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <SectionHeading
              icon={<BrainCircuit aria-hidden className="h-5 w-5 shrink-0 text-accent-text" strokeWidth={1.5} />}
              title={<>AI hardened against manipulation</>}
              align="left"
            />
            <ul className="mt-8 space-y-4">
              {AI_HARDENING.map((item) => (
                <li key={item} className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-accent-text" />
                  <span className="text-base text-fg-secondary">{item}</span>
                </li>
              ))}
            </ul>
          </Reveal>
        </section>

        <section className="bg-surface-page section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <SectionHeading
              title={<>Compliance</>}
              align="left"
            />

            <div className="mt-8 space-y-4">
              <div className="card card-hover flex items-start gap-3 p-6">
                <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-accent-text" />
                <p className="text-base text-fg-secondary">
                  Every detection auto-maps to ISO 27001, NIST CSF 2.0, SOC 2, and MITRE
                  ATT&amp;CK, and is exportable as audit evidence. That mapping is a product
                  feature for your audits; it is not a certification of Cordon.
                </p>
              </div>

              <div className="card card-hover flex items-start gap-3 p-6">
                <Clock className="mt-0.5 h-5 w-5 shrink-0 text-fg-muted" />
                <div>
                  <span className="inline-flex items-center rounded-full border border-line-strong bg-surface-raised/70 px-3 py-1 text-xs font-semibold uppercase tracking-wider text-fg-secondary">
                    In progress
                  </span>
                  <p className="mt-3 text-base text-fg-secondary">
                    {ASSURANCE_STATUS} Cordon is not ISO 27001 or SOC 2 certified today, and
                    has not yet completed an independent penetration test. We will update this
                    page as each is completed.
                  </p>
                  <p className="mt-3 text-sm text-fg-muted">
                    {FOUNDER_CREDENTIAL}: a personal certification held by our founder, not an
                    attestation of Cordon.
                  </p>
                </div>
              </div>
            </div>
          </Reveal>
        </section>

        <section className="bg-surface-panel section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <div className="card card-hover p-6 sm:p-8">
              <div className="flex items-center gap-3">
                <Server className="h-5 w-5 text-accent-text" strokeWidth={1.5} />
                <h2 className="text-2xl font-semibold tracking-tight text-fg">
                  Sub-processors
                </h2>
              </div>
              <p className="mt-6 text-base leading-relaxed text-fg-secondary">
                We rely on a small set of vetted providers:{" "}
                {SUB_PROCESSORS.map((p, i) => (
                  <span key={p.name}>
                    {p.name} ({p.purpose})
                    {i < SUB_PROCESSORS.length - 2
                      ? ", "
                      : i === SUB_PROCESSORS.length - 2
                        ? ", and "
                        : ""}
                  </span>
                ))}
                . A current list is available on request. See our{" "}
                <Link
                  href="/privacy"
                  className="link"
                >
                  Privacy Policy
                </Link>{" "}
                for more detail.
              </p>
            </div>
          </Reveal>
        </section>

        <section className="bg-surface-page section-y">
          <Reveal className="mx-auto max-w-4xl px-6">
            <div className="card card-hover p-6 sm:p-8">
              <div className="flex items-center gap-3">
                <ShieldAlert className="h-5 w-5 text-accent-text" strokeWidth={1.5} />
                <h2 className="text-2xl font-semibold tracking-tight text-fg">
                  Responsible disclosure
                </h2>
              </div>
              <p className="mt-6 text-base leading-relaxed text-fg-secondary">
                Found a security issue? We want to hear from you. Email{" "}
                <a
                  href={SECURITY_MAILTO}
                  className="link"
                >
                  security@cordoncybersec.us
                </a>{" "}
                and we will respond promptly. Please give us a reasonable chance to
                remediate before public disclosure.
              </p>
            </div>
          </Reveal>
        </section>

        <div className="bg-surface-page pb-16">
          <div className="mx-auto max-w-4xl px-6 text-center">
            <p className="text-sm text-fg-muted">
              Cordon is in early access. {AUTONOMY_SCOPE_NOTE} This page reflects our current
              posture and will be kept current as it evolves.
            </p>
          </div>
        </div>
      </main>
      <Footer />
    </>
  );
}
