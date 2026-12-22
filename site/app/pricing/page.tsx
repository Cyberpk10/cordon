import type { Metadata } from "next";
import { Check } from "lucide-react";
import Link from "next/link";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import Reveal from "@/components/motion/Reveal";
import { EarlyAccessTag } from "@/components/CaseForCordon";
import { DEMO_MAILTO } from "@/components/navLinks";

export const metadata: Metadata = {
  title: "Pricing | Cordon",
  description:
    "Early-access pricing for Cordon: flat monthly plans by mailbox count, billed annually. Design partners join free during early access.",
};

const CONTACT_MAILTO =
  "mailto:paakowansah@icloud.com?subject=Cordon%20Enterprise%20inquiry";

type Feature = { label: string; earlyAccess?: boolean };
type Plan = {
  name: string;
  price: string;
  cadence?: string;
  mailboxes: string;
  features: Feature[];
  lead?: string;
  cta: { label: string; href: string };
  recommended?: boolean;
};

// Anything that depends on the Google security review (CASA) carries the early-access tag:
// it is not generally available yet.
const PLANS: Plan[] = [
  {
    name: "Starter",
    price: "$499",
    cadence: "/ month",
    mailboxes: "Up to 25 mailboxes",
    features: [
      { label: "Phishing & BEC detection" },
      { label: "Email analysis" },
      { label: "Analyst Copilot" },
      { label: "Compliance mapping (MITRE, NIST, ISO, SOC 2)" },
      { label: "Threat alerts" },
    ],
    cta: { label: "Book a demo", href: DEMO_MAILTO },
  },
  {
    name: "Pro",
    price: "$999",
    cadence: "/ month",
    mailboxes: "Up to 100 mailboxes",
    lead: "Everything in Starter, plus:",
    features: [
      { label: "Autonomous quarantine", earlyAccess: true },
      { label: "Campaign clawback", earlyAccess: true },
      { label: "Retro-hunt", earlyAccess: true },
      { label: "Deception & canaries" },
      { label: "Safe-link handling" },
      { label: "One-click audit packs" },
    ],
    cta: { label: "Book a demo", href: DEMO_MAILTO },
    recommended: true,
  },
  {
    name: "Enterprise",
    price: "Custom",
    mailboxes: "100+ mailboxes",
    lead: "Everything in Pro, plus:",
    features: [
      { label: "Domain-wide / admin deployment", earlyAccess: true },
      { label: "SSO" },
      { label: "SLAs" },
      { label: "Dedicated support" },
      { label: "Custom audit workflows" },
    ],
    cta: { label: "Contact us", href: CONTACT_MAILTO },
  },
];

function PlanCard({ plan }: { plan: Plan }) {
  const titleId = `plan-${plan.name.toLowerCase()}`;
  return (
    <article
      aria-labelledby={titleId}
      className={`card relative flex h-full flex-col p-7 sm:p-8 ${
        plan.recommended
          ? "border-accent/60 shadow-[0_0_0_1px_rgb(90_108_240_/_0.35),0_30px_60px_-30px_rgb(90_108_240_/_0.55)] lg:-my-4 lg:py-12"
          : ""
      }`}
    >
      <div className="flex items-center justify-between gap-3">
        <h2 id={titleId} className="text-xl text-fg">
          {plan.name}
        </h2>
        {plan.recommended && (
          <span className="pill py-1">
            <span aria-hidden className="pill-dot" />
            Recommended
          </span>
        )}
      </div>

      <p className="mt-6 flex items-baseline gap-2">
        <span className="font-display text-5xl font-semibold tracking-[-0.02em] text-fg">
          {plan.price}
        </span>
        {plan.cadence && <span className="text-sm text-fg-secondary">{plan.cadence}</span>}
      </p>
      <p className="mt-2 text-sm font-medium text-accent-text">{plan.mailboxes}</p>

      <div aria-hidden className="my-7 h-px bg-line" />

      {plan.lead && <p className="mb-4 text-sm font-semibold text-fg">{plan.lead}</p>}
      <ul className="flex-1 space-y-3">
        {plan.features.map((f) => (
          <li key={f.label} className="flex items-start gap-3 text-sm text-fg-secondary">
            <Check aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-accent-text" />
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              {f.label}
              {f.earlyAccess && <EarlyAccessTag />}
            </span>
          </li>
        ))}
      </ul>

      <a
        href={plan.cta.href}
        className={`btn btn-lg mt-9 w-full ${plan.recommended ? "btn-primary" : "btn-ghost"}`}
      >
        {plan.cta.label}
        <span className="sr-only"> for the {plan.name} plan</span>
        <span aria-hidden>&rarr;</span>
      </a>
    </article>
  );
}

export default function PricingPage() {
  return (
    <>
      <Nav />
      <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
        <section className="relative overflow-hidden bg-surface-page">
          <div aria-hidden className="bg-grid pointer-events-none absolute inset-0" />
          <div
            className="glow-blob glow-breathe pointer-events-none absolute -top-32 left-1/2 h-96 w-96 -translate-x-1/2 bg-accent/15"
            aria-hidden
          />
          <Reveal className="relative mx-auto max-w-3xl px-6 pt-24 pb-12 text-center">
            <span className="pill">
              <span aria-hidden className="pill-dot" />
              Early access
            </span>
            <h1 className="mt-6 text-5xl text-fg sm:text-6xl">
              Simple, flat <span className="display-italic">pricing.</span>
            </h1>
            <p className="mx-auto mt-6 max-w-xl text-lg leading-relaxed text-fg-secondary">
              One monthly price up to a mailbox cap. No per-seat math.
            </p>
            <p className="mt-6 text-sm text-fg-muted">
              Early-access pricing · USD, billed annually · subject to change.
            </p>
          </Reveal>
        </section>

        <section aria-label="Plans" className="bg-surface-page pt-8 pb-20 sm:pb-28">
          <div className="mx-auto max-w-6xl px-6">
            <ul className="grid items-stretch gap-6 lg:grid-cols-3 lg:gap-5">
              {PLANS.map((plan, i) => (
                <Reveal as="li" key={plan.name} delay={i * 0.08} y={16}>
                  <PlanCard plan={plan} />
                </Reveal>
              ))}
            </ul>

            <Reveal y={12}>
              <div className="relative mx-auto mt-14 max-w-3xl overflow-hidden rounded-card border border-accent/40 bg-accent/10 px-6 py-6 text-center sm:px-10">
                <p className="text-base leading-relaxed text-fg">
                  <span className="font-semibold">Design partners join free</span> during our
                  early-access program — help shape Cordon and lock in early pricing.
                </p>
                <Link href="/#design-partner" className="link mt-3 inline-block text-sm font-semibold">
                  About the design-partner program <span aria-hidden>&rarr;</span>
                </Link>
              </div>
            </Reveal>

            <Reveal y={12}>
              <p className="mx-auto mt-10 max-w-3xl text-center text-sm leading-relaxed text-fg-muted">
                Features tagged early access currently run on connected Gmail through our
                early-access program while our Google security review (CASA) is underway.
                Detection, analysis, deception, and alerting are available now.
              </p>
            </Reveal>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}
