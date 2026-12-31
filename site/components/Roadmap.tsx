import {
  Activity,
  Bot,
  Gauge,
  GraduationCap,
  Radar,
  SearchCheck,
} from "lucide-react";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";

// Secondary capabilities: in development and demoable, but not part of the early-access
// offering. Keep anything here out of the hero and the core platform list until it ships.
const ITEMS = [
  {
    icon: SearchCheck,
    title: "Agentic investigations",
    description:
      "When Cordon flags a threat, an investigation agent gathers the sender's history, related activity, and threat-intel matches, then writes a timeline and scope assessment that cites the evidence behind every finding and recommends a response for you to approve.",
  },
  {
    icon: GraduationCap,
    title: "Phishing simulation & training",
    description:
      "Safe, admin-authorized phishing simulations against your own staff on verified domains, per-person human-risk scoring, and micro-training tied to the exact lure someone clicked. No real credential is ever captured.",
  },
  {
    icon: Activity,
    title: "Early warning",
    description:
      "A live threat level per account that rises as early signals line up — a phishing click, an unusual login, a first reach into sensitive files — and raises an “Attack Forming” alert with the full timeline. In our own synthetic testing it fired mid-chain, days before the simulated data theft; that is not a customer result.",
  },
  {
    icon: Radar,
    title: "Intrusion & exfiltration (UEBA)",
    description:
      "Behavioral baselines that catch impossible travel, brute force, mass file access, and data exfiltration, tuned to each user's normal rather than a static rule.",
  },
  {
    icon: Bot,
    title: "Analyst copilot",
    description:
      "Ask plain-English questions of your own cases and events, answered from your data rather than the open internet.",
  },
  {
    icon: Gauge,
    title: "Continuous control monitoring",
    description:
      "Flags when a compliance control stops producing evidence, so an audit gap surfaces when it happens rather than at audit time.",
  },
];

export default function Roadmap() {
  return (
    <section id="roadmap" aria-labelledby="roadmap-title" className="bg-surface-panel section-y">
      <div className="mx-auto max-w-7xl px-6">
        <Reveal className="max-w-3xl">
          <p className="eyebrow">Roadmap · Coming soon</p>
          <div className="mt-4">
            <SectionHeading
              align="left"
              title={<span id="roadmap-title">Beyond the inbox.</span>}
              lede={
                <>
                  Cordon&rsquo;s focus today is the core above: detecting email threats,
                  containing them, and proving it. These capabilities are in development and
                  can be previewed in a demo, but none is part of the early-access offering
                  yet.
                </>
              }
            />
          </div>
        </Reveal>

        <ul className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {ITEMS.map((item, i) => (
            <Reveal
              as="li"
              key={item.title}
              delay={Math.min(i * 0.06, 0.3)}
              y={16}
              className="card flex flex-col p-6 sm:p-7"
            >
              <div className="flex items-center justify-between gap-3">
                <item.icon aria-hidden className="h-5 w-5 text-accent-text" strokeWidth={1.5} />
                <span className="inline-flex items-center rounded-full border border-line-strong bg-surface-raised/70 px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-fg-secondary uppercase">
                  Coming soon
                </span>
              </div>
              <h3 className="mt-5 text-base font-semibold text-fg">{item.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-fg-secondary">{item.description}</p>
            </Reveal>
          ))}
        </ul>
      </div>
    </section>
  );
}
