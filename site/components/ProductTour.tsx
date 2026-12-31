"use client";

import { useState } from "react";
import { ChevronLeft, ChevronRight, Power, Undo2 } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";
import ScreenshotFrame from "@/components/ScreenshotFrame";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";

function ControlChip({ framework, id }: { framework: string; id: string }) {
  return (
    <span className="rounded-control border border-line bg-surface-raised/70 px-2 py-0.5 text-[11px] font-semibold text-fg-secondary">
      {framework}: {id}
    </span>
  );
}

function StepFindingsToControls() {
  const findings = [
    {
      title: "Lookalike domain",
      controls: [
        { framework: "MITRE", id: "T1566" },
        { framework: "NIST", id: "ID.RA-05" },
      ],
    },
    {
      title: "Urgency language",
      controls: [{ framework: "NIST", id: "PR.AT-01" }],
    },
    {
      title: "Credential-harvesting link",
      controls: [
        { framework: "ISO", id: "A.8.23" },
        { framework: "SOC2", id: "CC6.6" },
      ],
    },
    {
      title: "DKIM authentication fail",
      controls: [
        { framework: "MITRE", id: "T1656" },
        { framework: "ISO", id: "A.5.14" },
      ],
    },
  ];

  return (
    <div className="card p-6">
      <h4 className="text-sm font-semibold text-fg">
        Findings mapped to controls
      </h4>
      <ul className="mt-4 space-y-3">
        {findings.map((f) => (
          <li
            key={f.title}
            className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-line/60 bg-surface-raised/50 p-3"
          >
            <span className="text-sm font-normal text-fg-secondary">
              {f.title}
            </span>
            <div className="flex flex-wrap gap-1.5">
              {f.controls.map((c) => (
                <ControlChip key={c.id} framework={c.framework} id={c.id} />
              ))}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

function StepAuditMode() {
  const frameworks = [
    { name: "MITRE ATT&CK", coverage: 92 },
    { name: "NIST CSF 2.0", coverage: 88 },
    { name: "ISO 27001", coverage: 85 },
    { name: "SOC 2", coverage: 90 },
  ];

  return (
    <div className="card p-6">
      <h4 className="text-sm font-semibold text-fg">
        Audit Mode: framework coverage
      </h4>
      <div className="mt-4 space-y-4">
        {frameworks.map((fw) => (
          <div key={fw.name}>
            <div className="flex justify-between text-xs font-normal text-fg-secondary">
              <span>{fw.name}</span>
              <span>{fw.coverage}%</span>
            </div>
            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-surface-raised">
              <div
                className="h-full rounded-full bg-accent"
                style={{ width: `${fw.coverage}%` }}
              />
            </div>
          </div>
        ))}
      </div>
      {/* Illustration of the app's control, not a working button here. */}
      <div className="mt-6 w-full rounded-control bg-accent-fill px-4 py-2.5 text-center text-sm font-semibold text-white">
        Generate SOC 2 evidence pack →
      </div>
    </div>
  );
}

function StepAutonomy() {
  const levels = ["L0", "L1", "L2", "L3"];
  const activeLevel = "L2";
  const rows = [
    {
      action: "Quarantine email",
      status: "Executed",
      statusClass: "text-success",
      undo: true,
    },
    {
      action: "Flag account for review",
      status: "Executed",
      statusClass: "text-success",
      undo: true,
    },
    {
      action: "Disable session",
      status: "Pending approval",
      statusClass: "text-warning",
      undo: false,
    },
  ];

  return (
    <div className="card p-6">
      <div className="flex items-center justify-between">
        <h4 className="text-sm font-semibold text-fg">
          Autonomous response
        </h4>
        {/* Illustration of the app's control, not a working button here. */}
        <span className="inline-flex items-center gap-1.5 rounded-control bg-danger/10 px-3 py-1.5 text-xs font-semibold text-danger">
          <Power aria-hidden className="h-3.5 w-3.5" />
          Kill switch
        </span>
      </div>

      <div className="mt-4 grid grid-cols-4 gap-2">
        {levels.map((level) => (
          <div
            key={level}
            className={`rounded-control border py-2 text-center text-xs font-semibold ${
              level === activeLevel
                ? "border-accent bg-accent/10 text-accent-text"
                : "border-line text-fg-muted"
            }`}
          >
            {level}
          </div>
        ))}
      </div>

      <div className="mt-5 overflow-hidden rounded-control border border-line">
        <table className="w-full text-left text-xs">
          <thead className="bg-surface-raised/50 text-fg-secondary">
            <tr>
              <th className="px-3 py-2 font-normal">Action</th>
              <th className="px-3 py-2 font-normal">Status</th>
              <th className="px-3 py-2 font-normal" />
            </tr>
          </thead>
          <tbody className="divide-y divide-line/60">
            {rows.map((row) => (
              <tr key={row.action}>
                <td className="px-3 py-2.5 text-fg-secondary">{row.action}</td>
                <td className={`px-3 py-2.5 font-semibold ${row.statusClass}`}>
                  {row.status}
                </td>
                <td className="px-3 py-2.5 text-right">
                  {row.undo && (
                    <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-fg-muted">
                      <Undo2 className="h-3 w-3" />
                      Undo
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const STEPS = [
  {
    title: "Email analysis",
    description:
      "Every message gets a deterministic verdict and a 0–100 risk score, with the sender-authentication results and indicators that drove it.",
  },
  {
    title: "Findings → controls",
    description:
      "Each indicator is automatically mapped to the frameworks your auditors already care about.",
  },
  {
    title: "Board dashboard",
    description:
      "Executives get a live view of volume, risk, and response time. No spreadsheets required.",
  },
  {
    title: "Audit Mode",
    description:
      "One click turns months of detections into a framework-organized evidence pack.",
  },
  {
    title: "Autonomous response",
    description:
      "Graduated autonomy quarantines confirmed threats in connected Gmail (early access), with a hard kill switch always in reach.",
  },
];

export default function ProductTour({
  hasAnalyzeMalicious,
  hasDashboard,
}: {
  hasAnalyzeMalicious: boolean;
  hasDashboard: boolean;
}) {
  const [step, setStep] = useState(0);

  return (
    <section id="product-tour" className="bg-surface-panel section-y">
      <div className="mx-auto max-w-6xl px-6">
        <Reveal className="mx-auto max-w-2xl text-center">
          <SectionHeading
            title={<>See Cordon in five steps</>}
            lede={<>From a landed phish to an audit-ready evidence pack: walk through the whole lifecycle.</>}
          />
        </Reveal>

        <Reveal delay={0.1} className="mt-12 grid items-center gap-10 lg:grid-cols-2">
          <div>
            {/* Announces the new step when Back/Next/a dot changes it. */}
            <div aria-live="polite" aria-atomic="true">
              <span className="text-xs font-semibold uppercase tracking-wider text-accent-text">
                Step {step + 1} of {STEPS.length}
              </span>
              <h3 className="mt-2 text-2xl font-semibold text-fg">
                {STEPS[step].title}
              </h3>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-fg-secondary">
              {STEPS[step].description}
            </p>

            <div className="mt-8 flex items-center gap-4">
              <button
                type="button"
                onClick={() => setStep((s) => Math.max(0, s - 1))}
                // aria-disabled, not disabled: a disabled button drops keyboard focus to
                // <body> the moment it is reached; the handler already clamps.
                aria-disabled={step === 0}
                className="btn btn-secondary btn-md"
              >
                <ChevronLeft aria-hidden className="h-4 w-4" />
                Back
              </button>
              <button
                type="button"
                onClick={() =>
                  setStep((s) => Math.min(STEPS.length - 1, s + 1))
                }
                aria-disabled={step === STEPS.length - 1}
                className="btn btn-primary btn-md"
              >
                Next
                <ChevronRight aria-hidden className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 flex">
              {STEPS.map((s, i) => (
                // 24px hit target (WCAG 2.2 target size) around the 6px visual dot.
                <button
                  key={s.title}
                  type="button"
                  aria-label={`Go to step ${i + 1}: ${s.title}`}
                  aria-current={i === step ? "step" : undefined}
                  onClick={() => setStep(i)}
                  className="group flex h-6 min-w-6 items-center justify-center rounded-full px-1"
                >
                  <span
                    aria-hidden
                    className={`block h-1.5 rounded-full transition-[width,background-color] duration-150 ${
                      i === step
                        ? "w-8 bg-accent"
                        : "w-1.5 bg-line-strong group-hover:bg-fg-muted"
                    }`}
                  />
                </button>
              ))}
            </div>
          </div>

          <AnimatePresence mode="wait">
            <motion.div
              key={step}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -12 }}
              transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
            >
              {step === 0 && (
                <ScreenshotFrame
                  src={hasAnalyzeMalicious ? "/screenshots/analyze-malicious.png" : null}
                  alt="Cordon's analysis verdict for a malicious phishing email"
                  filename="analyze-malicious.png"
                  aspectClass="aspect-[4/3]"
                />
              )}
              {step === 1 && <StepFindingsToControls />}
              {step === 2 && (
                <ScreenshotFrame
                  src={hasDashboard ? "/screenshots/dashboard.png" : null}
                  alt="Cordon's board dashboard"
                  filename="dashboard.png"
                  aspectClass="aspect-[4/3]"
                />
              )}
              {step === 3 && <StepAuditMode />}
              {step === 4 && <StepAutonomy />}
            </motion.div>
          </AnimatePresence>
        </Reveal>
      </div>
    </section>
  );
}
