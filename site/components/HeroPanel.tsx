"use client";

import { motion, type Variants } from "framer-motion";
import { RotateCcw } from "lucide-react";
import { PLAYGROUND_SAMPLES } from "@/lib/playgroundData";

// The hero's product card is not a mockup: sender, score, verdict, indicators, link and
// framework controls are read straight off the real PayPal credential-phishing sample in
// lib/playgroundData.ts (captured from an actual Cordon analyzer response — see that file's
// docstring). Only the three highest-scoring of its real indicators are shown.
const sample = PLAYGROUND_SAMPLES.find((s) => s.key === "phishing")!;
const topIndicators = [...sample.indicators].sort((a, b) => b.score - a.score).slice(0, 3);

// Never a live attacker link, same rule as the product: scheme and dots defanged.
const rawLink = sample.email.body.match(/https?:\/\/\S+/)?.[0] ?? "";
const defangedLink = rawLink.replace(/^http/, "hxxp").replace(/\./g, "[.]");

const FRAMEWORK_SHORT: Record<string, string> = {
  mitre_attack: "MITRE ATT&CK",
  nist_csf: "NIST",
  iso_27001: "ISO",
  soc2: "SOC 2",
};

const container: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.08, delayChildren: 0.35 } },
};

const row: Variants = {
  hidden: { opacity: 0, y: 10 },
  visible: { opacity: 1, y: 0, transition: { duration: 0.5, ease: [0.16, 1, 0.3, 1] } },
};

const heading = "text-[10.5px] font-semibold uppercase tracking-[0.1em] text-fg-muted";

export default function HeroPanel() {
  return (
    <motion.div
      initial={{ opacity: 0, y: 24 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.8, delay: 0.2, ease: [0.16, 1, 0.3, 1] }}
      className="relative rotate-[1.4deg]"
    >
      <span className="absolute -top-4 right-0 z-10 rounded-full border border-line bg-surface-panel/80 px-3 py-1.5 text-[11px] text-fg-secondary backdrop-blur">
        Live verdict
      </span>

      <motion.figure
        initial="hidden"
        animate="visible"
        variants={container}
        aria-label={`Example Cordon verdict: ${sample.verdict}, risk score ${sample.score} of 100`}
        className="rounded-[22px] border border-line bg-gradient-to-b from-surface-card to-surface-card-end p-5 shadow-[0_40px_80px_rgba(0,0,0,0.55),0_0_0_1px_rgba(255,255,255,0.02)] sm:p-6"
      >
        {/* Sender + score */}
        <motion.div
          variants={row}
          className="flex items-center justify-between gap-4 border-b border-line pb-4"
        >
          <div className="flex min-w-0 items-center gap-3">
            <span
              aria-hidden
              className="grid h-10 w-10 shrink-0 place-items-center rounded-[11px] border border-danger/50 bg-danger/15 font-display font-bold text-danger"
            >
              {sample.email.fromDisplay[0]}
            </span>
            <div className="min-w-0">
              <p className="text-sm font-semibold text-fg">{sample.email.fromDisplay}</p>
              <p className="truncate text-xs text-fg-muted">{sample.email.fromAddress}</p>
            </div>
          </div>
          <div className="shrink-0 text-right">
            <p className="font-display text-[1.75rem] leading-none font-bold text-danger">
              {sample.score}
            </p>
            <p className="mt-1 text-[11px] tracking-[0.05em] text-danger uppercase">/ 100</p>
          </div>
        </motion.div>

        {/* Verdict */}
        <motion.div variants={row} className="mt-4 flex flex-wrap items-center gap-2.5">
          <span className="rounded-[7px] border border-danger/35 bg-danger/12 px-2.5 py-1 text-xs font-bold tracking-[0.05em] text-danger">
            MALICIOUS
          </span>
          <span className="text-[12.5px] text-fg-secondary">{sample.label.toLowerCase()}</span>
        </motion.div>

        {/* Top indicators */}
        <motion.div variants={row} className="mt-5">
          <p className={heading}>Top indicators</p>
          <ul className="mt-2.5 space-y-2">
            {topIndicators.map((ind) => (
              <li key={ind.id} className="flex items-center gap-2.5 text-[13px] text-[#d3d9ec]">
                <span aria-hidden className="h-[7px] w-[7px] shrink-0 rounded-full bg-danger" />
                {ind.title}
              </li>
            ))}
          </ul>
        </motion.div>

        {/* Defanged link */}
        {defangedLink && (
          <motion.div variants={row} className="mt-5">
            <p className={heading}>Link (defanged)</p>
            <p className="mt-2 rounded-[9px] border border-line bg-white/[0.03] px-3 py-2.5 font-mono text-[12px] break-all text-fg-secondary">
              {defangedLink}
            </p>
          </motion.div>
        )}

        {/* Framework mapping */}
        <motion.div variants={row} className="mt-5">
          <p className={heading}>Framework mapping</p>
          <ul className="mt-2.5 flex flex-wrap gap-1.5">
            {sample.frameworks.map((fw) => (
              <li
                key={fw.key}
                title={fw.controls[0]?.name}
                className="rounded-full border border-line bg-white/[0.02] px-2.5 py-1 text-[11.5px] text-[#aeb6d4]"
              >
                {FRAMEWORK_SHORT[fw.key] ?? fw.label}
                {fw.controls[0] && ` ${fw.controls[0].id}`}
              </li>
            ))}
          </ul>
        </motion.div>

        {/* Action */}
        <motion.p
          variants={row}
          className="mt-5 flex items-center justify-center gap-2 rounded-[11px] border border-accent/40 bg-accent/12 px-3 py-3 text-[13.5px] font-semibold text-[#c7cdf6]"
        >
          <RotateCcw aria-hidden className="h-3.5 w-3.5" />
          Quarantined · one tap to undo
        </motion.p>
      </motion.figure>
    </motion.div>
  );
}
