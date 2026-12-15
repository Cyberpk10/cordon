import Link from "next/link";
import HeroPanel from "@/components/HeroPanel";
import Reveal from "@/components/motion/Reveal";
import { DEMO_MAILTO } from "@/components/navLinks";

export default function Hero() {
  return (
    <section className="relative overflow-hidden">
      <div className="bg-grid pointer-events-none absolute inset-0" aria-hidden />

      {/* Soft blue glow low-right behind the product card, a faint indigo one top-left. */}
      <div
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(900px_520px_at_82%_78%,rgba(90,108,240,0.2),transparent_60%),radial-gradient(600px_400px_at_10%_-10%,rgba(124,112,232,0.1),transparent_55%)]"
        aria-hidden
      />

      <div className="relative mx-auto grid max-w-7xl items-center gap-16 px-6 pt-20 pb-24 sm:pt-28 lg:grid-cols-[1.05fr_0.95fr] lg:gap-10 lg:pt-36 lg:pb-36">
        <div className="min-w-0 max-w-2xl lg:max-w-none">
          <Reveal>
            <span className="pill">
              <span aria-hidden className="pill-dot" />
              Early access <span aria-hidden className="text-fg-dim">·</span> AI email security{" "}
              <span aria-hidden className="text-fg-dim">·</span> Live now
            </span>
          </Reveal>

          <Reveal delay={0.08}>
            <h1 className="mt-8 text-5xl text-fg sm:text-6xl lg:text-[3.4rem] xl:text-[4.25rem]">
              <span className="xl:whitespace-nowrap">Autonomous defense,</span>
              <br />
              <em className="display-italic">by design.</em>
            </h1>
          </Reveal>

          <Reveal delay={0.16}>
            <p className="mt-6 max-w-[29rem] text-lg leading-relaxed text-fg-secondary">
              Cordon detects phishing and business-email compromise, then quarantines it on
              its own — every action signed, logged, and reversible. Defensive AI you can
              actually audit.
            </p>
          </Reveal>

          <Reveal
            delay={0.24}
            className="mt-10 flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-4"
          >
            <a href={DEMO_MAILTO} className="btn btn-primary btn-lg">
              Get a demo <span aria-hidden>&rarr;</span>
            </a>
            <Link href="/capabilities" className="btn btn-ghost btn-lg">
              See capabilities
            </Link>
          </Reveal>
        </div>

        <div className="relative mx-auto w-full max-w-[24rem]">
          <HeroPanel />
        </div>
      </div>
    </section>
  );
}
