import Reveal from "@/components/motion/Reveal";

const DEMO_MAILTO =
  "mailto:pk@cordoncybersec.us?subject=Cordon%20design-partner%20demo";

export default function FinalCta() {
  return (
    <section id="design-partner" className="relative overflow-hidden bg-surface-page section-y">
      <Reveal
        y={24}
        className="relative mx-auto max-w-4xl overflow-hidden card px-8 py-16 text-center sm:px-16"
      >
        <div
          className="glow-blob glow-breathe pointer-events-none absolute -bottom-24 left-1/2 h-72 w-72 -translate-x-1/2 bg-accent/25"
          aria-hidden
        />
        <div className="relative">
          <span className="pill">
            <span aria-hidden className="pill-dot" />
            Early access — design partners wanted
          </span>
          <h2 className="mt-6 text-4xl text-fg sm:text-5xl">
            Help shape Cordon: get early access
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-lg text-fg-secondary">
            We&rsquo;re working closely with a small group of security teams to
            refine detection, autonomy, and audit workflows. Join as a design
            partner and shape what ships next.
          </p>
          <a
            href={DEMO_MAILTO}
            className="btn btn-primary btn-lg mt-8"
          >
            Book a 20-minute demo <span aria-hidden>&rarr;</span>
          </a>
        </div>
      </Reveal>
    </section>
  );
}
