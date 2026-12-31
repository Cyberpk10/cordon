import { BadgeCheck } from "lucide-react";
import Reveal from "@/components/motion/Reveal";
import SectionHeading from "@/components/ui/SectionHeading";
import { ASSURANCE_STATUS } from "@/lib/claims";

const SKILL_GROUPS = [
  {
    category: "Auditing & Assurance",
    skills: [
      "ISO 27001 Auditing",
      "Audit Planning",
      "Audit Management",
      "Audit Reporting",
      "Audit Follow-up",
      "Internal Audit",
      "Evidence Collection",
      "Nonconformity Assessment",
      "Corrective Action Management",
    ],
  },
  {
    category: "ISMS & Governance",
    skills: [
      "ISMS Implementation",
      "Information Security Governance",
      "Information Security Management",
      "Statement of Applicability",
      "Control Selection & Justification",
      "Annex A Controls",
      "Governance",
    ],
  },
  {
    category: "Risk Management",
    skills: [
      "Cybersecurity Risk Management",
      "Risk Analysis",
      "Risk Assessment",
      "Gap Analysis",
    ],
  },
  {
    category: "Compliance & Standards",
    skills: [
      "GRC Fundamentals",
      "Compliance Evaluation",
      "Continual Improvement",
      "Information Privacy",
      "Information Security",
      "Confidentiality",
    ],
  },
];

export default function AboutFounder() {
  return (
    <section id="about-founder" className="bg-surface-page section-y">
      <div className="mx-auto grid max-w-7xl items-start gap-16 px-6 lg:grid-cols-2">
        <Reveal>
          <SectionHeading
            title={<>About the Founder</>}
            align="left"
          />

          <div className="mt-8">
            <p className="text-xl font-semibold text-fg">
              Paa Ekow Ansah (Pk)
            </p>
            <p className="mt-1 text-sm font-normal text-accent-text">
              Founder, Cordon Cybersecurity AI Tool
            </p>
          </div>

          <div className="mt-6 space-y-4 text-base leading-relaxed text-fg-secondary">
            <p>
              Cordon was built by someone who came at the problem from the
              compliance side first.
            </p>
            <p>
              Paa Ekow Ansah is a Governance, Risk, and Compliance (GRC)
              professional and certified ISO/IEC 27001 Lead Auditor. His path
              into cybersecurity began in cloud engineering, where he
              developed a real appreciation for how technical systems are
              built. But his strength turned out to be the discipline that
              sits above the technology: risk analysis, governance, and
              security assurance at the organizational level. That
              realization led him to pivot deliberately into GRC, completing
              an intensive GRC program with GRC Mastery and earning the
              ISO/IEC 27001 Lead Auditor certification.
            </p>
            <p>
              The idea for Cordon came directly from that auditor&rsquo;s
              lens. Trained to plan and conduct ISMS audits, assessing Annex
              A controls, evaluating evidence, and mapping risk treatment to
              real requirements, he kept hitting the same gap. Security
              tools are good at catching threats, but the evidence auditors
              actually need lives in a completely separate world. An
              organization could pass its audit and still be one convincing
              phishing email away from a breach. And when that email landed,
              proving what happened and which controls applied meant
              assembling evidence by hand.
            </p>
            <p>
              Cordon was built to close that gap. It analyzes email the way
              a seasoned analyst would, then does the part most tools skip.
              It maps every detection to the frameworks organizations are
              measured against (ISO 27001, NIST CSF, SOC 2, and MITRE
              ATT&CK) and turns it into audit-ready evidence automatically.
              Detection that speaks the language of compliance. Put simply:
              it catches phishing like a top analyst, and reports it like an
              auditor.
            </p>
          </div>

          <div className="mt-8 inline-flex items-center gap-2 rounded-full border border-accent/20 bg-accent/10 px-4 py-1.5 text-xs font-semibold uppercase tracking-wider text-accent-text">
            <BadgeCheck aria-hidden className="h-4 w-4" />
            Founder&rsquo;s credential: ISO/IEC 27001 Lead Auditor &middot; GRC Mastery
          </div>
          <p className="mt-4 max-w-xl text-sm leading-relaxed text-fg-muted">
            The Lead Auditor certification is Pk&rsquo;s personal credential, not a
            certification of Cordon. Cordon itself is not ISO 27001 or SOC 2 certified.
            Cordon&rsquo;s status: {ASSURANCE_STATUS}
          </p>
        </Reveal>

        <Reveal
          delay={0.12}
          className="card card-hover p-6 sm:p-8"
        >
          <h3 className="text-xs font-semibold uppercase tracking-wider text-accent-text">
            Expertise
          </h3>
          <div className="mt-6 space-y-6">
            {SKILL_GROUPS.map((group) => (
              <div key={group.category}>
                <p className="text-sm font-semibold text-fg">
                  {group.category}
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {group.skills.map((skill) => (
                    <span
                      key={skill}
                      className="inline-flex items-center rounded-full border border-line bg-white/[0.03] px-3 py-1 text-xs font-normal text-fg"
                    >
                      {skill}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </Reveal>
      </div>
    </section>
  );
}
