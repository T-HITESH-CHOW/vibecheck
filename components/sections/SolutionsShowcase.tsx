import Link from "next/link";
import { ArrowUpRight, Code2, ShieldCheck, Sparkles } from "lucide-react";

import { SectionHead } from "@/components/ui/SectionHead";

/**
 * Solutions — the only other glass surface on the marketing site.
 * Each entry points at a page in this repository; none is invented.
 */
const SOLUTIONS = [
  {
    id: "application",
    icon: ShieldCheck,
    label: "Application Security",
    headline: "Review what the model wrote.",
    body: "Static analysis, secret detection and configuration checks over an exact source revision, with the file and line attached to every finding.",
    points: ["Semgrep rule review", "Built-in pattern checks", "IaC and container policy"],
    href: "/platform#code-security",
    cta: "Application security modules",
  },
  {
    id: "ai",
    icon: Sparkles,
    label: "AI Security",
    headline: "Explanations you can audit.",
    body: "Model output is used to explain evidence, never to invent it. Every draft explanation ships with the findings it cites and a confidence label of its own.",
    points: ["Evidence-grounded explanations", "Separate AI confidence", "Provider-agnostic routing"],
    href: "/platform#explanations",
    cta: "How explanations work",
  },
  {
    id: "developer",
    icon: Code2,
    label: "Developer Security",
    headline: "Fix it where it was written.",
    body: "Findings are structured for the editor and the API: stable fingerprints, deterministic evidence and remediation guidance written for your framework.",
    points: ["Structured finding format", "API and webhook surface", "Human-reviewed patches"],
    href: "/developers",
    cta: "Developer surface",
  },
];

export function SolutionsShowcase() {
  return (
    <section
      aria-labelledby="solutions-heading"
      className="section hair-t relative isolate overflow-hidden bg-abyss"
    >
      <div aria-hidden="true" className="glass-ambient opacity-40" />

      <div className="shell relative">
        <SectionHead
          index="04"
          eyebrow="Solutions"
          title={<span id="solutions-heading">Where the review actually lands.</span>}
          description="Three audiences, one evidence trail. Choose the surface that matches how your team ships, then read the module pages for what runs today."
        />

        <div className="mt-12 grid gap-4 lg:mt-16 lg:grid-cols-3">
          {SOLUTIONS.map((solution) => {
            const Icon = solution.icon;
            return (
              <article
                key={solution.id}
                className="glass-panel flex flex-col rounded-[20px] p-6 sm:p-7"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-lavender/20 bg-[rgba(112,43,255,0.14)] text-lavender">
                    <Icon className="h-5 w-5" aria-hidden="true" />
                  </span>
                  <span className="mono-sm text-ash">{solution.label}</span>
                </div>

                <h3 className="display-sub mt-6 text-fog">{solution.headline}</h3>
                <p className="body-copy mt-3 text-[13px]">{solution.body}</p>

                <ul className="mt-5 space-y-2">
                  {solution.points.map((point) => (
                    <li key={point} className="flex items-start gap-2 text-[12px] text-muted">
                      <span
                        aria-hidden="true"
                        className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-violet-bright"
                      />
                      {point}
                    </li>
                  ))}
                </ul>

                <Link
                  href={solution.href}
                  className="mono mt-auto inline-flex items-center gap-2 pt-6 text-[11px] text-lavender transition-colors hover:text-fog"
                >
                  {solution.cta}
                  <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
}
