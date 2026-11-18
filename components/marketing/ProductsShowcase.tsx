"use client";

import Link from "next/link";
import {
  ArrowUpRight,
  BadgeCheck,
  Boxes,
  Bug,
  FileText,
  KeyRound,
  Route,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { MagicBento, type BentoCard } from "@/components/marketing/MagicBento";
import { SectionHead } from "@/components/ui/SectionHead";

/**
 * Products showcase.
 *
 * Copy and status are tied to what the repository actually contains: engines
 * that run (Semgrep, Gitleaks, Trivy, native checks), engines that are wired but
 * not yet a shipped product (OSV, Syft, GitHub import), and capabilities that
 * are still in development (AI explanation, AutoFix, reports). Nothing here
 * claims a certification, a customer or a scan statistic.
 */
const CARDS: BentoCard[] = [
  {
    id: "appsec",
    eyebrow: "01 · Static analysis",
    title: "Application Security",
    description:
      "Semgrep rules plus built-in pattern checks review the code you actually ship — injection paths, unsafe queries and missing access checks, each tied to a file and line.",
    icon: ShieldCheck,
    href: "/platform#code-security",
    status: "In current MVP",
    statusTone: "live",
    wide: true,
  },
  {
    id: "repo",
    eyebrow: "02 · Source intake",
    title: "Repository Security",
    description:
      "A GitHub App import pins one commit, stores the archive and scans it in the worker, so a report always describes an exact revision.",
    icon: Boxes,
    href: "/integrations",
    status: "In development",
    statusTone: "dev",
  },
  {
    id: "deps",
    eyebrow: "03 · Supply chain",
    title: "Dependency Intelligence",
    description:
      "OSV-Scanner maps lockfiles to known advisories, while Syft records a bill of materials of what the build actually pulled in.",
    icon: Bug,
    href: "/platform#dependencies",
    status: "In development",
    statusTone: "dev",
  },
  {
    id: "secrets",
    eyebrow: "04 · Credentials",
    title: "Secret Detection",
    description:
      "Three independent passes — built-in patterns, Gitleaks and Trivy — find keys before they reach a client bundle, and every value is redacted in the stored evidence.",
    icon: KeyRound,
    href: "/platform#secrets",
    status: "In current MVP",
    statusTone: "live",
    wide: true,
  },
  {
    id: "ai",
    eyebrow: "05 · Explanations",
    title: "AI Security Intelligence",
    description:
      "Model-drafted impact and context, generated from redacted evidence. Output is labelled a hypothesis until a human or a re-test confirms it.",
    icon: Sparkles,
    href: "/platform#explanations",
    status: "In development",
    statusTone: "dev",
  },
  {
    id: "omniroute",
    eyebrow: "06 · Model routing",
    title: "OmniRoute Orchestration",
    description:
      "A provider registry, capability-based task routing, bounded retries and per-call usage. Keys stay server-side; no provider is mandatory.",
    icon: Route,
    status: "In development",
    statusTone: "dev",
  },
  {
    id: "autofix",
    eyebrow: "07 · Remediation",
    title: "AutoFix & Remediation",
    description:
      "Patch proposals written against your framework's conventions. You review the diff and apply it — nothing is committed or deployed for you.",
    icon: BadgeCheck,
    href: "/platform#remediation",
    status: "In development",
    statusTone: "dev",
  },
  {
    id: "evidence",
    eyebrow: "08 · Proof",
    title: "Evidence & Reports",
    description:
      "Findings keep their scanner, version, rule and location. Reports are rendered from that stored evidence rather than from a summary score.",
    icon: FileText,
    href: "/how-it-works",
    status: "In development",
    statusTone: "dev",
  },
];

export function ProductsShowcase() {
  return (
    <section
      aria-labelledby="products-heading"
      className="section hair-t relative isolate overflow-hidden"
    >
      <div aria-hidden="true" className="glass-ambient" />

      <div className="shell relative">
        <SectionHead
          index="03"
          eyebrow="Products"
          title={
            <span id="products-heading">The engine, surface by surface.</span>
          }
          description="Eight capability areas, each built on a specific engine that runs today or is visibly in development. Where a module is not finished, the card says so."
          aside={
            <Link
              href="/platform"
              className="mono inline-flex items-center gap-2 text-lavender transition-colors hover:text-fog"
            >
              Explore the platform
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          }
        />

        <div className="mt-12 lg:mt-16">
          <MagicBento cards={CARDS} />
        </div>

        <p className="mono-sm mt-5 max-w-[52rem] text-ash">
          Status labels are literal: “In current MVP” means the engine runs in
          this repository, “In development” means the code exists but the product
          surface is incomplete. Nothing on this page is a coverage guarantee.
        </p>
      </div>
    </section>
  );
}
