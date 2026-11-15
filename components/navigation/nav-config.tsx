import type { LucideIcon } from "lucide-react";
import {
  Code2,
  Info,
  LayoutDashboard,
  Mail,
  Plug,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  Terminal,
  Workflow,
} from "lucide-react";

export type NavItem = {
  label: string;
  href: string;
  description: string;
  icon: LucideIcon;
};

export type NavMenu = {
  id: string;
  label: string;
  items: NavItem[];
};

export type NavLink = {
  label: string;
  href: string;
};

/**
 * Every destination here is a page that exists in this repository. Nothing is
 * listed until it is a real route, so the header cannot produce a dead link.
 */
export const navMenus: NavMenu[] = [
  {
    id: "products",
    label: "Products",
    items: [
      {
        label: "URL Scanner",
        href: "/scan",
        description: "Scan a website using its URL and view security assessment results.",
        icon: ScanSearch,
      },
      {
        label: "Workspace",
        href: "/app",
        description: "Access your complete security operations workspace.",
        icon: LayoutDashboard,
      },
    ],
  },
  {
    id: "solutions",
    label: "Solutions",
    items: [
      {
        label: "Application Security",
        href: "/platform#code-security",
        description: "Code, secret and access-control checks for shipped applications.",
        icon: ShieldCheck,
      },
      {
        label: "AI-assisted Review",
        href: "/platform#explanations",
        description: "Model-drafted explanations, always shown with their evidence.",
        icon: Sparkles,
      },
      {
        label: "Developer Security",
        href: "/developers",
        description: "Finding formats and an API surface built for developer workflows.",
        icon: Code2,
      },
    ],
  },
  {
    id: "resources",
    label: "Resources",
    items: [
      {
        label: "How It Works",
        href: "/how-it-works",
        description: "The six-step path from a repository to a verification record.",
        icon: Workflow,
      },
      {
        label: "Integrations",
        href: "/integrations",
        description: "Source control, deployment and editor surfaces, with honest status.",
        icon: Plug,
      },
      {
        label: "Developers",
        href: "/developers",
        description: "API overview, example findings and getting started.",
        icon: Terminal,
      },
    ],
  },
  {
    id: "about",
    label: "About",
    items: [
      {
        label: "About VibeCheck",
        href: "/about",
        description: "Why the product exists, and what it refuses to claim.",
        icon: Info,
      },
      {
        label: "Contact",
        href: "/about#contact",
        description: "General, partnership and security contact addresses.",
        icon: Mail,
      },
    ],
  },
];

export const navLinks: NavLink[] = [
  { label: "Pricing", href: "/pricing" },
  { label: "Contact", href: "/about#contact" },
];

/** Flattened destinations, used by the footer's screen-reader navigation. */
export const allNavHrefs: NavLink[] = [
  { label: "Home", href: "/" },
  ...navMenus.flatMap((menu) => menu.items.map(({ label, href }) => ({ label, href }))),
  ...navLinks,
];
