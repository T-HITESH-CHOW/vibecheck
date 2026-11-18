import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";

import { BACKEND_URL, SUPABASE_ANON_KEY, SUPABASE_URL } from "@/lib/env";
import "./globals.css";

/**
 * Fonts are self-hosted, not fetched from Google at build time.
 *
 * `next/font/google` downloads the CSS and font files while building, so a
 * blocked or changing fonts.googleapis.com response fails the whole build
 * (Vercel: "Cannot read properties of null (reading '1')" inside the Google
 * font loader). These are the same variable woff2 files the PDF renderer
 * already ships, so the UI and the reports stay on the same typefaces.
 * Weight ranges match what the fonts actually contain (see
 * `scanner-service/vulnscan/branding.py`).
 */
const spaceGrotesk = localFont({
  src: "./fonts/space-grotesk-latin.woff2",
  weight: "300 700",
  style: "normal",
  variable: "--font-space-grotesk",
  display: "swap",
  fallback: ["ui-sans-serif", "system-ui", "sans-serif"],
});

const inter = localFont({
  src: "./fonts/inter-latin.woff2",
  weight: "100 900",
  style: "normal",
  variable: "--font-inter",
  display: "swap",
  fallback: ["ui-sans-serif", "system-ui", "sans-serif"],
});

const jetbrains = localFont({
  src: "./fonts/jetbrains-mono-latin.woff2",
  weight: "400 700",
  style: "normal",
  variable: "--font-jetbrains",
  display: "swap",
  fallback: ["ui-monospace", "SFMono-Regular", "monospace"],
});

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://vibecheck.dev";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: "VibeCheck — Secure What You Build.",
    template: "%s — VibeCheck",
  },
  description:
    "VibeCheck is building security verification infrastructure for the AI-powered software development era. Discover, understand and verify security weaknesses in the applications you build.",
  applicationName: "VibeCheck",
  keywords: [
    "application security",
    "AI generated code security",
    "vibe coding security",
    "secret scanning",
    "dependency risk",
    "security verification",
    "VibeCheck",
  ],
  authors: [{ name: "VibeCheck" }],
  creator: "VibeCheck",
  openGraph: {
    type: "website",
    siteName: "VibeCheck",
    title: "VibeCheck — Secure What You Build.",
    description:
      "Security verification infrastructure for the AI-powered software development era. Currently in private development.",
    url: siteUrl,
  },
  twitter: {
    card: "summary_large_image",
    title: "VibeCheck — Secure What You Build.",
    description:
      "Discover, understand and verify security weaknesses in the applications you build.",
  },
  robots: { index: true, follow: true },
  alternates: { canonical: "/" },
  icons: {
    icon: [{ url: "/brand/favicon.svg", type: "image/svg+xml" }],
  },
};

export const viewport: Viewport = {
  themeColor: "#08080D",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
};

/**
 * Root layout: fonts, tokens and document shell only.
 * Chrome lives in the route groups — (site) keeps the marketing header and
 * footer, (app) gets the console shell, (auth) gets the centred card.
 */
export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  // Public browser configuration. Next only inlines NEXT_PUBLIC_* at build time,
  // so a deployment holding the Supabase values as SUPABASE_URL /
  // SUPABASE_ANON_KEY would leave the browser unconfigured. Injecting them here
  // makes the existing deployment configuration work without duplicating keys.
  // The publishable/anon key is public by design; RLS is the boundary.
  const publicValues = {
    ...(SUPABASE_URL && SUPABASE_ANON_KEY
      ? { supabaseUrl: SUPABASE_URL, supabaseAnonKey: SUPABASE_ANON_KEY }
      : {}),
    // The assessment service origin. Public by definition: the browser calls
    // it directly, and it is protected by the user's bearer token plus CORS.
    ...(BACKEND_URL ? { backendUrl: BACKEND_URL } : {}),
  };
  const publicConfig = Object.keys(publicValues).length
    ? JSON.stringify(publicValues).replace(/</g, "\\u003c")
    : null;

  return (
    <html
      lang="en"
      className={`${spaceGrotesk.variable} ${inter.variable} ${jetbrains.variable}`}
    >
      <body className="min-h-screen bg-void font-sans antialiased">
        {publicConfig ? (
          <script
            id="vibecheck-public-config"
            // eslint-disable-next-line react/no-danger
            dangerouslySetInnerHTML={{
              __html: `window.__VIBECHECK_PUBLIC__=${publicConfig};`,
            }}
          />
        ) : null}
        {children}
      </body>
    </html>
  );
}
