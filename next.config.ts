import type { NextConfig } from "next";
import path from "node:path";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  outputFileTracingRoot: path.join(process.cwd()),
  /**
   * Baseline browser hardening. Deliberately no Content-Security-Policy here:
   * the app and the scanner report rely on inline styles/bootstrapping, and a
   * policy needs its own verified rollout rather than a guessed allow-list.
   */
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=(), payment=()",
          },
        ],
      },
    ];
  },
  /**
   * Requested URLs that already have a canonical page. Redirects keep one
   * implementation per section instead of duplicating whole routes. Note that
   * /app/github is a real page (GitHub intelligence) and is not redirected.
   */
  async redirects() {
    return [
      { source: "/scanner", destination: "/scan", permanent: false },
      { source: "/app/assessments", destination: "/app/scans", permanent: false },
    ];
  },
};

export default nextConfig;
