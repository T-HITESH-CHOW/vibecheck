import type { NextConfig } from "next";
import path from "node:path";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  outputFileTracingRoot: path.join(process.cwd()),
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
