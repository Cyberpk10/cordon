import type { NextConfig } from "next";

// Content-Security-Policy. 'unsafe-inline' on script-src is needed today because Next.js
// inlines its bootstrap/RSC payload scripts, and public/command/index.html carries inline
// scripts too. To tighten later: generate a per-request nonce in proxy.ts (Next 16's
// middleware), pass it via the CSP header, and Next applies it to its own scripts
// automatically; then replace 'unsafe-inline' with 'nonce-<value>' 'strict-dynamic'. That
// makes every page dynamic (no static prerender), which is the trade-off.
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "font-src 'self' data:",
  "connect-src 'self' https://api.cordoncybersec.us https://aegis-backend-zbcr.onrender.com",
  "media-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  "upgrade-insecure-requests",
].join("; ");
const CSP_HEADER = "Content-Security-Policy-Report-Only";

// Security hardening pass — the same baseline browser-enforced headers the backend
// (aegis-backend) sends on every response via app.core.security_headers, applied here via
// Next.js's own headers() config so Vercel sets them at the edge for every route on this
// site, not just API responses.
const securityHeaders = [
  // 2 years, applies to subdomains, eligible for browser preload lists. Harmless to send
  // even over a local http:// dev request — browsers only honor HSTS on a response actually
  // received over HTTPS.
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
  {
    key: "Permissions-Policy",
    value: "geolocation=(), camera=(), microphone=(), interest-cohort=()",
  },
  { key: CSP_HEADER, value: CONTENT_SECURITY_POLICY },
];

const nextConfig: NextConfig = {
  // Next.js serves public/ files only at their exact path, so map the clean URL /command to
  // the self-contained Command Center page at public/command/index.html.
  async rewrites() {
    return [{ source: "/command", destination: "/command/index.html" }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
