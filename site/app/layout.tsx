import type { Metadata } from "next";
import { Fraunces, Inter } from "next/font/google";
import "./globals.css";
import MotionProvider from "@/components/motion/MotionProvider";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin"],
});

// Editorial serif for page and section headlines; italic for accent lines. A variable
// font, self-hosted by next/font, with a metric-matched fallback so it causes no layout shift.
const fraunces = Fraunces({
  variable: "--font-fraunces",
  subsets: ["latin"],
  style: ["normal", "italic"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "Cordon: AI-Native Defensive Security Platform",
  description:
    "Cordon analyzes every email in real time, contains threats autonomously within guardrails you control, and turns every detection into audit-ready evidence mapped to MITRE ATT&CK, NIST CSF, ISO 27001, and SOC 2.",
  icons: {
    icon: [{ url: "/favicon-32.png", sizes: "32x32", type: "image/png" }],
    apple: [
      { url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" },
    ],
  },
  manifest: "/manifest.webmanifest",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${fraunces.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col bg-surface-page text-fg">
        <MotionProvider>{children}</MotionProvider>
      </body>
    </html>
  );
}
