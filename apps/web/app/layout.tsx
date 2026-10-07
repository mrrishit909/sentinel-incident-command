import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SENTINEL · incident command center",
  description: "Multi-agent cyber incident investigation on a synthetic scenario: deterministic triage, four parallel investigators, synthesis on compact findings only, a red-team review and a human approval gate. Model calls are simulated; routing and cost telemetry are real.",
};
export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#03050a" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
