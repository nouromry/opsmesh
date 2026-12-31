import type { Metadata } from "next";

import Shell from "@/components/Shell";

import "./globals.css";

export const metadata: Metadata = {
  title: "OpsMesh dashboard",
  description: "Read-only view of OpsMesh incidents, decisions, approvals and the audit chain",
  referrer: "no-referrer",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
