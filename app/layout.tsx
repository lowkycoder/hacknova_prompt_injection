import './globals.css';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'SentinelGuard AI | Real-Time Sovereign Security Gateway & SOC',
  description: 'Air-gapped real-time security gateway, prompt-injection defense layer, and SOC telemetry visualizer',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="antialiased bg-[#090d16] select-none">{children}</body>
    </html>
  );
}
