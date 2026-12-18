import type { Metadata } from "next";
import "./globals.css";
import { AegisProvider } from "@/context/AegisContext";
import { Navbar } from "@/components/Navbar";
import { EvidenceDrawer } from "@/components/EvidenceDrawer";
import { ToastBanner } from "@/components/ToastBanner";

export const metadata: Metadata = {
  title: "AegisGraph — External Attack Surface & Supply Chain Intelligence",
  description:
    "AI-Powered External Attack Surface Management (EASM) & Third-Party Supply Chain Intelligence Platform for AU Small Finance Bank.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@500;600;700&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="min-h-screen bg-white text-[#0A1628] antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-[60] focus:rounded-full focus:bg-[#0038A8] focus:px-4 focus:py-2 focus:text-xs focus:font-semibold focus:text-white focus:shadow-lg"
        >
          Skip to main content
        </a>
        <AegisProvider>
          <Navbar />
          <main id="main-content" className="min-h-[calc(100vh-3.5rem)]">
            {children}
          </main>
          <EvidenceDrawer />
          <ToastBanner />
        </AegisProvider>
      </body>
    </html>
  );
}
