import type { Metadata } from "next";
import { Barlow, Barlow_Semi_Condensed } from "next/font/google";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

const body = Barlow({ subsets: ["latin"], weight: ["400", "600"], variable: "--font-body" });
const head = Barlow_Semi_Condensed({
  subsets: ["latin"],
  weight: ["600", "700"],
  variable: "--font-head",
});

export const metadata: Metadata = {
  title: "Wiretell",
  description:
    "Names the app behind an encrypted connection from the size, direction and timing of its first packets.",
};

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${body.variable} ${head.variable}`}>
      <body>
        <header className="header">
          <Link href="/" className="brand">
            Wiretell
          </Link>
          <nav style={{ display: "flex", gap: "1.5rem" }} aria-label="Main">
            <Link href="/">Try a capture</Link>
            <Link href="/live">Live view</Link>
            <Link href="/results">Results</Link>
          </nav>
        </header>
        <main className="main">{children}</main>
        <footer className="footer">
          Built by jaibadani. Trained on{" "}
          <a href="https://zenodo.org/records/10608607">CESNET-TLS-Year22</a> and{" "}
          <a href="https://zenodo.org/records/17249078">CESNET-QUICEXT-25</a>, CC BY 4.0.
        </footer>
      </body>
    </html>
  );
}
