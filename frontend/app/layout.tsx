import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Metadata Trojan Checker",
  description: "Static document metadata and active-content scanner"
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
