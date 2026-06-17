import type { Metadata } from "next";
import { ThemeProvider } from "next-themes";
import { Toaster } from "@/components/ui/sonner";
import { NextAuthSessionProvider } from "./app/providers/nextauth-session-provider";
import { inter } from "./fonts";
import "./globals.css";
export const metadata: Metadata = {
  title: "Authgate",
  description: "Authgate Frontend"
};
export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return <html lang="en">
      <body className={`bg-zinc-100 text-neutral-800 dark:bg-zinc-900 dark:text-neutral-100 ${inter.className} antialiased`}>
        <ThemeProvider attribute="class">
          <NextAuthSessionProvider>{children}</NextAuthSessionProvider>
          <Toaster />
        </ThemeProvider>
      </body>
    </html>;
}