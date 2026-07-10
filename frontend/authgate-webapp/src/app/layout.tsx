import type { Metadata } from "next";
import { ThemeProvider } from "next-themes";
import { Toaster } from "@/components/ui/sonner";
import { NextAuthSessionProvider } from "./app/providers/nextauth-session-provider";
import { inter } from "./fonts";
import "./globals.css";
export const metadata: Metadata = {
  title: "RageAuth",
  description: "RageAuth Frontend",
  icons: {
    icon: "/favicon.ico",
    shortcut: "/favicon.ico",
    apple: "/apple-icon.png"
  }
};
export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return <html lang="en" suppressHydrationWarning>
      <body className={`bg-[rgb(var(--rage-bg))] text-[rgb(var(--rage-foreground))] ${inter.className} antialiased`}>
        <ThemeProvider attribute="class">
          <NextAuthSessionProvider>{children}</NextAuthSessionProvider>
          <Toaster />
        </ThemeProvider>
      </body>
    </html>;
}
