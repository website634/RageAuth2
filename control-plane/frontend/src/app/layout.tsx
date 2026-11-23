import type { Metadata } from "next";
import { ThemeProvider } from "next-themes";
import { Toaster } from "@/components/ui/sonner";
import { NextAuthSessionProvider } from "./app/providers/nextauth-session-provider";
import { publicPath } from "@/lib/public-path";
import { inter } from "./fonts";
import "./globals.css";
export const metadata: Metadata = {
  title: "RageAuth V2 Admin",
  description: "RageAuth V2 administration portal",
  icons: {
    icon: publicPath("/favicon.ico"),
    shortcut: publicPath("/favicon.ico"),
    apple: publicPath("/apple-icon.png")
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
