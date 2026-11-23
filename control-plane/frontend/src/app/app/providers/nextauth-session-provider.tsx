"use client";

import { SessionProvider } from "next-auth/react";
import { publicPath } from "@/lib/public-path";
export interface NextAuthSessionProviderProps {
  children: React.ReactNode;
}
export function NextAuthSessionProvider({
  children
}: NextAuthSessionProviderProps) {
  return <SessionProvider basePath={publicPath("/api/auth")}>{children}</SessionProvider>;
}
