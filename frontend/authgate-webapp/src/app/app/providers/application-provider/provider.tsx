"use server";

import { cookies } from "next/headers";
import { Application, COOKIE_KEY } from "@/middleware/ensure-application-selected-middleware";
import { ApplicationContextProvider } from "./context";
export async function resetApplication() {
  const cookieStore = await cookies();
  cookieStore.delete(COOKIE_KEY);
}
export async function selectApplication(application: Application) {
  const cookieStore = await cookies();
  cookieStore.set(COOKIE_KEY, JSON.stringify(application), {
    path: "/",
    httpOnly: true,
    secure: process.env.NODE_ENV === "production" && process.env.ENABLE_HTTPS === "true",
    sameSite: "strict",
    maxAge: 60 * 60 * 24 * 30
  });
}
export async function getApplication(): Promise<Application | undefined> {
  const cookieStore = await cookies();
  const cookie = cookieStore.get(COOKIE_KEY);
  if (cookie && cookie.value) {
    return JSON.parse(cookie.value);
  }
  return undefined;
}
export async function ApplicationProvider({
  children
}: {
  children: React.ReactNode;
}) {
  const application = await getApplication();
  return <ApplicationContextProvider application={application}>{children}</ApplicationContextProvider>;
}