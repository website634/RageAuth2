"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
import { API_URL } from "@/constants";
import { APPLICATION_COOKIE_PATH, Application, COOKIE_KEY } from "@/middleware/ensure-application-selected-middleware";
import { ApplicationContextProvider } from "./context";
export async function resetApplication() {
  const cookieStore = await cookies();
  cookieStore.set(COOKIE_KEY, "", {
    path: APPLICATION_COOKIE_PATH,
    httpOnly: true,
    secure: process.env.NODE_ENV === "production" && process.env.ENABLE_HTTPS === "true",
    sameSite: "strict",
    maxAge: 0
  });
}
export async function selectApplication(application: Application) {
  const cookieStore = await cookies();
  cookieStore.set(COOKIE_KEY, JSON.stringify({ id: application.id, name: application.name }), {
    path: APPLICATION_COOKIE_PATH,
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
    try {
      const application = JSON.parse(cookie.value) as Partial<Application>;
      if (typeof application.id === "string" && typeof application.name === "string") {
        const session = await getServerSession(authOptions);
        if (!session?.accessToken || !/^[0-9a-f-]{36}$/i.test(application.id)) return undefined;
        const response = await fetch(`${API_URL}/applications/${application.id}`, {
          headers: { Authorization: `Bearer ${session.accessToken}` },
          cache: "no-store", signal: AbortSignal.timeout(10000)
        });
        if (response.ok) return await response.json() as Application;
      }
    } catch {
      // The selection flow replaces stale or malformed cookies.
    }
  }
  return undefined;
}
export async function ApplicationProvider({
  children
}: {
  children: React.ReactNode;
}) {
  const application = await getApplication();
  if (!application) redirect("/application-login/select");
  return <ApplicationContextProvider application={application}>{children}</ApplicationContextProvider>;
}
