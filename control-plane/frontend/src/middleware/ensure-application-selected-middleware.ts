import { NextRequest, NextResponse } from "next/server";
import { components } from "@/lib/api/openapi";
import { PUBLIC_BASE_PATH, publicPath } from "@/lib/public-path";
import { Middleware } from "@/middleware";
export type Application = components["schemas"]["Application"];
export const COOKIE_KEY = "rageauth-v2-application";
export const APPLICATION_COOKIE_PATH = PUBLIC_BASE_PATH || "/";
export const ensureApplicationSelectedMiddleware: Middleware = {
  fn: async (req: NextRequest) => {
    const getApplicationFromRequestCookies = (req: NextRequest): Application | null => {
      const cookie = req.cookies.get(COOKIE_KEY);
      if (!cookie) {
        return null;
      }
      try {
        const application = JSON.parse(cookie.value) as Partial<Application>;
        if (typeof application.id !== "string" || typeof application.name !== "string") {
          return null;
        }
        return application as Application;
      } catch {
        return null;
      }
    };
    const application = getApplicationFromRequestCookies(req);
    if (!application) {
      return NextResponse.redirect(new URL(publicPath("/application-login/select"), req.url));
    }
    return NextResponse.next();
  },
  matcher: "/app/admin(.*)"
};
