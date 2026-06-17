import { NextRequest, NextResponse } from "next/server";
import { components } from "@/lib/api/openapi";
import { Middleware } from "@/middleware";
export type Application = components["schemas"]["Application"];
export const COOKIE_KEY = "application";
export const ensureApplicationSelectedMiddleware: Middleware = {
  fn: async (req: NextRequest) => {
    const getApplicationFromRequestCookies = (req: NextRequest): Application | null => {
      const cookie = req.cookies.get(COOKIE_KEY);
      if (!cookie) {
        return null;
      }
      return JSON.parse(cookie.value);
    };
    const application = getApplicationFromRequestCookies(req);
    if (!application) {
      return NextResponse.redirect(new URL("/application-login/select", req.url));
    }
    return NextResponse.next();
  },
  matcher: "/app/admin(.*)"
};