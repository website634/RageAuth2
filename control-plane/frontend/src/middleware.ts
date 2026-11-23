import { withAuth } from "next-auth/middleware";
import { NextRequest, NextResponse } from "next/server";
import { AUTH_SESSION_COOKIE_NAME } from "@/lib/auth-cookie";
import { stripPublicBasePath } from "@/lib/public-path";
import { ensureApplicationSelectedMiddleware } from "./middleware/ensure-application-selected-middleware";
export type Middleware = {
  fn: (req: NextRequest) => Promise<NextResponse>;
  matcher: string;
};

const AUTH_SECRET = process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET;

if (process.env.NODE_ENV === "production" && (!AUTH_SECRET || AUTH_SECRET.length < 32)) {
  throw new Error("AUTH_SECRET or NEXTAUTH_SECRET must be at least 32 characters in production");
}

const authMiddlewareOptions = {
  pages: {
    // next-auth/middleware prepends req.nextUrl.basePath to these values.
    signIn: "/auth/login",
    error: "/auth/login"
  },
  secret: AUTH_SECRET,
  cookies: {
    sessionToken: {
      name: AUTH_SESSION_COOKIE_NAME
    }
  },
  callbacks: {
    authorized: ({ token }: { token: any }) => Boolean(token) && token.error !== "RefreshTokenFailed"
  }
};

export async function middleware(req: NextRequest) {
  const middlewares = [{
    fn: (request: NextRequest) => withAuth(request as any, authMiddlewareOptions) as Promise<NextResponse>,
    matcher: "^/app(?:/.*)?$|^/application-login(?:/.*)?$"
  }, ensureApplicationSelectedMiddleware];
  const applicationPath = stripPublicBasePath(req.nextUrl.pathname);
  for (const {
    matcher,
    fn
  } of middlewares) {
    const regexp = new RegExp(matcher);
    if (regexp.test(applicationPath)) {
      const response = await fn(req);
      if (response && response instanceof NextResponse) {
        return response;
      }
    }
  }
  return NextResponse.next();
}
