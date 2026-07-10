import { withAuth } from "next-auth/middleware";
import { NextRequest, NextResponse } from "next/server";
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
    signIn: "/auth/login",
    error: "/auth/login"
  },
  secret: AUTH_SECRET,
  callbacks: {
    authorized: ({ token }: { token: any }) => Boolean(token) && token.error !== "RefreshTokenFailed"
  }
};

export async function middleware(req: NextRequest) {
  const middlewares = [{
    fn: (request: NextRequest) => withAuth(request as any, authMiddlewareOptions) as Promise<NextResponse>,
    matcher: "^/app(?:/.*)?$|^/application-login(?:/.*)?$"
  }, ensureApplicationSelectedMiddleware];
  for (const {
    matcher,
    fn
  } of middlewares) {
    const regexp = new RegExp(matcher);
    if (regexp.test(req.nextUrl.pathname)) {
      const response = await fn(req);
      if (response && response instanceof NextResponse) {
        return response;
      }
    }
  }
  return NextResponse.next();
}
