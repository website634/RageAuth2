import { withAuth } from "next-auth/middleware";
import { NextRequest, NextResponse } from "next/server";
import { ensureApplicationSelectedMiddleware } from "./middleware/ensure-application-selected-middleware";
export type Middleware = {
  fn: (req: NextRequest) => Promise<NextResponse>;
  matcher: string;
};
export async function middleware(req: NextRequest) {
  const middlewares = [{
    fn: withAuth as any,
    matcher: "/app(.*)|/application-login(.*)"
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