import { getSession, signOut } from "next-auth/react";
import type { Middleware } from "openapi-fetch";
import createClient from "openapi-fetch";
import { API_URL } from "@/constants";
import { publicPath } from "@/lib/public-path";
import type { paths } from "./openapi";
const authMiddleware: Middleware = {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  async onRequest(req, options) {
    if (req.url !== `${API_URL}/auth/token` && req.url !== `${API_URL}/auth/refresh`) {
      let accessToken: string | undefined;
      if (typeof window === "undefined") {
        const [{ getServerSession }, { authOptions }] = await Promise.all([
          import("next-auth"),
          import("@/lib/auth")
        ]);
        const session = await getServerSession(authOptions);
        accessToken = session?.accessToken;
      } else {
        const session = await getSession();
        accessToken = session?.accessToken;
      }
      if (accessToken) {
        req.headers.set("Authorization", `Bearer ${accessToken}`);
      }
    }
    return req;
  },
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  async onResponse(res, options) {
    if (res.status === 401 && typeof window !== "undefined") {
      signOut({
        callbackUrl: publicPath("/auth/login?logout_reason=token_expired")
      });
    }
    return res;
  }
};
export const client = createClient<paths>({
  baseUrl: API_URL
});
client.use(authMiddleware);
