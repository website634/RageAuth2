import { components } from "@/lib/api/openapi";
type LoginData = components["schemas"]["LoginData"];
type AuthUser = components["schemas"]["AuthUser"];
declare module "next-auth" {
  interface User {
    id: string;
    username: string;
    accessToken: string;
    refreshToken: string;
    tokenType: string;
    accessTokenExpires: number;
  }
  interface Session {
    user: {
      id: string;
      username: string;
    };
    accessToken: string;
    tokenType: string;
    error?: string;
  }
}
declare module "next-auth/jwt" {
  interface JWT {
    accessToken: string;
    refreshToken: string;
    tokenType: string;
    username: string;
    accessTokenExpires: number;
    error?: string;
  }
}