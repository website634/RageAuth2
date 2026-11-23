import { components } from "@/lib/api/openapi";
type LoginData = components["schemas"]["LoginData"];
type AuthUser = components["schemas"]["AuthUser"];
type AdminScope = "global" | "application";
declare module "next-auth" {
  interface User {
    id: string;
    username: string;
    accessToken: string;
    refreshToken: string;
    tokenType: string;
    accessTokenExpires: number;
    adminScope: AdminScope;
    adminRole: "admin" | "developer";
    applicationIds: string[];
    canApprove: boolean;
  }
  interface Session {
    user: {
      id: string;
      username: string;
      adminScope: AdminScope;
      adminRole: "admin" | "developer";
      applicationIds: string[];
      canApprove: boolean;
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
    adminScope: AdminScope;
    adminRole: "admin" | "developer";
    applicationIds: string[];
    canApprove: boolean;
    error?: string;
  }
}
