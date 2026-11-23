import { publicPath } from "@/lib/public-path";

const API_ORIGIN =
  typeof window !== "undefined"
    ? window.location.origin
    : process.env.INTERNAL_API_ORIGIN || process.env.NEXT_PUBLIC_API_URL || "";
const API_PREFIX = process.env.NEXT_PUBLIC_API_PREFIX || "/api";

if (!/^\/[A-Za-z0-9][A-Za-z0-9/_-]*$/.test(API_PREFIX)) {
  throw new Error("NEXT_PUBLIC_API_PREFIX must be an absolute path without a trailing slash");
}

export const API_URL: string = `${API_ORIGIN}${API_PREFIX}/ui/admin`;
export const RESELLER_API_URL: string = `${API_ORIGIN}${API_PREFIX}/reseller`;
export const DOCS_URL: string = process.env.NEXT_PUBLIC_DOCS_URL || publicPath("/documentation");
export const SCREENSHOT_MODE: boolean = process.env.NEXT_PUBLIC_SCREENSHOT_MODE === "true";
export const SCREENSHOT_MODE_HIDE_SIDEBAR: boolean = process.env.NEXT_PUBLIC_SCREENSHOT_MODE_HIDE_SIDEBAR === "true";
