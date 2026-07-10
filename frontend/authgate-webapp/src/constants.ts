// @ts-ignore
const API_ORIGIN =
  typeof window !== "undefined"
    ? window.location.origin
    : process.env.NEXT_PUBLIC_API_URL || "";

// @ts-ignore
export const API_URL: string = `${API_ORIGIN}/api/ui/admin`;
// @ts-ignore
export const RESELLER_API_URL: string = `${API_ORIGIN}/api/reseller`;
export const DOCS_URL: string = process.env.NEXT_PUBLIC_DOCS_URL || "/documentation";
export const SCREENSHOT_MODE: boolean = process.env.NEXT_PUBLIC_SCREENSHOT_MODE === "true";
export const SCREENSHOT_MODE_HIDE_SIDEBAR: boolean = process.env.NEXT_PUBLIC_SCREENSHOT_MODE_HIDE_SIDEBAR === "true";
