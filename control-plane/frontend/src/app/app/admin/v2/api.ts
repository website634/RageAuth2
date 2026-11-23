import { adminApiFetch } from "@/lib/extra-api";

export function v2Path(applicationId: string, suffix: string) {
  const normalizedSuffix = suffix.startsWith("/") ? suffix : `/${suffix}`;
  return `/applications/${encodeURIComponent(applicationId)}/v2${normalizedSuffix}`;
}

export function v2ApiFetch<T>(
  applicationId: string,
  suffix: string,
  init: RequestInit = {}
) {
  return adminApiFetch<T>(v2Path(applicationId, suffix), init);
}

export function errorMessage(reason: unknown, fallback: string) {
  if (!(reason instanceof Error) || !reason.message) {
    return fallback;
  }
  try {
    const parsed = JSON.parse(reason.message) as {
      detail?: string | { message?: string };
      message?: string;
    };
    if (typeof parsed.detail === "string") {
      return parsed.detail;
    }
    if (parsed.detail && typeof parsed.detail.message === "string") {
      return parsed.detail.message;
    }
    if (typeof parsed.message === "string") {
      return parsed.message;
    }
  } catch {
    return reason.message;
  }
  return fallback;
}
