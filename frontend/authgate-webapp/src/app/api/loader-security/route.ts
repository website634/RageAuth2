import { proxyLoaderGateway, requireValidatedAdminSession } from "@/lib/loader-gateway-admin";

export async function GET(request: Request) {
  const authError = await requireValidatedAdminSession();
  if (authError) {
    return authError;
  }

  const url = new URL(request.url);
  const limit = url.searchParams.get("limit") || "50";
  const minutes = url.searchParams.get("minutes") || "60";
  const path = `/admin/security-events?limit=${encodeURIComponent(limit)}&minutes=${encodeURIComponent(minutes)}`;
  return proxyLoaderGateway({
    method: "GET",
    path
  });
}
