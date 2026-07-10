import {
  proxyLoaderGateway,
  requireSameOrigin,
  requireValidatedAdminSession
} from "@/lib/loader-gateway-admin";

export async function GET() {
  const authError = await requireValidatedAdminSession();
  if (authError) {
    return authError;
  }
  return proxyLoaderGateway({ method: "GET", path: "/admin/loader-status" });
}

export async function PUT(request: Request) {
  const originError = requireSameOrigin(request);
  if (originError) {
    return originError;
  }
  const authError = await requireValidatedAdminSession();
  if (authError) {
    return authError;
  }
  const body = await request.text();
  return proxyLoaderGateway({ method: "PUT", path: "/admin/loader-status", body });
}
