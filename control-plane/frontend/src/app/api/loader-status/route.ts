import {
  parseLoaderGatewayTarget,
  proxyLoaderGateway,
  requireSameOrigin,
  requireValidatedAdminSession
} from "@/lib/loader-gateway-admin";

export async function GET(request: Request) {
  const authError = await requireValidatedAdminSession();
  if (authError) {
    return authError;
  }
  const target = parseLoaderGatewayTarget(new URL(request.url).searchParams.get("application"));
  if (!target) {
    return Response.json({ success: false, error: "Unsupported loader application." }, { status: 400 });
  }
  return proxyLoaderGateway({ method: "GET", path: "/admin/loader-status", target });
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
  const target = parseLoaderGatewayTarget(new URL(request.url).searchParams.get("application"));
  if (!target) {
    return Response.json({ success: false, error: "Unsupported loader application." }, { status: 400 });
  }
  const body = await request.text();
  return proxyLoaderGateway({ method: "PUT", path: "/admin/loader-status", body, target });
}
