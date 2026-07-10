import { getServerSession } from "next-auth";
import { NextResponse } from "next/server";
import { authOptions } from "@/lib/auth";

const DEFAULT_GATEWAY_URL = "http://secure-loader-gateway:3000";

export async function GET(request: Request) {
  const authError = await requireAdminSession();
  if (authError) {
    return authError;
  }

  const url = new URL(request.url);
  const limit = url.searchParams.get("limit") || "50";
  const minutes = url.searchParams.get("minutes") || "60";
  return proxyGateway(`/admin/security-events?limit=${encodeURIComponent(limit)}&minutes=${encodeURIComponent(minutes)}`);
}

async function requireAdminSession() {
  const session = await getServerSession(authOptions);
  if (!session?.accessToken) {
    return NextResponse.json({ success: false, error: "Unauthorized." }, { status: 401 });
  }
  return null;
}

async function proxyGateway(path: string) {
  const adminKey = process.env.LOADER_GATEWAY_ADMIN_KEY;
  if (!adminKey || adminKey.length < 32) {
    return NextResponse.json(
      { success: false, error: "Loader gateway admin key is not configured." },
      { status: 500 }
    );
  }

  const gatewayUrl = (process.env.LOADER_GATEWAY_INTERNAL_URL || DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
  const response = await fetch(`${gatewayUrl}${path}`, {
    method: "GET",
    headers: {
      "Content-Type": "application/json",
      "x-admin-api-key": adminKey
    },
    cache: "no-store"
  });

  const text = await response.text();
  return new NextResponse(text, {
    status: response.status,
    headers: {
      "Content-Type": response.headers.get("content-type") || "application/json",
      "Cache-Control": "no-store"
    }
  });
}
