import crypto from "node:crypto";
import { getServerSession } from "next-auth";
import { NextResponse } from "next/server";
import { API_URL } from "@/constants";
import { authOptions } from "@/lib/auth";

const DEFAULT_GATEWAY_URL = "http://secure-loader-gateway:3000";
const DEFAULT_COD_GATEWAY_URL = "http://cod-secure-loader-gateway:3000";
const SESSION_VALIDATION_TIMEOUT_MS = 5_000;
const GATEWAY_REQUEST_TIMEOUT_MS = 5_000;

export type LoaderGatewayTarget = "ragebyte" | "cod";

export function parseLoaderGatewayTarget(value: string | null): LoaderGatewayTarget | null {
  if (!value || value === "ragebyte") {
    return "ragebyte";
  }
  if (value === "cod") {
    return "cod";
  }
  return null;
}

export async function requireValidatedAdminSession() {
  const session = (await getServerSession(authOptions)) as any;
  if (!session?.accessToken || session.error) {
    return NextResponse.json({ success: false, error: "Unauthorized." }, { status: 401 });
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), SESSION_VALIDATION_TIMEOUT_MS);
  try {
    const response = await fetch(`${API_URL}/auth/users/me/`, {
      headers: { Authorization: `Bearer ${session.accessToken}` },
      cache: "no-store",
      signal: controller.signal
    });
    if (!response.ok) {
      return NextResponse.json({ success: false, error: "Unauthorized." }, { status: 401 });
    }
    const profile = (await response.json()) as { username?: unknown };
    if (typeof profile.username !== "string" || profile.username !== session.user?.username) {
      return NextResponse.json({ success: false, error: "Unauthorized." }, { status: 401 });
    }
    return null;
  } catch {
    return NextResponse.json(
      { success: false, error: "Admin session validation unavailable." },
      { status: 503 }
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

export function requireSameOrigin(request: Request) {
  const origin = request.headers.get("origin");
  const host = request.headers.get("x-forwarded-host") || request.headers.get("host");
  const protocol = request.headers.get("x-forwarded-proto") || new URL(request.url).protocol.replace(":", "");
  if (!origin || !host) {
    return NextResponse.json({ success: false, error: "Invalid request origin." }, { status: 403 });
  }

  try {
    if (new URL(origin).origin !== `${protocol}://${host}`) {
      return NextResponse.json({ success: false, error: "Invalid request origin." }, { status: 403 });
    }
  } catch {
    return NextResponse.json({ success: false, error: "Invalid request origin." }, { status: 403 });
  }
  return null;
}

export async function proxyLoaderGateway(input: {
  method: "GET" | "PUT";
  path: string;
  body?: string;
  target?: LoaderGatewayTarget;
}) {
  const target = input.target ?? "ragebyte";
  const adminKey = target === "cod"
    ? process.env.COD_LOADER_GATEWAY_ADMIN_KEY
    : process.env.LOADER_GATEWAY_ADMIN_KEY;
  if (!adminKey || adminKey.length < 32) {
    return NextResponse.json(
      { success: false, error: `${target === "cod" ? "COD" : "Ragebyte"} loader gateway is not configured.` },
      { status: 500 }
    );
  }

  const body = input.body ?? "";
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomBytes(24).toString("base64url");
  const bodyHash = crypto.createHash("sha256").update(body, "utf8").digest("hex");
  const canonical = [input.method, input.path, bodyHash, timestamp, nonce].join("\n");
  const signature = crypto.createHmac("sha256", adminKey).update(canonical, "utf8").digest("base64url");
  const configuredGatewayUrl = target === "cod"
    ? process.env.COD_LOADER_GATEWAY_INTERNAL_URL || DEFAULT_COD_GATEWAY_URL
    : process.env.LOADER_GATEWAY_INTERNAL_URL || DEFAULT_GATEWAY_URL;
  const gatewayUrl = configuredGatewayUrl.replace(/\/+$/, "");
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), GATEWAY_REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(`${gatewayUrl}${input.path}`, {
      method: input.method,
      headers: {
        "Content-Type": "application/json",
        "x-admin-api-key": adminKey,
        "x-admin-timestamp": timestamp,
        "x-admin-nonce": nonce,
        "x-admin-signature": `v1,hmac-sha256,${signature}`
      },
      ...(input.body !== undefined ? { body: input.body } : {}),
      cache: "no-store",
      signal: controller.signal
    });

    const text = await response.text();
    return new NextResponse(text, {
      status: response.status,
      headers: {
        "Content-Type": response.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store"
      }
    });
  } catch (error) {
    const timedOut = error instanceof Error && error.name === "AbortError";
    return NextResponse.json(
      {
        success: false,
        error: timedOut
          ? `${target === "cod" ? "COD" : "Ragebyte"} loader gateway timed out.`
          : `${target === "cod" ? "COD" : "Ragebyte"} loader gateway is unavailable.`
      },
      { status: timedOut ? 504 : 503 }
    );
  } finally {
    clearTimeout(timeoutId);
  }
}
