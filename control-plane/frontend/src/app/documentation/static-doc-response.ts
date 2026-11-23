import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { PUBLIC_BASE_PATH, publicPath, stripPublicBasePath } from "@/lib/public-path";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const documentationRootPath = join(
  process.cwd(),
  "public",
  "documentation-static",
);

const pagesRootPath = join(documentationRootPath, "pages");

const fallbackRoute = "/introduction";

const routeAliases: Record<string, string> = {
  "/": fallbackRoute,
  "/documentation": fallbackRoute,
  "/installation": "/installation/setup-script",
  "/configuration": "/configuration/environment-variables",
  "/features": "/features/users",
  "/setup-script": "/installation/setup-script",
  "/update-script": "/installation/update-script",
  "/docker-compose": "/installation/docker-compose",
  "/environment-variables": "/configuration/environment-variables",
  "/domain-ssl": "/configuration/domain-ssl",
  "/timezone-formats": "/configuration/timezone-formats",
  "/users": "/features/users",
  "/licenses": "/features/licenses",
  "/server-sided-variables": "/features/server-sided-variables",
  "/user-variables": "/features/user-variables",
  "/files": "/features/files",
  "/bans": "/features/bans",
  "/auth-security": "/features/auth-security",
  "/auth-security/anonymous-access": "/features/auth-security/anonymous-access",
  "/auth-security/device-authentication": "/features/auth-security/device-authentication",
  "/auth-security/legacy-auth": "/features/auth-security/legacy-auth",
  "/auth-security/request-signing": "/features/auth-security/request-signing",
  "/auth-security/response-signing": "/features/auth-security/response-signing",
  "/auth-security/token-auth": "/features/auth-security/token-auth",
  "/token-auth": "/features/auth-security/token-auth",
  "/legacy-auth": "/features/auth-security/legacy-auth",
  "/anonymous-access": "/features/auth-security/anonymous-access",
  "/device-authentication": "/features/auth-security/device-authentication",
  "/request-signing": "/features/auth-security/request-signing",
  "/response-signing": "/features/auth-security/response-signing",
  "/cplusplus": "/sdk/cplusplus",
  "/python": "/sdk/python",
  "/login": "/api-reference/login",
  "/sign-up": "/api-reference/sign-up",
  "/get-app-context": "/api-reference/get-app-context",
  "/activate-license": "/api-reference/activate-license",
  "/download-file": "/api-reference/download-file",
  "/get-user": "/admin-api-reference/get-user",
  "/get-license": "/admin-api-reference/get-license",
  "/check-credentials": "/admin-api-reference/check-credentials",
  "/reset-devices": "/admin-api-reference/reset-devices",
  "/get-active-users": "/admin-api-reference/get-active-users",
  "/adjust-membership-time": "/admin-api-reference/adjust-membership-time",
};

const knownRouteRoots = new Set([
  "admin-api-reference",
  "api-reference",
  "configuration",
  "features",
  "howitworks",
  "installation",
  "introduction",
  "quickstart",
  "sdk",
  "support",
]);

function normalizeRoute(pathname: string) {
  let route = stripPublicBasePath(pathname)
    .replace(/\/index\.html$/, "")
    .replace(/\/+$/, "");
  if (!route) {
    route = "/";
  }

  if (route.startsWith("/documentation/")) {
    route = route.slice("/documentation".length) || fallbackRoute;
  }

  const aliasedRoute = routeAliases[route] ?? route;
  const [routeRoot] = aliasedRoute.split("/").filter(Boolean);

  if (!routeRoot || !knownRouteRoots.has(routeRoot)) {
    return fallbackRoute;
  }

  return aliasedRoute;
}

function rewriteDocumentationPaths(html: string) {
  if (!PUBLIC_BASE_PATH) {
    return html;
  }

  const documentationPath = publicPath("/documentation");
  const staticPath = publicPath("/documentation-static");
  const rewriteTarget = (target: string) => {
    const configuredRoot = PUBLIC_BASE_PATH.slice(1);
    if (target === configuredRoot || target.startsWith(`${configuredRoot}/`)) {
      return `/${target}`;
    }
    if (target === "documentation" || target.startsWith("documentation/")) {
      return `${documentationPath}${target.slice("documentation".length)}`;
    }
    return target ? `${documentationPath}/${target}` : documentationPath;
  };

  return html
    .replaceAll("/documentation-static/", `${staticPath}/`)
    .replace(/(href|data-href)="\/(?!\/)([^"]*)"/g, (_match, attribute, target) =>
      `${attribute}="${rewriteTarget(target)}"`)
    .replace(/\\"(href|data-href)\\":\\"\/(?!\/)([^\\"]*)/g, (_match, attribute, target) =>
      `\\"${attribute}\\":\\"${rewriteTarget(target)}`);
}

function filePathForRoute(route: string) {
  const segments = route
    .split("/")
    .filter(Boolean)
    .filter((segment) => /^[a-z0-9-]+$/i.test(segment));

  return join(pagesRootPath, ...segments, "index.html");
}

export async function GET(request: Request) {
  const route = normalizeRoute(new URL(request.url).pathname);
  const pagePath = filePathForRoute(route);
  const fallbackPath = filePathForRoute(fallbackRoute);
  let html: string;

  try {
    html = await readFile(pagePath, "utf8");
  } catch {
    html = await readFile(fallbackPath, "utf8");
  }
  html = rewriteDocumentationPaths(html);

  return new Response(html, {
    headers: {
      "cache-control": "no-store",
      "content-type": "text/html; charset=utf-8",
    },
  });
}
