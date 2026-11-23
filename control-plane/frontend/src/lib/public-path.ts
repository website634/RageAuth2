const configuredBasePath = process.env.NEXT_PUBLIC_BASE_PATH || "";

if (configuredBasePath && !/^\/[A-Za-z0-9][A-Za-z0-9/_-]*$/.test(configuredBasePath)) {
  throw new Error("NEXT_PUBLIC_BASE_PATH must be an absolute path without a trailing slash");
}

export const PUBLIC_BASE_PATH = configuredBasePath;

export function publicPath(path: string): string {
  if (!path.startsWith("/")) {
    throw new Error("Public paths must start with /");
  }
  if (!PUBLIC_BASE_PATH || path === PUBLIC_BASE_PATH || path.startsWith(`${PUBLIC_BASE_PATH}/`)) {
    return path;
  }
  return `${PUBLIC_BASE_PATH}${path}`;
}

export function stripPublicBasePath(path: string): string {
  if (!PUBLIC_BASE_PATH) {
    return path;
  }
  if (path === PUBLIC_BASE_PATH) {
    return "/";
  }
  if (path.startsWith(`${PUBLIC_BASE_PATH}/`)) {
    return path.slice(PUBLIC_BASE_PATH.length);
  }
  return path;
}
