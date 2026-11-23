const basePath = process.env.NEXT_PUBLIC_BASE_PATH || "";

if (basePath && !/^\/[A-Za-z0-9][A-Za-z0-9/_-]*$/.test(basePath)) {
  throw new Error("NEXT_PUBLIC_BASE_PATH must be an absolute path without a trailing slash");
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  basePath,
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
};

export default nextConfig;
