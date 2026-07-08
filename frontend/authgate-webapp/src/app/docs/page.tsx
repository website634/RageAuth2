import Link from "next/link";
import {
  HiArrowRight,
  HiBookOpen,
  HiChevronRight,
  HiCodeBracket,
  HiCommandLine,
  HiKey,
  HiLockClosed,
  HiServerStack,
  HiShieldCheck,
  HiUserGroup,
} from "react-icons/hi2";
import { BrandLogo } from "@/components/brand-logo";

const navGroups = [
  {
    title: "Start",
    items: [
      ["Introduction", "#introduction"],
      ["How it Works", "#how-it-works"],
      ["Quickstart", "#quickstart"],
    ],
  },
  {
    title: "Installation",
    items: [
      ["Local Hosting", "#local-hosting"],
      ["Production Deploy", "#production-deploy"],
      ["Configuration", "#configuration"],
    ],
  },
  {
    title: "Features",
    items: [
      ["Applications", "#applications"],
      ["Licenses", "#licenses"],
      ["Users", "#users"],
      ["Resellers", "#resellers"],
      ["Files and Variables", "#files-and-variables"],
      ["Analytics and Logs", "#analytics-and-logs"],
      ["Security", "#security"],
    ],
  },
  {
    title: "API",
    items: [
      ["SDK Setup", "#sdk-setup"],
      ["API Setup", "#api-setup"],
      ["API Commands", "#api-commands"],
      ["Client API", "#client-api"],
      ["Admin API", "#admin-api"],
      ["Reseller API", "#reseller-api"],
      ["Loader Integration", "#loader-integration"],
    ],
  },
];

const onThisPage = [
  ["Architecture", "#architecture"],
  ["SDK Setup", "#sdk-setup"],
  ["API Setup", "#api-setup"],
  ["API Commands", "#api-commands"],
  ["Client API", "#client-api"],
  ["Admin API", "#admin-api"],
  ["Security", "#security"],
  ["Production Checklist", "#production-checklist"],
];

const featureRows = [
  ["Applications", "Create and manage protected apps, API keys, signing keys, and runtime settings."],
  ["Licenses", "Generate keys, assign durations, ban/unban licenses, add notes, and bulk manage used or unused keys."],
  ["Users", "Register, authenticate, view devices/IPs, reset HWIDs, ban accounts, and adjust membership time."],
  ["Resellers", "Give sellers their own panel with key generation, balance, analytics, user lookup, HWID reset, and add-time controls."],
  ["Files", "Upload, store, and deliver files with optional encrypted storage."],
  ["Variables", "Expose server-side values to apps without shipping them in the loader."],
  ["Webhooks", "Register signed outbound hooks for application events. Webhook secrets are encrypted at rest."],
  ["Audit Logs", "Record admin and reseller actions for review and incident response."],
];

const clientEndpoints = [
  ["Initialize context", "GET", "/api/integration/app_context"],
  ["License login", "POST", "/api/integration/auth/login"],
  ["Username/password login", "POST", "/api/integration/auth/login"],
  ["Email/password login", "POST", "/api/integration/auth/login"],
  ["Register", "POST", "/api/integration/sign_up"],
  ["License-only register", "POST", "/api/integration/sign_up_with_license_code"],
  ["Redeem or upgrade", "POST", "/api/integration/activate_license"],
  ["Check session", "GET", "/api/integration/auth/session"],
  ["Logout", "POST", "/api/integration/auth/logout"],
  ["Change username", "POST", "/api/integration/auth/change_username"],
  ["Forgot password", "POST", "/api/integration/auth/forgot_password"],
  ["Reset password", "POST", "/api/integration/auth/reset_password"],
  ["Check blacklist", "POST", "/api/integration/auth/check_blacklist"],
  ["Online users", "GET", "/api/integration/online_users"],
  ["Variables", "GET", "/api/integration/variables"],
  ["User variables", "GET/PUT", "/api/integration/users/me/variables"],
  ["Download file", "GET", "/api/integration/files/{id}/download"],
];

const adminEndpoints = [
  ["Applications", "/api/ui/admin/applications"],
  ["Licenses", "/api/ui/admin/applications/{application_id}/licenses"],
  ["License Types", "/api/ui/admin/applications/{application_id}/license_types"],
  ["Users", "/api/ui/admin/applications/{application_id}/users"],
  ["Tokens", "/api/ui/admin/applications/{application_id}/tokens"],
  ["Subscriptions", "/api/ui/admin/applications/{application_id}/subscriptions"],
  ["Resellers", "/api/ui/admin/applications/{application_id}/resellers"],
  ["Seller Settings", "/api/ui/admin/applications/{application_id}/seller_settings"],
  ["Sessions", "/api/ui/admin/applications/{application_id}/sessions"],
  ["Webhooks", "/api/ui/admin/applications/{application_id}/webhooks"],
  ["Logs", "/api/ui/admin/applications/{application_id}/logs"],
  ["Audit Logs", "/api/ui/admin/applications/{application_id}/audit_logs"],
];

const apiFamilies = [
  ["Integration API", "/api/integration", "Loaders, desktop apps, and SDK clients. Uses x-api-key and x-api-secret, plus session tokens for user calls."],
  ["Admin API", "/api/admin", "Trusted backend automation only. Never ship admin keys in a loader or desktop app."],
  ["UI Admin API", "/api/ui/admin", "RageAuth dashboard API. Uses dashboard login tokens."],
  ["Reseller API", "/api/reseller", "Reseller panel API. Uses reseller tokens and seller permissions."],
];

function Section({
  id,
  title,
  children,
}: {
  id: string;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section id={id} className="scroll-mt-24 border-b border-[rgb(var(--rage-border))] py-10 last:border-b-0">
      <h2 className="mb-4 text-2xl font-semibold text-[rgb(var(--rage-foreground))]">{title}</h2>
      <div className="space-y-4 text-sm leading-7 text-[rgb(var(--rage-muted))]">{children}</div>
    </section>
  );
}

function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-elevated))] p-4 text-xs leading-6 text-[rgb(var(--rage-foreground))]">
      <code>{children}</code>
    </pre>
  );
}

function EndpointTable({ rows }: { rows: string[][] }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
      <table className="w-full min-w-[42rem] border-collapse text-left text-sm">
        <tbody>
          {rows.map((row) => (
            <tr key={row.join(":")} className="border-b border-[rgb(var(--rage-border))] last:border-b-0">
              <td className="w-48 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">{row[0]}</td>
              <td className="w-24 px-4 py-3 font-mono text-xs text-primary-color">{row[1]}</td>
              <td className="px-4 py-3 font-mono text-xs text-[rgb(var(--rage-muted))]">{row[2]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function DocsPage() {
  return (
    <main className="min-h-screen bg-[rgb(var(--rage-bg))] text-[rgb(var(--rage-foreground))]">
      <header className="sticky top-0 z-30 border-b border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-bg))]/92 backdrop-blur">
        <div className="mx-auto flex max-w-[92rem] items-center justify-between gap-4 px-4 py-3 md:px-6">
          <Link href="/documentation" className="flex items-center gap-3">
            <BrandLogo markClassName="h-10 w-10" textClassName="text-lg" priority />
            <span className="hidden rounded-md border border-[rgb(var(--rage-border))] px-2 py-1 text-xs text-[rgb(var(--rage-muted))] sm:inline-flex">Docs</span>
          </Link>
          <div className="hidden h-9 min-w-[18rem] items-center justify-between rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 text-xs text-[rgb(var(--rage-muted))] md:flex">
            <span>Search documentation</span>
            <span className="rounded border border-[rgb(var(--rage-border))] px-1.5 py-0.5 font-mono">CTRL K</span>
          </div>
          <div className="flex items-center gap-2">
            <Link href="/app/admin/users" className="rounded-md border border-[rgb(var(--rage-border))] px-3 py-2 text-sm hover:bg-primary-color/10">
              Admin
            </Link>
            <Link href="/reseller/login" className="rounded-md bg-primary-color px-3 py-2 text-sm text-white hover:bg-primary-color-focus">
              Reseller
            </Link>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-[92rem] grid-cols-1 gap-8 px-4 md:px-6 lg:grid-cols-[17rem_minmax(0,1fr)] xl:grid-cols-[17rem_minmax(0,1fr)_15rem]">
        <aside className="hidden border-r border-[rgb(var(--rage-border))] py-8 lg:block">
          <nav className="sticky top-20 space-y-7 pr-6 text-sm">
            {navGroups.map((group) => (
              <div key={group.title}>
                <div className="mb-2 text-xs font-semibold uppercase text-[rgb(var(--rage-muted))]">{group.title}</div>
                <div className="space-y-1">
                  {group.items.map(([label, href]) => (
                    <a key={href} href={href} className="flex items-center justify-between rounded-md px-2 py-1.5 text-[rgb(var(--rage-muted))] hover:bg-primary-color/10 hover:text-[rgb(var(--rage-foreground))]">
                      <span>{label}</span>
                      <HiChevronRight className="h-3.5 w-3.5" />
                    </a>
                  ))}
                </div>
              </div>
            ))}
          </nav>
        </aside>

        <article className="min-w-0 py-8 lg:px-4">
          <div className="mb-10">
            <div className="mb-4 inline-flex items-center gap-2 rounded-md border border-[rgb(var(--rage-border))] bg-primary-color/10 px-3 py-1 text-xs font-medium text-primary-color">
              <HiBookOpen className="h-4 w-4" />
              RageAuth Documentation
            </div>
            <h1 className="max-w-3xl text-4xl font-semibold leading-tight md:text-5xl">Self-hosted authentication, licensing, reseller, SDK, and loader API platform.</h1>
            <p className="mt-4 max-w-3xl text-base leading-8 text-[rgb(var(--rage-muted))]">
              RageAuth protects desktop applications and loaders with app keys, user sessions, licenses, device checks, reseller controls, server variables, file delivery, analytics, audit logs, and hardened backend security.
            </p>
            <div className="mt-6 grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiShieldCheck className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Protected Client API</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">Session auth, request signing, response signing, device checks, and blacklist checks.</p>
              </div>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiKey className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Licensing System</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">Duration keys, lifetime keys, notes, bans, license types, bulk generation, and reseller ownership.</p>
              </div>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiUserGroup className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Seller Panel</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">Reseller balance, generation limits, user visibility controls, analytics, HWID reset, and add-time controls.</p>
              </div>
            </div>
          </div>

          <Section id="introduction" title="Introduction">
            <p>
              RageAuth is the rebranded and extended authentication platform for your desktop apps. The dashboard manages applications, licenses, users, files, variables, analytics, webhooks, logs, blacklists, whitelists, reseller accounts, and seller settings.
            </p>
            <p>
              Your loader or app should only call the client integration API. Admin API keys, dashboard credentials, reseller credentials, and management tokens must stay on trusted servers.
            </p>
          </Section>

          <Section id="how-it-works" title="How it Works">
            <div id="architecture" className="grid gap-3 md:grid-cols-2">
              {[
                ["Application", "Your loader or desktop application calls the RageAuth client API to initialize, log in, redeem licenses, check sessions, and download allowed files."],
                ["Frontend Service", "The web panel is the operator interface for admins and resellers. It talks to the backend API and never replaces server-side enforcement."],
                ["Backend Service", "The backend validates app keys, user credentials, licenses, sessions, device IDs, IP/HWID bans, request signatures, and response signatures."],
                ["Background Worker", "Longer tasks such as bulk license generation, bulk deletes, file encryption work, and queued jobs run outside the request path."],
              ].map(([title, copy]) => (
                <div key={title} className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                  <div className="mb-2 flex items-center gap-2 font-medium text-[rgb(var(--rage-foreground))]">
                    <HiServerStack className="h-4 w-4 text-primary-color" />
                    {title}
                  </div>
                  <p>{copy}</p>
                </div>
              ))}
            </div>
          </Section>

          <Section id="quickstart" title="Quickstart">
            <ol className="list-decimal space-y-2 pl-5">
              <li>Start PostgreSQL, Redis, the backend on port 8500, and the frontend on port 3500.</li>
              <li>Open the admin panel and log in with your configured admin credentials.</li>
              <li>Create an application, then copy the application API key and secret.</li>
              <li>Copy the request signing key, response signing key, and file encryption key from the application API page.</li>
              <li>Create a license type, then generate licenses.</li>
              <li>Connect your loader through an SDK or direct REST calls using only the Integration API.</li>
            </ol>
            <CodeBlock>{`POST /api/integration/auth/login
Headers:
  x-api-key: <application_api_key>
  x-api-secret: <application_api_secret>

Body:
{
  "credentials": { "code": "LICENSE-KEY" },
  "hardware_id": "stable-device-fingerprint",
  "gpu_hardware_id": "stable-gpu-fingerprint"
}`}</CodeBlock>
          </Section>

          <Section id="sdk-setup" title="SDK Setup">
            <p>
              RageAuth includes SDK/client code in the repo for Python, C++, and the hardened Windows .NET loader. The Python and C++ files still expose the compatibility class name `AuthgateAPI`; use it as the RageAuth SDK client until the package/class names are fully renamed.
            </p>
            <p>Required values from the admin application API page:</p>
            <ul className="list-disc space-y-1 pl-5">
              <li>`base_url`: `https://your-domain.com/api/integration`.</li>
              <li>`api_key` and `api_secret`: application credentials, not admin credentials.</li>
              <li>`files_encryption_key`: base64 key for encrypted file downloads.</li>
              <li>`request_signing_key` and `response_signing_key`: base64 keys for signed requests and response verification.</li>
            </ul>
            <CodeBlock>{`# Python SDK setup
python -m venv .venv
.venv\\Scripts\\pip install requests cryptography
copy clients\\python\\authgate_api.py my_loader\\authgate_api.py`}</CodeBlock>
            <CodeBlock>{`from authgate_api import AuthgateAPI, TokenAuthStrategy

client = AuthgateAPI(
    base_url="https://your-domain.com/api/integration",
    api_key="AGxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    api_secret="sk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    files_encryption_key="base64-file-key",
    request_signing_key="base64-request-signing-key",
    request_signing_enabled=True,
    response_signing_key="base64-response-signing-key",
    response_signing_enabled=True,
)

auth = TokenAuthStrategy(
    license_code="LICENSE-KEY",
    hardware_id="stable-device-fingerprint",
)
client.login(auth)
context = client.get_app_context()
print(context.user.username)
print(context.user.membership.remaining_time(context.server_time))`}</CodeBlock>
            <CodeBlock>{`# C++ SDK setup
cd clients\\cplusplus
cmake -S . -B build
cmake --build build --config Release

Required packages:
- libcurl
- OpenSSL
- nlohmann_json`}</CodeBlock>
            <CodeBlock>{`# Hardened .NET loader setup
copy loader\\secure-loader-dotnet\\secure-loader.example.json loader\\secure-loader-dotnet\\secure-loader.json

.\\.local-tools\\dotnet-sdk\\dotnet.exe run ^
  --project .\\loader\\secure-loader-dotnet\\RageAuth.SecureLoader.csproj ^
  -- --config .\\loader\\secure-loader-dotnet\\secure-loader.json --license --no-launch`}</CodeBlock>
          </Section>

          <Section id="api-setup" title="API Setup">
            <p>
              Use the Integration API from your loader or SDK. Use Admin API, UI Admin API, and privileged reseller actions only from trusted servers or authenticated dashboards.
            </p>
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[50rem] text-left text-sm">
                <tbody>
                  {apiFamilies.map(([name, path, detail]) => (
                    <tr key={name} className="border-b border-[rgb(var(--rage-border))] last:border-b-0">
                      <td className="w-44 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">{name}</td>
                      <td className="w-44 px-4 py-3 font-mono text-xs text-primary-color">{path}</td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <CodeBlock>{`# Integration API headers
x-api-key: <application_api_key>
x-api-secret: <application_api_secret>
Authorization: Bearer <session_token>  # user-protected endpoints only

# Legacy/device headers when enabled
x-api-username: <username>
x-api-password: <password>
x-api-license-code: <license_code>
x-hardware-id: <hardware_id>
x-gpu-hardware-id: <gpu_hardware_id>`}</CodeBlock>
            <p>
              When request signing is enabled, the SDK adds nonce, timestamp, and HMAC signature headers automatically. When response signing is enabled, the SDK rejects tampered or spoofed responses.
            </p>
          </Section>

          <Section id="api-commands" title="API Commands">
            <p>These examples use the public deployment URL. Replace keys, IDs, and tokens with values from your application.</p>
            <CodeBlock>{`# Health
curl http://91.208.206.112/api/health

# Initialize app context
curl -X GET http://91.208.206.112/api/integration/app_context ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>"

# License login with HWID and GPU HWID
curl -X POST http://91.208.206.112/api/integration/auth/login ^
  -H "Content-Type: application/json" ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>" ^
  -d "{\\"credentials\\":{\\"code\\":\\"LICENSE-KEY\\"},\\"hardware_id\\":\\"device-hwid\\",\\"gpu_hardware_id\\":\\"gpu-hwid\\"}"

# Username/password login
curl -X POST http://91.208.206.112/api/integration/auth/login ^
  -H "Content-Type: application/json" ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>" ^
  -d "{\\"credentials\\":{\\"username\\":\\"user\\",\\"password\\":\\"pass\\"},\\"hardware_id\\":\\"device-hwid\\",\\"gpu_hardware_id\\":\\"gpu-hwid\\"}"

# Check authenticated session
curl -X GET http://91.208.206.112/api/integration/auth/session ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>" ^
  -H "Authorization: Bearer <session_token>"

# Redeem or upgrade with a license
curl -X POST http://91.208.206.112/api/integration/activate_license ^
  -H "Content-Type: application/json" ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>" ^
  -H "Authorization: Bearer <session_token>" ^
  -d "{\\"code\\":\\"LICENSE-KEY\\"}"`}</CodeBlock>
            <CodeBlock>{`# Dashboard/admin login token
curl -X POST http://91.208.206.112/api/ui/admin/auth/token ^
  -H "Content-Type: application/x-www-form-urlencoded" ^
  --data "username=<admin_email>&password=<admin_password>"

# Create a license from a trusted admin session
curl -X POST http://91.208.206.112/api/ui/admin/applications/<application_id>/licenses ^
  -H "Content-Type: application/json" ^
  -H "Authorization: Bearer <dashboard_access_token>" ^
  -d "{\\"code\\":\\"OPTIONAL-CUSTOM-CODE\\",\\"is_credentials_license\\":true,\\"limited_to_minutes\\":43200,\\"license_type_id\\":\\"<license_type_id>\\"}"

# Reseller login
curl -X POST http://91.208.206.112/api/reseller/auth/token ^
  -H "Content-Type: application/json" ^
  -d "{\\"application_id\\":\\"<application_id>\\",\\"username\\":\\"seller\\",\\"password\\":\\"seller_password\\"}"

# Reseller key generation
curl -X POST http://91.208.206.112/api/reseller/licenses/generate ^
  -H "Content-Type: application/json" ^
  -H "Authorization: Bearer <reseller_token>" ^
  -d "{\\"license_type_id\\":\\"<license_type_id>\\",\\"count\\":5}"`}</CodeBlock>
          </Section>

          <Section id="local-hosting" title="Local Hosting">
            <p>For LAN testing, bind both services to `0.0.0.0` and access them through your machine IP.</p>
            <CodeBlock>{`Backend:
python -m uvicorn authgate.entrypoints.asgi:app --host 0.0.0.0 --port 8500

Frontend:
next dev --hostname 0.0.0.0 --port 3500

Current LAN URLs:
http://192.168.4.81:8500/api/health
http://192.168.4.81:3500`}</CodeBlock>
          </Section>

          <Section id="production-deploy" title="Production Deploy">
            <p>
              Production should run behind TLS, with real secrets, restricted CORS origins, trusted hostnames, Redis-backed rate limits, and a database backup plan. Do not expose development secrets or wildcard CORS in production.
            </p>
            <CodeBlock>{`ENVIRONMENT=production
SECRET_KEY=<high-entropy-jwt-secret>
SECRET_CRYPTO_MASTER_KEY_B64=<base64-32-byte-key>
CORS_ALLOWED_ORIGINS=https://panel.example.com
TRUSTED_HOSTS=api.example.com,panel.example.com
FORCE_HTTPS=true
TRUST_PROXY_HEADERS=true`}</CodeBlock>
          </Section>

          <Section id="configuration" title="Configuration">
            <p>Important backend environment variables:</p>
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[40rem] text-left text-sm">
                <tbody>
                  {[
                    ["DATABASE_URI", "PostgreSQL connection string."],
                    ["REDIS_URL", "Redis database used for sessions and rate limits."],
                    ["SECRET_KEY", "JWT signing secret for admin and reseller tokens."],
                    ["SECRET_CRYPTO_MASTER_KEY_B64", "AES-GCM key for encrypted stored secrets."],
                    ["FILE_CRYPTO_MASTER_KEY_B64", "Master key for application file encryption keys."],
                    ["RATE_LIMIT_*", "Per-minute request limits for auth, write, and general traffic."],
                  ].map(([name, detail]) => (
                    <tr key={name} className="border-b border-[rgb(var(--rage-border))] last:border-b-0">
                      <td className="px-4 py-3 font-mono text-xs text-primary-color">{name}</td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="applications" title="Applications">
            <p>
              An application is the security boundary for one protected product. Each app has an API key, API secret, admin API key, file encryption key, request signing key, response signing key, and settings for token auth, legacy auth, anonymous access, and device authentication.
            </p>
          </Section>

          <Section id="licenses" title="Licenses">
            <p>
              Licenses can be credentials licenses or upgrade/redeem keys. They can have a finite duration or lifetime access. Admins can generate keys, assign license types, add notes, ban/unban keys, delete keys, and bulk extend or delete unused keys.
            </p>
            <CodeBlock>{`POST /api/ui/admin/applications/{application_id}/licenses
{
  "code": "OPTIONAL-CUSTOM-CODE",
  "is_credentials_license": true,
  "limited_to_minutes": 43200,
  "license_type_id": "uuid"
}`}</CodeBlock>
          </Section>

          <Section id="users" title="Users">
            <p>
              Users can authenticate by license, username/password, or email/password depending on your client flow. RageAuth tracks memberships, devices, known IPs, active sessions, last login, and remaining time.
            </p>
          </Section>

          <Section id="resellers" title="Resellers">
            <p>
              Admins can create reseller accounts with key limits and balance. Seller settings control default license type, max keys per generation, cost per key, HWID reset permission, add-time permission, and whether resellers can view HWIDs or IPs.
            </p>
            <CodeBlock>{`POST /api/reseller/licenses/generate
Authorization: Bearer <reseller_token>

{
  "license_type_id": "license-type-uuid",
  "count": 5
}`}</CodeBlock>
          </Section>

          <Section id="files-and-variables" title="Files and Variables">
            <p>
              Files can be uploaded and optionally stored encrypted. Variables are app-wide values your client can fetch without hardcoding them in the loader. Use variables for runtime configuration, not for secrets that must remain server-only.
            </p>
          </Section>

          <Section id="analytics-and-logs" title="Analytics and Logs">
            <p>
              Admin analytics include license totals, user totals, active users, daily activity, reseller performance, and user security details. App logs and audit logs give operators a trail of application events and admin/reseller actions.
            </p>
          </Section>

          <Section id="security" title="Security">
            <p>
              RageAuth includes token sessions, request signing, response signing, device authentication with HWID and GPU HWID storage, IP/HWID/user/license bans, whitelist rules, rate limiting, security headers, request size limits, encrypted file storage, encrypted webhook secrets, and production startup checks for weak secrets.
            </p>
            <p>
              For production, enable TLS, pin the expected certificate/public key in your loader, rotate keys after exposure, and keep admin credentials out of distributed binaries.
            </p>
          </Section>

          <Section id="client-api" title="Client API">
            <EndpointTable rows={clientEndpoints} />
            <p>
              The client API uses `x-api-key` and `x-api-secret` headers. Protected user calls also use `Authorization: Bearer &lt;session_token&gt;`.
            </p>
          </Section>

          <Section id="admin-api" title="Admin API">
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[42rem] text-left text-sm">
                <tbody>
                  {adminEndpoints.map(([name, path]) => (
                    <tr key={name} className="border-b border-[rgb(var(--rage-border))] last:border-b-0">
                      <td className="w-52 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">{name}</td>
                      <td className="px-4 py-3 font-mono text-xs text-[rgb(var(--rage-muted))]">{path}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="reseller-api" title="Reseller API">
            <p>Reseller endpoints are scoped to the authenticated reseller. They cannot access other reseller accounts or admin-only application settings.</p>
            <CodeBlock>{`POST /api/reseller/auth/token
{
  "application_id": "application-uuid",
  "username": "seller",
  "password": "seller-password"
}

GET /api/reseller/analytics
GET /api/reseller/users
POST /api/reseller/users/{user_id}/reset_hwid
POST /api/reseller/users/{user_id}/add_time`}</CodeBlock>
          </Section>

          <Section id="loader-integration" title="Loader Integration">
            <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
              <div className="mb-3 flex items-center gap-2 font-medium text-[rgb(var(--rage-foreground))]">
                <HiLockClosed className="h-4 w-4 text-primary-color" />
                Secure loader flow
              </div>
              <ol className="list-decimal space-y-2 pl-5">
                <li>Generate a stable hardware ID from multiple machine traits and pass a separate GPU hardware ID when available.</li>
                <li>Initialize RageAuth with the app API key and secret.</li>
                <li>Log in with a license key or username/password.</li>
                <li>Send the session token on protected calls.</li>
                <li>Enable request and response signing for production builds.</li>
                <li>Never trust loader-side checks alone; enforce access on the backend.</li>
              </ol>
            </div>
          </Section>

          <Section id="production-checklist" title="Production Checklist">
            <ul className="grid gap-2 md:grid-cols-2">
              {[
                "Set ENVIRONMENT=production.",
                "Replace all development secrets.",
                "Restrict CORS_ALLOWED_ORIGINS.",
                "Restrict TRUSTED_HOSTS.",
                "Run behind HTTPS.",
                "Keep Redis and Postgres private.",
                "Back up the database.",
                "Rotate leaked API keys immediately.",
                "Use encrypted file storage for protected downloads.",
                "Monitor audit logs and failed auth spikes.",
              ].map((item) => (
                <li key={item} className="flex gap-2 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-2">
                  <HiArrowRight className="mt-1 h-4 w-4 shrink-0 text-primary-color" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </Section>

          <Section id="reference" title="Full Feature Reference">
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[42rem] text-left text-sm">
                <tbody>
                  {featureRows.map(([name, detail]) => (
                    <tr key={name} className="border-b border-[rgb(var(--rage-border))] last:border-b-0">
                      <td className="w-52 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">{name}</td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p>
              For a raw API reference maintained in the repo, see <span className="font-mono text-[rgb(var(--rage-foreground))]">docs/rageauth-api-reference.md</span>.
            </p>
          </Section>
        </article>

        <aside className="hidden py-8 xl:block">
          <div className="sticky top-20 border-l border-[rgb(var(--rage-border))] pl-6">
            <div className="mb-3 text-xs font-semibold uppercase text-[rgb(var(--rage-muted))]">On This Page</div>
            <nav className="space-y-2 text-sm">
              {onThisPage.map(([label, href]) => (
                <a key={href} href={href} className="block text-[rgb(var(--rage-muted))] hover:text-primary-color">
                  {label}
                </a>
              ))}
            </nav>
            <div className="mt-8 rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 text-xs leading-6 text-[rgb(var(--rage-muted))]">
              <div className="mb-2 flex items-center gap-2 font-medium text-[rgb(var(--rage-foreground))]">
                <HiCommandLine className="h-4 w-4 text-primary-color" />
                API Base
              </div>
              <div className="font-mono">http://91.208.206.112/api</div>
            </div>
            <div className="mt-3 rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 text-xs leading-6 text-[rgb(var(--rage-muted))]">
              <div className="mb-2 flex items-center gap-2 font-medium text-[rgb(var(--rage-foreground))]">
                <HiCodeBracket className="h-4 w-4 text-primary-color" />
                Dashboard
              </div>
              <div className="font-mono">http://91.208.206.112</div>
            </div>
          </div>
        </aside>
      </div>
    </main>
  );
}
