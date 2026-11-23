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
      ["Setup Script", "#local-hosting"],
      ["Update Script", "#production-deploy"],
      ["Docker Compose", "#production-deploy"],
    ],
  },
  {
    title: "Configuration",
    items: [
      ["Environment Variables", "#configuration"],
      ["Domain and SSL Setup", "#production-deploy"],
      ["Timezone & Formats", "#configuration"],
    ],
  },
  {
    title: "Features",
    items: [
      ["Users", "#users"],
      ["Licenses", "#licenses"],
      ["Server-Sided Variables", "#files-and-variables"],
      ["User Variables", "#files-and-variables"],
      ["Files", "#files-and-variables"],
      ["Ban System", "#security"],
    ],
  },
  {
    title: "Auth & Security",
    items: [
      ["Token Auth", "#security"],
      ["Legacy Auth", "#security"],
      ["Anonymous Access", "#security"],
      ["Device Authentication", "#security"],
      ["Request Signing", "#security"],
      ["Response Signing", "#security"],
    ],
  },
  {
    title: "SDK",
    items: [
      ["Overview", "#sdk-setup"],
      ["C++", "#cplusplus-sdk"],
      ["Python", "#sdk-setup"],
    ],
  },
  {
    title: "API Reference",
    items: [
      ["Overview", "#api-setup"],
      ["Live Status", "#live-status"],
      ["Login", "#client-api"],
      ["License Sign Up", "#client-api"],
      ["Get App Context", "#client-api"],
      ["Download File", "#client-api"],
    ],
  },
  {
    title: "Admin API Reference",
    items: [
      ["Overview", "#admin-api"],
      ["Get User", "#admin-api"],
      ["Get License", "#admin-api"],
      ["Check Credentials", "#admin-api"],
      ["Reset Devices", "#admin-api"],
      ["Get Active Users", "#admin-api"],
      ["Adjust Membership Time", "#admin-api"],
      ["Manage Files", "#admin-api"],
    ],
  },
  {
    title: "RageAuth",
    items: [
      ["Applications", "#applications"],
      ["Resellers", "#resellers"],
      ["Analytics and Logs", "#analytics-and-logs"],
      ["Reseller API", "#reseller-api"],
      ["Loader Integration", "#loader-integration"],
      ["Production Checklist", "#production-checklist"],
      ["Support", "#support"],
    ],
  },
];

const onThisPage = [
  ["What is RageAuth?", "#introduction"],
  ["How it Works", "#how-it-works"],
  ["Quickstart", "#quickstart"],
  ["SDK", "#sdk-setup"],
  ["C++", "#cplusplus-sdk"],
  ["C++ Installation", "#cplusplus-installation"],
  ["C++ Quick Start", "#cplusplus-quick-start"],
  ["C++ Compilation", "#cplusplus-compilation"],
  ["C++ Authentication", "#cplusplus-authentication"],
  ["C++ Operations", "#cplusplus-common-operations"],
  ["C++ Errors", "#cplusplus-error-handling"],
  ["C++ Device Auth", "#cplusplus-device-authentication"],
  ["C++ API", "#cplusplus-api-reference"],
  ["API Setup", "#api-setup"],
  ["Live Status", "#live-status"],
  ["API Commands", "#api-commands"],
  ["Client API", "#client-api"],
  ["Admin API", "#admin-api"],
  ["Security", "#security"],
  ["Support", "#support"],
  ["Production Checklist", "#production-checklist"],
];

const featureRows = [
  [
    "Applications",
    "Create and manage protected apps, API keys, signing keys, and runtime settings.",
  ],
  [
    "Licenses",
    "Generate keys, assign durations, ban/unban licenses, add notes, and bulk manage used or unused keys.",
  ],
  [
    "Users",
    "Register, authenticate, view devices/IPs, reset HWIDs, ban accounts, and adjust membership time.",
  ],
  [
    "Resellers",
    "Give sellers their own panel with key generation, balance, analytics, user lookup, HWID reset, and add-time controls.",
  ],
  [
    "Files",
    "Upload, store, and deliver files with optional encrypted storage.",
  ],
  [
    "Variables",
    "Expose server-side values to apps without shipping them in the loader.",
  ],
  [
    "Webhooks",
    "Register signed outbound hooks for application events. Webhook secrets are encrypted at rest.",
  ],
  [
    "Audit Logs",
    "Record admin and reseller actions for review and incident response.",
  ],
];

const clientEndpoints = [
  ["Initialize context", "GET", "/api/integration/app_context"],
  ["License login", "POST", "/api/integration/auth/login"],
  ["License register", "POST", "/api/integration/sign_up_with_license_code"],
  ["Check session", "GET", "/api/integration/auth/session"],
  ["Logout", "POST", "/api/integration/auth/logout"],
  ["Check blacklist", "POST", "/api/integration/auth/check_blacklist"],
  ["Online users", "GET", "/api/integration/online_users"],
  ["Variables", "GET", "/api/integration/variables"],
  ["User variables", "GET/PUT", "/api/integration/users/me/variables"],
  ["Download file", "GET", "/api/integration/files/{id}/download"],
];

const adminEndpoints = [
  ["Applications", "/api/ui/admin/applications"],
  ["Licenses", "/api/ui/admin/applications/{application_id}/licenses"],
  [
    "License Types",
    "/api/ui/admin/applications/{application_id}/license_types",
  ],
  ["Users", "/api/ui/admin/applications/{application_id}/users"],
  ["Tokens", "/api/ui/admin/applications/{application_id}/tokens"],
  [
    "Subscriptions",
    "/api/ui/admin/applications/{application_id}/subscriptions",
  ],
  ["Resellers", "/api/ui/admin/applications/{application_id}/resellers"],
  [
    "Seller Settings",
    "/api/ui/admin/applications/{application_id}/seller_settings",
  ],
  ["Sessions", "/api/ui/admin/applications/{application_id}/sessions"],
  ["Webhooks", "/api/ui/admin/applications/{application_id}/webhooks"],
  ["Logs", "/api/ui/admin/applications/{application_id}/logs"],
  ["Audit Logs", "/api/ui/admin/applications/{application_id}/audit_logs"],
];

const apiFamilies = [
  [
    "Public Status API",
    "/api/status",
    "Public live health for websites and status widgets. No authentication required.",
  ],
  [
    "Integration API",
    "/api/integration",
    "Loaders, desktop apps, and SDK clients. Uses x-api-key and x-api-secret, plus session tokens for user calls.",
  ],
  [
    "Admin API",
    "/api/admin",
    "Trusted backend automation only. Never ship admin keys in a loader or desktop app.",
  ],
  [
    "UI Admin API",
    "/api/ui/admin",
    "RageAuth dashboard API. Uses dashboard login tokens.",
  ],
  [
    "Reseller API",
    "/api/reseller",
    "Reseller panel API. Uses reseller tokens and seller permissions.",
  ],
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
    <section
      id={id}
      className="scroll-mt-24 border-b border-[rgb(var(--rage-border))] py-10 last:border-b-0"
    >
      <h2 className="mb-4 text-2xl font-semibold text-[rgb(var(--rage-foreground))]">
        {title}
      </h2>
      <div className="space-y-4 text-sm leading-7 text-[rgb(var(--rage-muted))]">
        {children}
      </div>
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
            <tr
              key={row.join(":")}
              className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
            >
              <td className="w-48 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                {row[0]}
              </td>
              <td className="w-24 px-4 py-3 font-mono text-xs text-primary-color">
                {row[1]}
              </td>
              <td className="px-4 py-3 font-mono text-xs text-[rgb(var(--rage-muted))]">
                {row[2]}
              </td>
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
            <BrandLogo
              markClassName="h-10 w-10"
              textClassName="text-lg"
              priority
            />
            <span className="hidden rounded-md border border-[rgb(var(--rage-border))] px-2 py-1 text-xs text-[rgb(var(--rage-muted))] sm:inline-flex">
              Docs
            </span>
          </Link>
          <div className="hidden h-9 min-w-[18rem] items-center justify-between rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 text-xs text-[rgb(var(--rage-muted))] md:flex">
            <span>Search documentation</span>
            <span className="rounded border border-[rgb(var(--rage-border))] px-1.5 py-0.5 font-mono">
              CTRL K
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/app/admin/users"
              className="rounded-md border border-[rgb(var(--rage-border))] px-3 py-2 text-sm hover:bg-primary-color/10"
            >
              Admin
            </Link>
            <Link
              href="/reseller/login"
              className="rounded-md bg-primary-color px-3 py-2 text-sm text-white hover:bg-primary-color-focus"
            >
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
                <div className="mb-2 text-xs font-semibold uppercase text-[rgb(var(--rage-muted))]">
                  {group.title}
                </div>
                <div className="space-y-1">
                  {group.items.map(([label, href]) => (
                    <a
                      key={`${group.title}:${label}:${href}`}
                      href={href}
                      className="flex items-center justify-between rounded-md px-2 py-1.5 text-[rgb(var(--rage-muted))] hover:bg-primary-color/10 hover:text-[rgb(var(--rage-foreground))]"
                    >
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
            <h1 className="max-w-3xl text-4xl font-semibold leading-tight md:text-5xl">
              RageAuth is a self-hosted platform for desktop apps.
            </h1>
            <p className="mt-4 max-w-3xl text-base leading-8 text-[rgb(var(--rage-muted))]">
              Built from the developer source documentation and extended for the
              RageAuth dashboard, client API, admin API, reseller panel, SDKs,
              secure loader integration, and production deployment.
            </p>
            <div className="mt-6 grid gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiShieldCheck className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Protected Client API</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">
                  Session auth, request signing, response signing, device
                  checks, and blacklist checks.
                </p>
              </div>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiKey className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Licensing System</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">
                  Duration keys, lifetime keys, notes, bans, license types, bulk
                  generation, and reseller ownership.
                </p>
              </div>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <HiUserGroup className="mb-3 h-5 w-5 text-primary-color" />
                <div className="font-medium">Seller Panel</div>
                <p className="mt-1 text-xs leading-5 text-[rgb(var(--rage-muted))]">
                  Reseller balance, generation limits, user visibility controls,
                  analytics, HWID reset, and add-time controls.
                </p>
              </div>
            </div>
          </div>

          <Section id="introduction" title="What is RageAuth?">
            <p>
              RageAuth is a self-hosted platform for desktop apps. It gives you
              a backend, admin panel, reseller panel, SDK/client API, and secure
              loader integration for software that needs controlled access.
            </p>
            <ul className="list-disc space-y-1 pl-5">
              <li>Manage users, subscriptions, and licenses.</li>
              <li>Host files for your project.</li>
              <li>
                Protect your app with authorization, device checks, request
                signing, response signing, and encryption.
              </li>
            </ul>
            <p>
              Your loader or desktop application should only call the client
              Integration API. Admin API keys, dashboard credentials, reseller
              credentials, and management tokens must stay on trusted servers.
            </p>
          </Section>

          <Section id="how-it-works" title="How it Works">
            <div id="architecture" className="grid gap-3 md:grid-cols-2">
              {[
                [
                  "Application",
                  "Your loader or desktop application calls the RageAuth client API to initialize, log in, redeem licenses, check sessions, and download allowed files.",
                ],
                [
                  "Frontend Service",
                  "The web panel is the operator interface for admins and resellers. It talks to the backend API and never replaces server-side enforcement.",
                ],
                [
                  "Backend Service",
                  "The backend validates app keys, user credentials, licenses, sessions, device IDs, IP/HWID bans, request signatures, and response signatures.",
                ],
                [
                  "Background Worker",
                  "Longer tasks such as bulk license generation, bulk deletes, file encryption work, and queued jobs run outside the request path.",
                ],
              ].map(([title, copy]) => (
                <div
                  key={title}
                  className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4"
                >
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
              <li>
                Start PostgreSQL, Redis, the backend on port 8500, and the
                frontend on port 3500.
              </li>
              <li>
                Open the admin panel and log in with your configured admin
                credentials.
              </li>
              <li>
                Create an application, then copy the application API key and
                secret.
              </li>
              <li>
                Copy the request signing key, response signing key, and file
                encryption key from the application API page.
              </li>
              <li>Create a license type, then generate licenses.</li>
              <li>
                Connect your loader through an SDK or direct REST calls using
                only the Integration API.
              </li>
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
              RageAuth includes SDK/client code in the repo for Python, C++, and
              the hardened Windows .NET loader. The Python and C++ clients still
              expose the compatibility class name `AuthgateAPI`; treat it as the
              RageAuth SDK client until the class names are fully rebranded.
            </p>
            <p>Required values from the admin application API page:</p>
            <ul className="list-disc space-y-1 pl-5">
              <li>
                `base_url`: your Integration API URL, normally
                `https://your-domain.com/api/integration`.
              </li>
              <li>
                `api_key` and `api_secret`: application credentials, not admin
                credentials.
              </li>
              <li>
                `files_encryption_key`: base64 AES key used when downloading
                encrypted files.
              </li>
              <li>
                `request_signing_key`: base64 HMAC key used to sign client
                requests when request signing is enabled.
              </li>
              <li>
                `response_signing_key`: base64 HMAC key used to verify server
                responses when response signing is enabled.
              </li>
            </ul>
            <p>
              Never place dashboard credentials, admin API keys, reseller
              passwords, database credentials, or server secrets in a
              distributed SDK client. A loader should only contain the
              application-level Integration API values.
            </p>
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
            <div id="cplusplus-sdk" className="scroll-mt-24 space-y-4">
              <h3 className="text-xl font-semibold text-[rgb(var(--rage-foreground))]">
                C++ SDK
              </h3>
              <p>
                The RageAuth C++ SDK is a drop-in C++17 client library for
                trusted desktop integrations. For distributed loaders, use the
                secure gateway SDK in{" "}
                <span className="font-mono text-[rgb(var(--rage-foreground))]">
                  loader/rageauth-loader-gateway-sdk
                </span>
                . It talks only to the loader gateway and never contains the
                RageAuth API key, API secret, signing keys, file encryption key,
                or admin key.
              </p>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <div className="mb-2 font-medium text-[rgb(var(--rage-foreground))]">
                  Values to send to the loader developer
                </div>
                <CodeBlock>{`Gateway URL: https://api.ragebyte.xyz/loader-gateway
Loader version: 1.0.0
C++ SDK: loader/rageauth-loader-gateway-sdk/rageauth_loader_gateway.hpp
Example: loader/rageauth-loader-gateway-sdk/example.cpp

Do not send:
API key, API secret, files encryption key, request signing key,
response signing key, admin API key, database credentials, or gateway secrets.`}</CodeBlock>
              </div>
              <div id="cplusplus-installation" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Installation
                </h4>
                <ol className="list-decimal space-y-1 pl-5">
                  <li>
                    Copy `rageauth_loader_gateway.hpp` into your C++ project.
                  </li>
                  <li>
                    Include `rageauth_loader_gateway.hpp` in your loader code.
                  </li>
                  <li>
                    Link your executable against libcurl and include
                    nlohmann/json.
                  </li>
                </ol>
                <div>
                  <div className="mb-2 font-medium text-[rgb(var(--rage-foreground))]">
                    Requirements
                  </div>
                  <ul className="list-disc space-y-1 pl-5">
                    <li>C++17 or higher.</li>
                    <li>libcurl for HTTP requests.</li>
                    <li>nlohmann/json for JSON parsing.</li>
                  </ul>
                </div>
                <CodeBlock>{`# Folder layout
loader/rageauth-loader-gateway-sdk/
  rageauth_loader_gateway.hpp   # Header-only loader gateway SDK
  example.cpp                   # Minimal loader example
  README.md                     # Integration notes`}</CodeBlock>
                <CodeBlock>{`# Ubuntu/Debian
sudo apt-get install libcurl4-openssl-dev nlohmann-json3-dev

# macOS
brew install curl nlohmann-json

# Windows with vcpkg
vcpkg install curl nlohmann-json`}</CodeBlock>
              </div>
              <div id="cplusplus-quick-start" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Quick Start
                </h4>
                <p>
                  The loader receives only the gateway URL and loader version.
                  All RageAuth secrets stay on the server in the gateway Docker
                  environment.
                </p>
                <CodeBlock>{`#include "rageauth_loader_gateway.hpp"
#include <iostream>

int main() {
    rageauth_loader_gateway::Client client({
        "https://api.ragebyte.xyz/loader-gateway",
        "1.0.0",
        "",
        15
    });

    try {
        rageauth_loader_gateway::HardwareIds hardware{
            "stable-machine-hwid",
            "stable-gpu-hwid"
        };

        auto login = client.login("rage-license-key", hardware);
        auto presence = client.heartbeat(hardware);
        auto session = client.check_session(hardware);
        auto result = client.protected_action(hardware);
        client.logout(hardware);
    } catch (const rageauth_loader_gateway::GatewayError& error) {
        std::cerr << "Auth failed: " << error.what() << std::endl;
    }

    return 0;
}`}</CodeBlock>
              </div>
              <div id="cplusplus-compilation" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Compilation
                </h4>
                <CodeBlock>{`# Using g++
g++ -std=c++17 example.cpp -o rageauth-loader -lcurl`}</CodeBlock>
                <CodeBlock>{`# Using CMake
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(nlohmann_json REQUIRED)

add_executable(rageauth-loader example.cpp)
target_link_libraries(
    rageauth-loader
    CURL::libcurl
    nlohmann_json::nlohmann_json
)`}</CodeBlock>
              </div>
              <div id="cplusplus-authentication" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Authentication Strategies
                </h4>
                <p>The SDK supports license-only client authentication.</p>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  TokenAuthStrategy (Recommended)
                </div>
                <p>
                  `TokenAuthStrategy` gets a session token on login and can
                  refresh it when the SDK has reusable credentials.
                </p>
                <CodeBlock>{`// License-key login
auto auth = std::make_unique<authgate::TokenAuthStrategy>(
    "",
    "",
    "LICENSE-CODE"
);
client.login(std::move(auth));

// Device-authenticated license login
auto auth = std::make_unique<authgate::TokenAuthStrategy>(
    "",
    "",
    "LICENSE-CODE",
    "stable-device-hwid"
);
client.login(std::move(auth));`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  LegacyAuthStrategy
                </div>
                <p>
                  `LegacyAuthStrategy` sends credentials with every request. In
                  RageAuth it should only be used with `x-api-license-code` for
                  compatibility with older license-code clients.
                </p>
                <CodeBlock>{`// Legacy license auth, only for compatibility
auto auth = std::make_unique<authgate::LegacyAuthStrategy>(
    "",
    "",
    "LICENSE-CODE",
    "stable-device-hwid"
);
client.login(std::move(auth));`}</CodeBlock>
              </div>
              <div id="cplusplus-common-operations" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Common Operations
                </h4>
                <p>
                  `get_app_context()` returns the application, public server
                  variables, available files, authenticated user, membership
                  state, and server time.
                </p>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  Check Membership Status
                </div>
                <CodeBlock>{`// Check membership status
authgate::AppContext context = client.get_app_context();

if (context.user.has_value() && context.user->membership.is_active) {
    // User can continue into the protected app.
} else {
    // Block access or show upgrade flow.
}`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  Show Remaining Time
                </div>
                <p>
                  `active_until` is the UTC time the membership expires. Compare
                  it against `context.server_time`, not the local device clock,
                  so the loader is not affected by clock tampering.
                </p>
                <CodeBlock>{`// Show remaining membership time using server time
authgate::AppContext context = client.get_app_context();
const auto& membership = context.user->membership;

if (membership.is_lifetime) {
    std::cout << "Lifetime access\\n";
} else if (membership.active_until.has_value()) {
    std::cout << "Active until: "
              << membership.active_until.value()
              << " (server time: " << context.server_time << ")\\n";
}`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  First License Use
                </div>
                <CodeBlock>{`// First valid license login creates the license user automatically.
auto auth = std::make_unique<authgate::TokenAuthStrategy>(
    "",
    "",
    "LICENSE-CODE",
    "stable-device-hwid"
);
client.login(std::move(auth));`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  Access Server Variables
                </div>
                <CodeBlock>{`// Read server-sided variables from app context
authgate::AppContext context = client.get_app_context();

for (const auto& variable : context.application.variables) {
    std::cout << variable.name << ": " << variable.value << "\\n";
}`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  User Variables
                </div>
                <CodeBlock>{`// User variables
authgate::UserVariable saved = client.set_user_variable("theme", "dark");

std::optional<authgate::UserVariable> theme = client.get_user_variable("theme");
if (theme.has_value()) {
    std::cout << theme->name << ": " << theme->value << "\\n";
}

std::vector<authgate::UserVariable> variables = client.get_all_user_variables();
for (const auto& variable : variables) {
    std::cout << variable.name << ": " << variable.value << "\\n";
}`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  Download Files
                </div>
                <p>
                  To download an encrypted file, first read the files from
                  `get_app_context()`, then call `download_file`. The SDK
                  decrypts AES-GCM files when `decrypt` is `true`.
                </p>
                <CodeBlock>{`authgate::AppContext context = client.get_app_context();

for (const auto& file : context.application.files) {
    std::cout << file.name << " => " << file.id << "\\n";
}

std::vector<uint8_t> bytes = client.download_file(
    "file-uuid-from-context",
    true,
    "downloaded.bin"
);

std::cout << "Downloaded " << bytes.size() << " bytes\\n";`}</CodeBlock>
              </div>
              <div id="cplusplus-error-handling" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Error Handling
                </h4>
                <p>
                  The SDK raises specific exception types. Treat authentication,
                  authorization, signature, and validation failures as hard
                  failures inside the loader.
                </p>
                <CodeBlock>{`try {
    client.get_app_context();

} catch (const authgate::AuthenticationError& error) {
    std::cerr << "Authentication failed: wrong credentials, expired token, or not logged in\\n";

} catch (const authgate::AuthorizationError& error) {
    std::string code = error.get_error_code();
    if (code == "BANNED") {
        std::cerr << "Account banned\\n";
    } else if (code == "INACTIVE_MEMBERSHIP") {
        std::cerr << "Membership expired\\n";
    } else {
        std::cerr << "Access denied: " << code << "\\n";
    }

} catch (const authgate::ValidationError& error) {
    for (const auto& [field, message] : error.get_validation_errors()) {
        std::cerr << field << ": " << message << "\\n";
    }

} catch (const authgate::ResponseSignatureError& error) {
    std::cerr << "Response signature failed verification\\n";

} catch (const authgate::NetworkError& error) {
    std::cerr << "Connection failed: " << error.what() << "\\n";

} catch (const authgate::AuthgateApiError& error) {
    std::cerr << "RageAuth API error: " << error.what() << "\\n";
}`}</CodeBlock>
              </div>
              <div id="cplusplus-device-authentication" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Device Authentication
                </h4>
                <p>
                  If device authentication is enabled for the application, pass
                  a stable `hardware_id` during license login. Use a composite
                  device fingerprint that remains stable across normal reboots
                  and updates.
                </p>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  During Login
                </div>
                <CodeBlock>{`// Login with device authentication
std::string hardwareId = "stable-device-hwid";

auto auth = std::make_unique<authgate::TokenAuthStrategy>(
    "",
    "",
    "LICENSE-CODE",
    hardwareId
);
client.login(std::move(auth));`}</CodeBlock>
                <div className="font-medium text-[rgb(var(--rage-foreground))]">
                  License Registration
                </div>
                <CodeBlock>{`// Explicit license-code registration is optional.
// Normal /auth/login also creates the license user on first valid use.
std::string hardwareId = "stable-device-hwid";
authgate::User user =
    client.sign_up_with_license_code("LICENSE-CODE", hardwareId);`}</CodeBlock>
              </div>
              <div id="cplusplus-api-reference" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  C++ API Reference
                </h4>
                <CodeBlock>{`authgate::AuthgateAPI(
    const std::string& base_url,              // RageAuth Integration API URL
    const std::string& api_key,               // Application API key
    const std::string& api_secret,            // Application API secret
    const std::string& files_encryption_key,  // Base64 file encryption key
    const std::string& request_signing_key,   // Base64 request signing key
    bool request_signing_enabled,
    const std::string& response_signing_key,  // Base64 response signing key
    bool response_signing_enabled,
    bool verify_ssl = true                    // Set false only for local/self-signed tests
)`}</CodeBlock>
                <ul className="list-disc space-y-1 pl-5">
                  <li>
                    `void login(std::unique_ptr&lt;AuthStrategy&gt;
                    auth_strategy)`: authenticate with a license-code token or
                    legacy license strategy.
                  </li>
                  <li>`void logout()`: clear the active SDK session.</li>
                  <li>
                    `AppContext get_app_context()`: fetch app, file, variable,
                    user, membership, and server-time data.
                  </li>
                  <li>
                    `User sign_up_with_license_code(const std::string&amp; code,
                    const std::string&amp; hardware_id = &quot;&quot;)`: create
                    an account from a license code.
                  </li>
                  <li>
                    `std::vector&lt;uint8_t&gt; download_file(...)`: download
                    and optionally decrypt a protected file.
                  </li>
                  <li>
                    `std::optional&lt;UserVariable&gt; get_user_variable(const
                    std::string&amp; name)`: get one user variable.
                  </li>
                  <li>
                    `UserVariable set_user_variable(const std::string&amp; name,
                    const std::string&amp; value)`: create or update a user
                    variable.
                  </li>
                  <li>
                    `std::vector&lt;UserVariable&gt; get_all_user_variables()`:
                    list all user variables.
                  </li>
                </ul>
                <CodeBlock>{`struct Variable {
    std::string name;
    std::string value;
};

struct UserVariable {
    std::string name;
    std::string value;
};

struct File {
    std::string id;
    std::string name;
    std::string mime_type;
    bool is_encrypted;
};

struct Application {
    std::string id;
    std::string name;
    std::vector<Variable> variables;
    std::vector<File> files;
};

struct Membership {
    bool is_active;
    bool is_lifetime;
    std::optional<std::string> active_until;  // ISO 8601 UTC, empty if lifetime/none
};

struct User {
    std::string id;
    std::string username;
    Membership membership;
};

struct AppContext {
    Application application;
    std::optional<User> user;
    std::string server_time;  // ISO 8601 UTC, anchor for active_until
};`}</CodeBlock>
              </div>
              <div id="cplusplus-complete-example" className="space-y-4">
                <h4 className="text-lg font-semibold text-[rgb(var(--rage-foreground))]">
                  Complete Example
                </h4>
                <CodeBlock>{`#include "authgate_api.hpp"
#include <iostream>
#include <memory>

int main() {
    authgate::AuthgateAPI client(
        "http://91.208.206.112/api/integration",
        "api-key",
        "api-secret",
        "file-encryption-key",
        "request-signing-key",
        true,
        "response-signing-key",
        true,
        false
    );

    try {
        auto auth = std::make_unique<authgate::TokenAuthStrategy>(
            "",
            "",
            "LICENSE-CODE",
            "stable-device-hwid"
        );
        client.login(std::move(auth));

        authgate::AppContext context = client.get_app_context();

        if (context.user.has_value() &&
            context.user->membership.is_active) {
            std::cout << "Welcome to " << context.application.name << "\\n";

            if (!context.application.files.empty()) {
                client.download_file(
                    context.application.files[0].id,
                    true,
                    "config.bin"
                );
            }
        } else {
            std::cout << "No active membership\\n";
        }

    } catch (const authgate::AuthenticationError& error) {
        std::cerr << "Login failed: " << error.what() << "\\n";
        return 1;
    } catch (const authgate::AuthorizationError& error) {
        std::cerr << "Access denied: " << error.get_error_code() << "\\n";
        return 1;
    } catch (const authgate::AuthgateApiError& error) {
        std::cerr << "Error: " << error.what() << "\\n";
        return 1;
    }

    return 0;
}`}</CodeBlock>
              </div>
              <div className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4">
                <div className="mb-2 font-medium text-[rgb(var(--rage-foreground))]">
                  C++ integration notes
                </div>
                <ul className="list-disc space-y-1 pl-5">
                  <li>
                    Use token auth for new loaders. Legacy auth only attaches
                    credentials to each request and should be avoided for new
                    production clients.
                  </li>
                  <li>
                    Use a stable HWID generated from multiple device traits. Do
                    not use a random value that changes every launch.
                  </li>
                  <li>
                    The Integration API supports GPU HWID as `gpu_hardware_id`.
                    The current C++ compatibility SDK accepts `hardware_id`; add
                    GPU HWID through a SDK update or direct signed REST call if
                    you require GPU binding in C++ today.
                  </li>
                  <li>
                    Leave SSL verification enabled in production. Only disable
                    it for local testing against self-signed certificates.
                  </li>
                  <li>
                    Handle `BANNED`, `INACTIVE_MEMBERSHIP`, validation errors,
                    and response signature failures as hard failures in your
                    loader.
                  </li>
                </ul>
              </div>
            </div>
            <CodeBlock>{`# Hardened .NET loader setup
copy loader\\secure-loader-dotnet\\secure-loader.example.json loader\\secure-loader-dotnet\\secure-loader.json

.\\.local-tools\\dotnet-sdk\\dotnet.exe run ^
  --project .\\loader\\secure-loader-dotnet\\RageAuth.SecureLoader.csproj ^
  -- --config .\\loader\\secure-loader-dotnet\\secure-loader.json --license --no-launch`}</CodeBlock>
          </Section>

          <Section id="api-setup" title="API Setup">
            <p>
              Use the Integration API from your loader or SDK. Use Admin API, UI
              Admin API, and privileged reseller actions only from trusted
              servers or authenticated dashboards.
            </p>
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[50rem] text-left text-sm">
                <tbody>
                  {apiFamilies.map(([name, path, detail]) => (
                    <tr
                      key={name}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="w-44 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                        {name}
                      </td>
                      <td className="w-44 px-4 py-3 font-mono text-xs text-primary-color">
                        {path}
                      </td>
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

# License/device headers when enabled
x-api-license-code: <license_code>
x-hardware-id: <hardware_id>
x-gpu-hardware-id: <gpu_hardware_id>`}</CodeBlock>
            <p>
              When request signing is enabled, the SDK adds nonce, timestamp,
              and HMAC signature headers automatically. When response signing is
              enabled, the SDK rejects tampered or spoofed responses.
            </p>
          </Section>

          <Section id="live-status" title="Live Status API">
            <p>
              Public websites can display the current state of RageAuth, its
              database and session services, the dashboard, and both loader
              gateways without using an API key.
            </p>
            <CodeBlock>{`GET https://api.ragebyte.xyz/api/status

# No Authorization header, API key, or signature is required.`}</CodeBlock>
            <CodeBlock>{`const response = await fetch(
  "https://api.ragebyte.xyz/api/status",
  { headers: { Accept: "application/json" } }
);

if (!response.ok) {
  throw new Error("Treat the status as a major outage");
}

const status = await response.json();
console.log(status.status, status.components);`}</CodeBlock>
            <p>
              The overall value is `operational`, `maintenance`, `degraded`, or
              `major_outage`. Poll according to `refresh_after_seconds`; a
              timeout or unreachable endpoint must be treated as a major outage.
              The full integration contract is maintained in{" "}
              <span className="font-mono text-[rgb(var(--rage-foreground))]">
                docs/public-status-api.md
              </span>
              .
            </p>
          </Section>

          <Section id="api-commands" title="API Commands">
            <p>
              These examples use the public deployment URL. Replace keys, IDs,
              and tokens with values from your application.
            </p>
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

# Check authenticated session
curl -X GET http://91.208.206.112/api/integration/auth/session ^
  -H "x-api-key: <application_api_key>" ^
  -H "x-api-secret: <application_api_secret>" ^
  -H "Authorization: Bearer <session_token>"`}</CodeBlock>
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
            <p>
              For LAN testing, bind both services to `0.0.0.0` and access them
              through your machine IP.
            </p>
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
              Production should run behind TLS, with real secrets, restricted
              CORS origins, trusted hostnames, Redis-backed rate limits, and a
              database backup plan. Do not expose development secrets or
              wildcard CORS in production.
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
                    [
                      "REDIS_URL",
                      "Redis database used for sessions and rate limits.",
                    ],
                    [
                      "SECRET_KEY",
                      "JWT signing secret for admin and reseller tokens.",
                    ],
                    [
                      "SECRET_CRYPTO_MASTER_KEY_B64",
                      "AES-GCM key for encrypted stored secrets.",
                    ],
                    [
                      "FILE_CRYPTO_MASTER_KEY_B64",
                      "Master key for application file encryption keys.",
                    ],
                    [
                      "RATE_LIMIT_*",
                      "Per-minute request limits for auth, write, and general traffic.",
                    ],
                  ].map(([name, detail]) => (
                    <tr
                      key={name}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-primary-color">
                        {name}
                      </td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="applications" title="Applications">
            <p>
              An application is the security boundary for one protected product.
              Each app has an API key, API secret, admin API key, file
              encryption key, request signing key, response signing key, and
              settings for token auth, legacy auth, anonymous access, and device
              authentication.
            </p>
          </Section>

          <Section id="licenses" title="Licenses">
            <p>
              Licenses can be credentials licenses or upgrade/redeem keys. They
              can have a finite duration or lifetime access. Admins can generate
              keys, assign license types, add notes, ban/unban keys, delete
              keys, and bulk extend or delete unused keys.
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
              Users authenticate through unique license keys from the loader.
              RageAuth tracks memberships, devices, known IPs, active sessions,
              last login, and remaining time.
            </p>
          </Section>

          <Section id="resellers" title="Resellers">
            <p>
              Admins can create reseller accounts with key limits and balance.
              Seller settings control default license type, max keys per
              generation, cost per key, HWID reset permission, add-time
              permission, and whether resellers can view HWIDs or IPs.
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
              Files can be uploaded and optionally stored encrypted. Variables
              are app-wide values your client can fetch without hardcoding them
              in the loader. Use variables for runtime configuration, not for
              secrets that must remain server-only.
            </p>
          </Section>

          <Section id="analytics-and-logs" title="Analytics and Logs">
            <p>
              Admin analytics include license totals, user totals, active users,
              daily activity, reseller performance, and user security details.
              App logs and audit logs give operators a trail of application
              events and admin/reseller actions.
            </p>
          </Section>

          <Section id="security" title="Security">
            <p>
              RageAuth includes token sessions, request signing, response
              signing, device authentication with HWID and GPU HWID storage,
              IP/HWID/user/license bans, whitelist rules, rate limiting,
              security headers, request size limits, encrypted file storage,
              encrypted webhook secrets, and production startup checks for weak
              secrets.
            </p>
            <p>
              For production, enable TLS, pin the expected certificate/public
              key in your loader, rotate keys after exposure, and keep admin
              credentials out of distributed binaries.
            </p>
          </Section>

          <Section id="client-api" title="Client API">
            <EndpointTable rows={clientEndpoints} />
            <p>
              The client API uses `x-api-key` and `x-api-secret` headers.
              Protected user calls also use `Authorization: Bearer
              &lt;session_token&gt;`.
            </p>
          </Section>

          <Section id="admin-api" title="Admin API">
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[42rem] text-left text-sm">
                <tbody>
                  {adminEndpoints.map(([name, path]) => (
                    <tr
                      key={name}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="w-52 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                        {name}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[rgb(var(--rage-muted))]">
                        {path}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="reseller-api" title="Reseller API">
            <p>
              Reseller endpoints are scoped to the authenticated reseller. They
              cannot access other reseller accounts or admin-only application
              settings.
            </p>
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
                <li>
                  Generate a stable hardware ID from multiple machine traits and
                  a separate stable GPU hardware ID. Both are required.
                </li>
                <li>
                  Send the license, HWID, GPU HWID, and loader version to
                  `https://api.ragebyte.xyz/loader-gateway/auth/login`.
                </li>
                <li>
                  Let the SDK keep the returned gateway session and proof key in
                  private memory; do not expose or log either value.
                </li>
                <li>
                  Send `Authorization: Bearer &lt;session&gt;` on gateway
                  protected calls with the same HWID/GPU HWID and loader
                  version.
                </li>
                <li>
                  Keep the managed 20-second presence heartbeat enabled. The
                  server marks the session offline after 75 seconds without a
                  valid heartbeat.
                </li>
                <li>
                  Never trust loader-side checks alone; enforce access on the
                  gateway/backend.
                </li>
              </ol>
              <CodeBlock>{`POST /loader-gateway/auth/login
{
  "license": "rage-your-license-key",
  "hardware_id": "stable-machine-hwid",
  "gpu_hardware_id": "stable-gpu-hwid",
  "loader_version": "1.0.0"
}

POST /loader-gateway/auth/session
Authorization: Bearer <gateway-session>

POST /loader-gateway/presence/heartbeat
Authorization: Bearer <gateway-session>

POST /loader-gateway/auth/logout
Authorization: Bearer <gateway-session>`}</CodeBlock>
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
                <li
                  key={item}
                  className="flex gap-2 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-2"
                >
                  <HiArrowRight className="mt-1 h-4 w-4 shrink-0 text-primary-color" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </Section>

          <Section id="support" title="Support">
            <p>
              For a loader or external frontend, start with the SDK section, API
              setup, client API table, and admin API table on this page. Keep
              client credentials separate from admin credentials and use the
              reseller API only from the reseller panel or trusted seller tools.
            </p>
            <p>
              When debugging, check `/api/health`, verify the application API
              key and secret, confirm the license has time remaining, and review
              the dashboard audit logs for failed authentication, blacklist, or
              signature events.
            </p>
          </Section>

          <Section id="reference" title="Full Feature Reference">
            <div className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[42rem] text-left text-sm">
                <tbody>
                  {featureRows.map(([name, detail]) => (
                    <tr
                      key={name}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="w-52 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                        {name}
                      </td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p>
              For a raw API reference maintained in the repo, see{" "}
              <span className="font-mono text-[rgb(var(--rage-foreground))]">
                docs/rageauth-api-reference.md
              </span>
              .
            </p>
          </Section>
        </article>

        <aside className="hidden py-8 xl:block">
          <div className="sticky top-20 border-l border-[rgb(var(--rage-border))] pl-6">
            <div className="mb-3 text-xs font-semibold uppercase text-[rgb(var(--rage-muted))]">
              On This Page
            </div>
            <nav className="space-y-2 text-sm">
              {onThisPage.map(([label, href]) => (
                <a
                  key={href}
                  href={href}
                  className="block text-[rgb(var(--rage-muted))] hover:text-primary-color"
                >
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
