import Link from "next/link";
import {
  HiArrowLeft,
  HiCheckCircle,
  HiCodeBracket,
  HiExclamationTriangle,
  HiKey,
  HiLockClosed,
  HiShieldCheck,
} from "react-icons/hi2";
import { BrandLogo } from "@/components/brand-logo";

const operations = [
  [
    "Loader state",
    "check_loader_status()",
    "Signed online, update, or offline state",
  ],
  [
    "License login",
    "login(...) ",
    "Challenge, device proof, and encrypted login",
  ],
  [
    "Membership",
    "check_session(...) ",
    "Live duration and authorization recheck",
  ],
  [
    "App context",
    "fetch_context(...) ",
    "App variables, file metadata, user, and membership",
  ],
  [
    "User values",
    "list/get/set_user_variable",
    "Encrypted user-scoped settings",
  ],
  [
    "Presence",
    "heartbeat(...) ",
    "Online state and optional signed maintenance notice",
  ],
  [
    "Authorization",
    "protected_action(...) ",
    "One-use server-held operation ticket",
  ],
  [
    "Protected download",
    "download_artifact_to(...) ",
    "Ticketed, signed, and hash-verified artifact download",
  ],
  [
    "File ID download",
    "download_file_to(...) ",
    "Application-scoped, signed, encrypted dashboard file download",
  ],
  ["Logout", "logout(...) ", "Server revocation and local key erasure"],
];

const errors = [
  [
    "RA2-001",
    "Loader update or offline",
    "Wait for the verified operator message.",
  ],
  [
    "RA2-002",
    "Verified connection unavailable",
    "Check connectivity; keep TLS checks enabled.",
  ],
  ["RA2-101", "License not found", "Check the exact key and application."],
  [
    "RA2-102",
    "Membership inactive",
    "The key is expired, frozen, banned, or not active yet.",
  ],
  ["RA2-103", "Machine mismatch", "Request a machine HWID reset."],
  ["RA2-104", "GPU mismatch", "Request a separate GPU ID reset."],
  ["RA2-105", "Device-key mismatch", "Use the signed device recovery process."],
  [
    "RA2-106",
    "Wrong application",
    "Use the SDK build issued for this product.",
  ],
  ["RA2-107", "Unsupported loader", "Install the current signed loader."],
  ["RA2-201", "Rate limited", "Wait before trying again."],
  ["RA2-202", "Session expired", "Enter the same license again."],
  [
    "RA2-301",
    "Protected artifact unavailable",
    "Retry only when the operator confirms the artifact is online.",
  ],
  [
    "RA2-401",
    "Cryptographic verification failed",
    "Stop; do not bypass TLS or signature checks.",
  ],
  [
    "RA2-402",
    "Authenticated schema rejected",
    "Stop and report the support ID.",
  ],
  ["RA2-501", "Service error", "Retry only when the SDK marks it retryable."],
];

const endpoints = [
  "/v2/loader/status",
  "/v2/auth/challenge",
  "/v2/auth/login",
  "/auth/session",
  "/v2/protected/context",
  "/v2/protected/user-variables/list",
  "/v2/protected/user-variables/set",
  "/presence/heartbeat",
  "/v2/auth/rotate",
  "/v2/protected/action",
  "/v2/protected/files/download",
  "/v2/artifact/redeem",
  "/v2/artifact/chunk",
  "/auth/logout",
];

function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-elevated))] p-4 text-xs leading-6 text-[rgb(var(--rage-foreground))]">
      <code>{children}</code>
    </pre>
  );
}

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
      <h2 className="mb-4 text-2xl font-semibold">{title}</h2>
      <div className="space-y-4 text-sm leading-7 text-[rgb(var(--rage-muted))]">
        {children}
      </div>
    </section>
  );
}

export default function V2ClientApiDocumentationPage() {
  return (
    <main className="min-h-screen bg-[rgb(var(--rage-bg))] text-[rgb(var(--rage-foreground))]">
      <header className="sticky top-0 z-30 border-b border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-bg))]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[90rem] items-center justify-between gap-4 px-4 py-3 md:px-6">
          <Link href="/documentation" className="flex items-center gap-3">
            <BrandLogo
              markClassName="h-10 w-10"
              textClassName="text-lg"
              priority
            />
            <span className="hidden text-xs text-[rgb(var(--rage-muted))] sm:inline">
              V2 Client API
            </span>
          </Link>
          <Link
            href="/documentation"
            className="inline-flex items-center gap-2 rounded-md border border-[rgb(var(--rage-border))] px-3 py-2 text-sm hover:bg-primary-color/10"
          >
            <HiArrowLeft className="h-4 w-4" />
            All documentation
          </Link>
        </div>
      </header>

      <div className="mx-auto grid max-w-[90rem] grid-cols-1 gap-8 px-4 md:px-6 lg:grid-cols-[15rem_minmax(0,1fr)] xl:grid-cols-[15rem_minmax(0,1fr)_14rem]">
        <aside className="hidden border-r border-[rgb(var(--rage-border))] py-8 lg:block">
          <nav className="sticky top-20 space-y-1 pr-5 text-sm">
            {[
              ["Overview", "#overview"],
              ["Public values", "#public-values"],
              ["C++ setup", "#cpp-setup"],
              ["Duration", "#duration"],
              ["Context", "#context"],
              ["File downloads", "#file-downloads"],
              ["User variables", "#user-variables"],
              ["Errors", "#errors"],
              ["Wire security", "#wire-security"],
              ["Boundaries", "#boundaries"],
            ].map(([label, href]) => (
              <a
                key={href}
                href={href}
                className="block rounded-md px-2 py-1.5 text-[rgb(var(--rage-muted))] hover:bg-primary-color/10 hover:text-[rgb(var(--rage-foreground))]"
              >
                {label}
              </a>
            ))}
          </nav>
        </aside>

        <article className="min-w-0 py-8 lg:px-4">
          <div className="mb-8">
            <div className="mb-4 inline-flex items-center gap-2 text-sm font-medium text-primary-color">
              <HiShieldCheck className="h-5 w-5" />
              Official V2 contract
            </div>
            <h1 className="max-w-3xl text-4xl font-semibold leading-tight md:text-5xl">
              RageAuth V2 C++ SDK and Client API
            </h1>
            <p className="mt-4 max-w-3xl text-base leading-8 text-[rgb(var(--rage-muted))]">
              License-only authentication, device-bound short sessions, readable
              duration and errors, application data, user variables, presence,
              and verified server-held artifacts.
            </p>
          </div>

          <Section id="overview" title="Supported Operations">
            <div className="overflow-x-auto border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[44rem] border-collapse text-left">
                <tbody>
                  {operations.map(([name, method, detail]) => (
                    <tr
                      key={name}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="w-36 bg-primary-color/5 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                        {name}
                      </td>
                      <td className="w-56 px-4 py-3 font-mono text-xs text-primary-color">
                        {method}
                      </td>
                      <td className="px-4 py-3">{detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="public-values" title="What The Developer Receives">
            <p>
              Only public deployment identity and verification material belongs
              in the loader:
            </p>
            <CodeBlock>{`Gateway HTTPS URL
Application UUID
Allowed loader version
Ed25519 verification key ID and public key
Optional next Ed25519 verification key during rotation
Current and backup TLS SPKI pins`}</CodeBlock>
            <div className="flex gap-3 border-l-2 border-red-500 px-4 py-2 text-[rgb(var(--rage-foreground))]">
              <HiExclamationTriangle className="mt-1 h-5 w-5 shrink-0 text-red-500" />
              <p>
                Never embed API secrets, admin keys, HMAC signing keys, private
                keys, database credentials, or a real customer license.
              </p>
            </div>
          </Section>

          <Section id="cpp-setup" title="C++ Login Flow">
            <CodeBlock>{`const auto hardware =
    rageauth_loader_gateway_v2::HardwareIds::collect(
        RAGEAUTH_V2_APPLICATION_ID
    );

rageauth_loader_gateway_v2::Client client(make_rageauth_config());
std::string license = read_hidden_license();

const auto login = client.login(license, hardware);
SecureZeroMemory(license.data(), license.size());
license.clear();

if (!login.success || !login.membership.is_active) {
    throw std::runtime_error("RageAuth access denied");
}`}</CodeBlock>
            <p>
              Keep one client per signed-in loader session. Do not serialize its
              session, expose its internals, or cache a permanent authenticated
              flag.
            </p>
          </Section>

          <Section id="duration" title="License Duration">
            <CodeBlock>{`show_duration(
    rageauth_loader_gateway_v2::format_license_time(
        login.membership
    )
);

const auto session = client.check_session(hardware);
if (!session.success || !session.membership.is_active) {
    throw std::runtime_error("Membership is inactive");
}`}</CodeBlock>
            <p>
              Remaining time and expiry are authenticated server values. Never
              decide access from the local clock.
            </p>
          </Section>

          <Section id="context" title="Application Context">
            <CodeBlock>{`const auto context = client.fetch_context(hardware);
if (!context.success ||
    context.application_id != RAGEAUTH_V2_APPLICATION_ID) {
    throw std::runtime_error("Application context mismatch");
}

for (const auto& variable : context.variables) {
    consume_public_value(variable.name, variable.value);
}`}</CodeBlock>
            <p>
              Context includes the application identity, public variables,
              protected file metadata, user identity, membership, and server
              time.
            </p>
          </Section>

          <Section id="file-downloads" title="File IDs And Safe Downloads">
            <p>
              The dashboard displays each uploaded file UUID in the Files table
              and detail view. The current V2 SDK returns the same value as
              <code className="mx-1 font-mono text-xs text-primary-color">
                ContextFile::id
              </code>
              so a loader can identify the metadata returned by the server.
            </p>
            <CodeBlock>{`const auto context = client.fetch_context(hardware);
for (const auto& file : context.files) {
    show_available_file(
        file.id, file.name, file.mime_type, file.is_encrypted
    );
}`}</CodeBlock>
            <p>
              Confirm the selected UUID is in the authenticated context, then
              pass that File ID to the V2 SDK. The callback receives bytes only
              after the encrypted response, signed manifest, application and
              session bindings, expected size, and whole-file SHA-256 pass.
            </p>
            <CodeBlock>{`const std::string file_id =
    "01234567-89ab-4cde-8f01-23456789abcd";
const auto selected = std::find_if(
    context.files.begin(), context.files.end(),
    [&file_id](const auto& file) { return file.id == file_id; }
);
if (selected == context.files.end()) {
    throw std::runtime_error("File ID is unavailable");
}

client.download_file_to(
    file_id,
    hardware,
    [&](const auto& metadata, const unsigned char* data, size_t size) {
        consume_verified_file(metadata, data, size);
    }
);`}</CodeBlock>
            <div className="flex gap-3 border-l-2 border-amber-500 px-4 py-2 text-[rgb(var(--rage-foreground))]">
              <HiExclamationTriangle className="mt-1 h-5 w-5 shrink-0 text-amber-500" />
              <p>
                A dashboard File ID and an artifact variant ID are separate
                identifiers. Use `download_file_to` for the UUID and the
                ticketed artifact methods for the server-selected payload. Do
                not call the legacy file endpoint or embed Admin API,
                application-secret, HMAC, or file-encryption credentials.
              </p>
            </div>
          </Section>

          <Section id="user-variables" title="User Variables">
            <CodeBlock>{`const auto values = client.list_user_variables(hardware);
const auto saved = client.set_user_variable(
    "ui_theme", "dark", hardware
);
const auto current = client.get_user_variable(
    "ui_theme", hardware
);`}</CodeBlock>
            <p>
              User and application scope come from the authenticated session,
              never from caller-provided IDs. Names are limited to 64 safe
              characters and cannot contain path separators; values are
              bounded to 4096 UTF-8 bytes.
            </p>
          </Section>

          <Section id="errors" title="Readable Errors">
            <CodeBlock>{`catch (const rageauth_loader_gateway_v2::GatewayError& error) {
    show_error(error.display_message());
    write_local_diagnostic(
        error.user_code(), error.code(),
        error.status_code(), error.support_id()
    );
}`}</CodeBlock>
            <div className="overflow-x-auto border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[44rem] border-collapse text-left">
                <tbody>
                  {errors.map(([code, meaning, action]) => (
                    <tr
                      key={code}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="w-28 bg-primary-color/5 px-4 py-3 font-mono text-xs text-primary-color">
                        {code}
                      </td>
                      <td className="w-52 px-4 py-3 font-medium text-[rgb(var(--rage-foreground))]">
                        {meaning}
                      </td>
                      <td className="px-4 py-3">{action}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="wire-security" title="Wire Security">
            <div className="grid gap-3 md:grid-cols-2">
              {[
                [
                  HiLockClosed,
                  "Encrypted envelopes",
                  "AES-256-GCM with direction, route, status, and session associated data.",
                ],
                [
                  HiKey,
                  "One-use requests",
                  "Session HMAC, timestamp, nonce, and device-bound bearer session.",
                ],
                [
                  HiShieldCheck,
                  "Server authenticity",
                  "Ed25519-signed state plus TLS hostname verification and SPKI pinning.",
                ],
                [
                  HiCodeBracket,
                  "Exact schemas",
                  "Unknown, duplicate, oversized, or incorrectly bound fields fail closed.",
                ],
              ].map(([Icon, title, detail]) => {
                const ItemIcon = Icon as typeof HiLockClosed;
                return (
                  <div
                    key={title as string}
                    className="border border-[rgb(var(--rage-border))] p-4"
                  >
                    <ItemIcon className="mb-3 h-5 w-5 text-primary-color" />
                    <div className="font-medium text-[rgb(var(--rage-foreground))]">
                      {title as string}
                    </div>
                    <p className="mt-1 text-xs leading-5">{detail as string}</p>
                  </div>
                );
              })}
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {endpoints.map((endpoint) => (
                <div
                  key={endpoint}
                  className="flex items-center gap-2 font-mono text-xs"
                >
                  <HiCheckCircle className="h-4 w-4 shrink-0 text-primary-color" />
                  POST {endpoint}
                </div>
              ))}
            </div>
          </Section>

          <Section id="boundaries" title="Security Boundaries">
            <p>
              V2 is license-only. Username/password registration, password
              reset, account upgrade, and client-side administration are not
              part of the V2 loader contract.
            </p>
            <p>
              There is no client-side file-upload API in V2. Dashboard and
              trusted Admin API uploads stay on the control plane. The loader
              can retrieve an application-scoped dashboard File ID through
              `download_file_to`, or the operator-selected protected artifact
              through the ticketed SDK flow. Signed Admin API credentials
              belong only on a trusted backend and must never be sent to a
              loader or browser.
            </p>
          </Section>
        </article>

        <aside className="hidden py-8 xl:block">
          <div className="sticky top-20 space-y-4 text-xs leading-5 text-[rgb(var(--rage-muted))]">
            <div className="font-semibold uppercase text-[rgb(var(--rage-foreground))]">
              Required behavior
            </div>
            <p>Keep TLS verification and pinning enabled.</p>
            <p>Use server duration, never local clock authorization.</p>
            <p>Show the stable RA2 code and support ID.</p>
            <p>Fail closed on every unknown security response.</p>
          </div>
        </aside>
      </div>
    </main>
  );
}
