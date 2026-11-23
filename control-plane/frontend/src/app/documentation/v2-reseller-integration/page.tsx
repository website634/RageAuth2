import Link from "next/link";
import {
  HiArrowLeft,
  HiArrowPath,
  HiCheckCircle,
  HiCodeBracket,
  HiExclamationTriangle,
  HiKey,
  HiLockClosed,
  HiShieldCheck,
} from "react-icons/hi2";

import { BrandLogo } from "@/components/brand-logo";

const operations = [
  ["GET", "/", "profile:read", "Reseller profile"],
  ["GET", "/settings", "profile:read", "Seller policy"],
  ["GET", "/license_types", "licenses:read", "Duration plans"],
  ["GET", "/licenses", "licenses:read", "Owned keys and status"],
  ["POST", "/licenses/generate", "licenses:generate", "Generate keys"],
  ["POST", "/licenses/{id}/freeze", "licenses:manage", "Pause key time"],
  ["POST", "/licenses/{id}/unfreeze", "licenses:manage", "Resume key time"],
  ["POST", "/licenses/{id}/add-time", "users:add_time", "Add time"],
  ["POST", "/licenses/{id}/ban", "licenses:manage", "Ban an owned key"],
  ["POST", "/licenses/{id}/unban", "licenses:manage", "Unban an owned key"],
  ["POST", "/licenses/{id}/reset-hwid", "users:reset_hwid", "Reset HWID"],
  ["POST", "/licenses/{id}/reset-gpu-hwid", "users:reset_gpu_hwid", "Reset GPU ID"],
  ["DELETE", "/licenses/{id}", "licenses:manage", "Delete an owned key"],
  ["GET", "/analytics", "analytics:read", "Reseller analytics"],
  ["GET", "/users", "users:read", "Owned users"],
  ["POST", "/users/{id}/reset_hwid", "users:reset_hwid", "Reset HWID"],
  [
    "POST",
    "/users/{id}/reset_gpu_hwid",
    "users:reset_gpu_hwid",
    "Reset GPU ID",
  ],
  ["POST", "/users/{id}/add_time", "users:add_time", "Add user time"],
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

export default function V2ResellerIntegrationDocumentationPage() {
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
              Reseller Integration API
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
              ["Provision", "#provision"],
              ["Node setup", "#node-setup"],
              ["Operations", "#operations"],
              ["Request signing", "#request-signing"],
              ["Response signing", "#response-signing"],
              ["Rotation", "#rotation"],
              ["Rules", "#rules"],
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
              V2 server-to-server contract
            </div>
            <h1 className="max-w-3xl text-4xl font-semibold leading-tight md:text-5xl">
              Per-Reseller Integration API
            </h1>
            <p className="mt-4 max-w-3xl text-base leading-8 text-[rgb(var(--rage-muted))]">
              A dedicated signed endpoint for one reseller&apos;s website
              backend or Discord bot, isolated from the Admin API and the
              reseller panel token.
            </p>
          </div>

          <Section id="overview" title="Credential Boundary">
            <div className="grid gap-3 md:grid-cols-2">
              {[
                [HiKey, "One-time client key", "Ed25519 PKCS#8 private key"],
                [
                  HiLockClosed,
                  "Server verification",
                  "Separate Ed25519 public key",
                ],
                [
                  HiShieldCheck,
                  "Replay defense",
                  "Timestamp and one-use nonce",
                ],
                [
                  HiCodeBracket,
                  "Scoped data",
                  "Application and reseller ownership",
                ],
              ].map(([Icon, title, detail]) => {
                const ItemIcon = Icon as typeof HiKey;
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
            <CodeBlock>{`https://api.ragebyte.xyz/v2-control-api/reseller/instances/{endpoint_id}`}</CodeBlock>
            <p>
              RageAuth stores the client public key, not its private key. The
              server response key is independent and encrypted at rest.
            </p>
          </Section>

          <Section id="provision" title="Provision From Lovable">
            <p>
              Call this from an authenticated Supabase Edge Function after
              confirming the portal account owns the reseller space.
            </p>
            <CodeBlock>{`const provisioned = await codAdmin.createResellerIntegration(
  resellerId,
  {
    name: "Website and Discord bot",
    allowed_ip_cidrs: [],
    rate_limit_per_minute: 120,
  },
);

// Reveal once to this reseller only.
return {
  endpointUrl: provisioned.endpoint_url,
  integrationId: provisioned.endpoint_id,
  requestPrivateKeyPkcs8B64url:
    provisioned.request_private_key_pkcs8_b64url,
  responsePublicKeySpkiB64url:
    provisioned.response_public_key_spki_b64url,
};`}</CodeBlock>
            <div className="flex gap-3 border-l-2 border-red-500 px-4 py-2 text-[rgb(var(--rage-foreground))]">
              <HiExclamationTriangle className="mt-1 h-5 w-5 shrink-0 text-red-500" />
              <p>
                Never expose V2 Admin credentials. Never put the integration
                private key in browser code, local storage, analytics, logs, a
                desktop loader, or a public database column.
              </p>
            </div>
          </Section>

          <Section id="node-setup" title="Node.js Setup">
            <p>
              Use Node.js 20 or newer. The supplied client uses only
              <code className="mx-1 font-mono text-xs text-primary-color">
                node:crypto
              </code>
              and verifies every authenticated response.
            </p>
            <CodeBlock>{`import { RageAuthResellerIntegrationClient } from
  "./rageauth-reseller-integration.mjs";

const rageauth = new RageAuthResellerIntegrationClient({
  endpointUrl: process.env.RAGEAUTH_RESELLER_ENDPOINT_URL,
  integrationId: process.env.RAGEAUTH_RESELLER_INTEGRATION_ID,
  requestPrivateKeyPkcs8B64url:
    process.env.RAGEAUTH_RESELLER_REQUEST_PRIVATE_KEY,
  responsePublicKeySpkiB64url:
    process.env.RAGEAUTH_RESELLER_RESPONSE_PUBLIC_KEY,
});

const result = await rageauth.generateLicenses({
  count: 10,
  duration_minutes: 10_080,
  code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  code_character_set: "lower_alnum",
});`}</CodeBlock>
          </Section>

          <Section id="operations" title="Available Operations">
            <div className="overflow-x-auto border border-[rgb(var(--rage-border))]">
              <table className="w-full min-w-[48rem] border-collapse text-left">
                <thead>
                  <tr className="border-b border-[rgb(var(--rage-border))] text-xs uppercase text-[rgb(var(--rage-muted))]">
                    <th className="px-4 py-3">Method</th>
                    <th className="px-4 py-3">Path</th>
                    <th className="px-4 py-3">Scope</th>
                    <th className="px-4 py-3">Purpose</th>
                  </tr>
                </thead>
                <tbody>
                  {operations.map(([method, path, scope, purpose]) => (
                    <tr
                      key={`${method}-${path}`}
                      className="border-b border-[rgb(var(--rage-border))] last:border-b-0"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-primary-color">
                        {method}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[rgb(var(--rage-foreground))]">
                        {path}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">{scope}</td>
                      <td className="px-4 py-3">{purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section id="request-signing" title="Exact Request Signature">
            <CodeBlock>{`X-RageAuth-Integration-ID: <endpoint UUID>
X-RageAuth-Timestamp: <Unix seconds>
X-RageAuth-Nonce: <base64url 16-32 random bytes>
X-RageAuth-Signature: <base64url Ed25519 signature>`}</CodeBlock>
            <p>Sign this UTF-8 value with no trailing newline:</p>
            <CodeBlock>{`rageauth-reseller-integration-v1
UPPERCASE_METHOD
LOWERCASE_AUTHORITY
EXACT_PUBLIC_PATH
SHA256_HEX_OF_RAW_QUERY_BYTES
SHA256_HEX_OF_EXACT_BODY_BYTES
TIMESTAMP
NONCE`}</CodeBlock>
            <p>
              The authority is
              <code className="mx-1 font-mono text-xs text-primary-color">
                api.ragebyte.xyz
              </code>
              to prevent cross-host relay. The path includes the full
              <code className="mx-1 font-mono text-xs text-primary-color">
                /v2-control-api/reseller/instances/...
              </code>
              path. Serialize JSON once, sign those bytes, and send those exact
              bytes. Nonces are single-use and timestamps have a 90-second
              window.
            </p>
          </Section>

          <Section id="response-signing" title="Verify Every Response">
            <CodeBlock>{`rageauth-reseller-integration-response-v1
HTTP_STATUS
LOWERCASE_AUTHORITY
EXACT_PUBLIC_PATH
SHA256_HEX_OF_EXACT_RESPONSE_BODY
ORIGINAL_REQUEST_TIMESTAMP
ORIGINAL_REQUEST_NONCE
RESPONSE_TIMESTAMP
RESPONSE_NONCE`}</CodeBlock>
            <p>
              Verify the response key ID, timestamp, nonce, request binding,
              body hash, and Ed25519 signature. Reject any successful response
              with missing or invalid signature headers. An invalid or revoked
              credential can receive an unsigned 401; it remains a failure.
            </p>
          </Section>

          <Section id="rotation" title="Rotation And Revocation">
            <CodeBlock>{`await codAdmin.getResellerIntegration(resellerId);

// New keys, same endpoint URL.
const rotated = await codAdmin.rotateResellerIntegration(resellerId);

// New keys and a new endpoint URL.
await codAdmin.rotateResellerIntegration(resellerId, {
  rotate_endpoint_id: true,
});

await codAdmin.revokeResellerIntegration(resellerId);`}</CodeBlock>
            <p>
              Create and rotate return the private key once. Read returns only
              public metadata. Rotation invalidates the old key immediately;
              revocation disables the endpoint immediately.
            </p>
          </Section>

          <Section id="rules" title="Deployment Rules">
            <div className="space-y-2">
              {[
                "Keep every credential in a server-side secret manager.",
                "Use an IP allowlist when the host has stable outbound addresses.",
                "Keep TLS certificate and hostname validation enabled.",
                "Reject redirects and unsigned success responses.",
                "Do not blindly retry a timed-out key generation request.",
                "Rotate after suspected disclosure and revoke unused integrations.",
              ].map((rule) => (
                <div key={rule} className="flex items-start gap-2">
                  <HiCheckCircle className="mt-1 h-4 w-4 shrink-0 text-primary-color" />
                  <p>{rule}</p>
                </div>
              ))}
            </div>
          </Section>
        </article>

        <aside className="hidden py-8 xl:block">
          <div className="sticky top-20 space-y-4 text-xs leading-5 text-[rgb(var(--rage-muted))]">
            <div className="font-semibold uppercase text-[rgb(var(--rage-foreground))]">
              Credential lifecycle
            </div>
            <div className="flex items-center gap-2">
              <HiKey className="h-4 w-4 text-primary-color" />
              Private key shown once
            </div>
            <div className="flex items-center gap-2">
              <HiArrowPath className="h-4 w-4 text-primary-color" />
              Stable URL on rotation
            </div>
            <div className="flex items-center gap-2">
              <HiLockClosed className="h-4 w-4 text-primary-color" />
              Server-side use only
            </div>
          </div>
        </aside>
      </div>
    </main>
  );
}
