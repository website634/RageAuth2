import { PlatformResourcePage } from "../components/platform-resource-page";

const fields = [{
  name: "name",
  label: "Name",
  type: "text" as const,
  required: true
}, {
  name: "scopes",
  label: "Scopes",
  type: "tags" as const,
  placeholder: "licenses:read, users:write"
}, {
  name: "expires_at",
  label: "Expires at",
  type: "datetime" as const
}];

const columns = [{
  key: "name",
  label: "Name"
}, {
  key: "token_prefix",
  label: "Prefix"
}, {
  key: "scopes",
  label: "Scopes",
  type: "json" as const
}, {
  key: "expires_at",
  label: "Expires",
  type: "date" as const
}, {
  key: "revoked_at",
  label: "Revoked",
  type: "date" as const
}, {
  key: "created_at",
  label: "Created",
  type: "date" as const
}];

export default function Page() {
  return <PlatformResourcePage title="Tokens" endpoint="tokens" fields={fields} columns={columns} emptyMessage="No management tokens yet" deleteLabel="Revoke" createdSecretKey="token" />;
}
