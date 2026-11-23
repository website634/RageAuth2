import { PlatformResourcePage } from "../components/platform-resource-page";

const fields = [{
  name: "name",
  label: "Name",
  type: "text" as const,
  required: true
}, {
  name: "url",
  label: "URL",
  type: "text" as const,
  required: true
}, {
  name: "secret",
  label: "Signing secret",
  type: "text" as const,
  required: true
}, {
  name: "event_types",
  label: "Event types",
  type: "tags" as const,
  placeholder: "license.created, user.login"
}, {
  name: "is_active",
  label: "Active",
  type: "checkbox" as const,
  defaultValue: true
}];

const columns = [{
  key: "name",
  label: "Name"
}, {
  key: "url",
  label: "URL"
}, {
  key: "event_types",
  label: "Events",
  type: "json" as const
}, {
  key: "is_active",
  label: "Active",
  type: "boolean" as const
}, {
  key: "last_status",
  label: "Last status"
}];

export default function Page() {
  return <PlatformResourcePage title="Webhooks" endpoint="webhooks" fields={fields} columns={columns} emptyMessage="No webhooks yet" />;
}
