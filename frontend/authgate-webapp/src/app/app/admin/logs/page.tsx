import { PlatformResourcePage } from "../components/platform-resource-page";

const fields = [{
  name: "level",
  label: "Level",
  type: "text" as const,
  defaultValue: "info",
  required: true
}, {
  name: "source",
  label: "Source",
  type: "text" as const,
  defaultValue: "admin",
  required: true
}, {
  name: "message",
  label: "Message",
  type: "textarea" as const,
  required: true
}, {
  name: "context",
  label: "Context JSON",
  type: "json" as const,
  defaultValue: "{}"
}];

const columns = [{
  key: "level",
  label: "Level"
}, {
  key: "source",
  label: "Source"
}, {
  key: "message",
  label: "Message"
}, {
  key: "context",
  label: "Context",
  type: "json" as const
}, {
  key: "created_at",
  label: "Created",
  type: "date" as const
}];

export default function Page() {
  return <PlatformResourcePage title="Logs" endpoint="logs" fields={fields} columns={columns} emptyMessage="No logs yet" deleteLabel="Delete" />;
}
