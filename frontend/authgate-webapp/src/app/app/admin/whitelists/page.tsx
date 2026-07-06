import { PlatformResourcePage } from "../components/platform-resource-page";

const fields = [{
  name: "type",
  label: "Type",
  type: "text" as const,
  placeholder: "ip_address, hardware_id, user, license",
  required: true
}, {
  name: "identifier",
  label: "Identifier",
  type: "text" as const,
  required: true
}, {
  name: "note",
  label: "Note",
  type: "textarea" as const
}, {
  name: "is_active",
  label: "Active",
  type: "checkbox" as const,
  defaultValue: true
}];

const columns = [{
  key: "type",
  label: "Type"
}, {
  key: "identifier",
  label: "Identifier"
}, {
  key: "note",
  label: "Note"
}, {
  key: "is_active",
  label: "Active",
  type: "boolean" as const
}, {
  key: "created_at",
  label: "Created",
  type: "date" as const
}];

export default function Page() {
  return <PlatformResourcePage title="Whitelists" endpoint="whitelists" fields={fields} columns={columns} emptyMessage="No whitelist entries yet" />;
}
