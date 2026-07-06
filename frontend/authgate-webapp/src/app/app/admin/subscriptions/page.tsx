import { PlatformResourcePage } from "../components/platform-resource-page";

const fields = [{
  name: "name",
  label: "Name",
  type: "text" as const,
  required: true
}, {
  name: "description",
  label: "Description",
  type: "textarea" as const
}, {
  name: "limited_to_minutes",
  label: "Duration minutes",
  type: "number" as const,
  placeholder: "Leave empty for lifetime"
}, {
  name: "price_cents",
  label: "Price cents",
  type: "number" as const,
  defaultValue: "0"
}, {
  name: "currency",
  label: "Currency",
  type: "text" as const,
  defaultValue: "USD"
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
  key: "limited_to_minutes",
  label: "Duration",
  type: "duration" as const
}, {
  key: "price_cents",
  label: "Price",
  type: "money" as const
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
  return <PlatformResourcePage title="Subscriptions" endpoint="subscriptions" fields={fields} columns={columns} emptyMessage="No subscriptions yet" />;
}
