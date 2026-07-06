import { PlatformResourcePage } from "../components/platform-resource-page";

const columns = [{
  key: "actor_type",
  label: "Actor"
}, {
  key: "action",
  label: "Action"
}, {
  key: "target_type",
  label: "Target"
}, {
  key: "target_id",
  label: "Target ID"
}, {
  key: "metadata",
  label: "Metadata",
  type: "json" as const
}, {
  key: "created_at",
  label: "Created",
  type: "date" as const
}];

export default function Page() {
  return <PlatformResourcePage title="Audit Logs" endpoint="audit_logs" columns={columns} emptyMessage="No audit events yet" deleteLabel={null} />;
}
