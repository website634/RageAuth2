"use client";

import { useRouter } from "next/navigation";
import { BooleanFilter, DataViewPage, TaskAlert } from "@/app/app/admin/components/data-view-page";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
import { columns } from "./columns";
import { BulkDeleteLicenses } from "./components/bulk-delete-licenses";
import noDataIllustration from "./make-it-rain.svg";
import { License } from "./types";
import { useDeveloperRole } from "../developer-access";
type Task = components["schemas"]["Task"];
export default function Page() {
  const application = useApplication();
  const developer = useDeveloperRole();
  const router = useRouter();
  const fetchLicenses = async (): Promise<License[] | null> => {
    const res = await client.GET("/applications/{application_id}/licenses", {
      params: {
        path: {
          application_id: application.id
        }
      }
    });
    return res.data || null;
  };
  const renderTasks = (tasks: Task[]) => {
    const bulkGenerationTasks = tasks.filter(task => task.type === "GenerateLicensesInBulk");
    return bulkGenerationTasks.map(task => {
      let description = "";
      let actions = null;
      switch (task.status) {
        case "RUNNING":
          description = "Generating licenses in bulk...";
          actions = null;
          break;
        case "COMPLETED":
          const result = task.result as string[];
          const licenseCount = result?.length || 0;
          description = `Generated ${licenseCount} licenses`;
          actions = <Button variant="secondary" size="default" onClick={() => {
            if (result) {
              navigator.clipboard.writeText(result.join("\n"));
            }
          }}>
              Copy all codes
            </Button>;
          break;
        case "FAILED":
          description = "Failed to generate licenses";
          actions = <Button variant="secondary" size="default" onClick={() => {
            if (task.error) {
              navigator.clipboard.writeText(task.error);
            }
          }}>
              Copy error message
            </Button>;
          break;
        default:
          description = "Preparing to generate licenses...";
          actions = null;
      }
      return <TaskAlert key={task.id} task={task} description={description} actions={actions} />;
    });
  };
  return <DataViewPage title="Licenses" learnMoreLink={{
    href: "/features/licenses",
    text: "licenses"
  }} newItemButton={{
    type: "dropdown",
    text: "Generate keys",
    items: [{
      href: "/app/admin/licenses/bulk",
      text: "Generate random keys"
    }, ...(!developer ? [{
      href: "/app/admin/licenses/new",
      text: "Add a specific key"
    }] : [])]
  }} noDataSection={{
    imageSrc: noDataIllustration,
    imageAlt: "A person distributing licenses",
    title: "Start monetizing your software",
    description: "Before you can start generating revenue from your application, it's time to create licenses. Ready to take your application to new heights?"
  }} tableConfig={{
    columns,
    tabs: {
      filterColumn: "activated_by_user_id",
      tabs: [{
        key: "all",
        label: "All",
        filterValue: undefined
      }, {
        key: "activated",
        label: "Activated",
        filterValue: true
      }, {
        key: "unactivated",
        label: "Unactivated",
        filterValue: false
      }]
    },
    searchFilter: {
      inputPlaceholder: "Searching all licenses",
      column: "code"
    },
    filters: <>
            <BooleanFilter column="activated_by_user_id" label="Activation status" switchLabel="Activated" />
            <BooleanFilter column="is_credentials_license" label="Credentials license" switchLabel="Credentials license" onLabel="Is a credentials license" offLabel="Is not a credentials license" />
          </>,
    onRowClick: license => router.push(`/app/admin/licenses/${license.id}`),
    enableRowSelection: !developer,
    bulkActions: (table, selectedLicenses) => developer ? null : <>
            <BulkDeleteLicenses selectedLicenses={selectedLicenses} />
          </>
  }} fetchData={fetchLicenses} renderTasks={renderTasks} taskTypes={developer ? ["GenerateLicensesInBulk"] : ["GenerateLicensesInBulk", "BulkDeleteLicenses"]} />;
}
