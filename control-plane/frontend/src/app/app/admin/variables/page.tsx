"use client";

import { useRouter } from "next/navigation";
import { BooleanFilter, DataViewPage } from "@/app/app/admin/components/data-view-page";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { columns } from "./columns";
import noDataIllustration from "./mathematics.svg";
import { Variable } from "./types";
export default function Page() {
  const application = useApplication();
  const router = useRouter();
  const fetchVariables = async (): Promise<Variable[] | null> => {
    const res = await client.GET("/applications/{application_id}/variables", {
      params: {
        path: {
          application_id: application.id
        }
      }
    });
    return res.data || null;
  };
  return <DataViewPage title="Variables" learnMoreLink={{
    href: "/features/server-sided-variables",
    text: "variables"
  }} newItemButton={{
    type: "single",
    href: "/app/admin/variables/new",
    text: "Add variable"
  }} noDataSection={{
    imageSrc: noDataIllustration,
    imageAlt: "A developer setting up application variables",
    title: "First up: what are you protecting?",
    description: "Variables are the easy way to secure your code from reverse engineering."
  }} tableConfig={{
    columns,
    tabs: {
      filterColumn: "is_public",
      tabs: [{
        key: "all",
        label: "All",
        filterValue: undefined
      }, {
        key: "is_public",
        label: "Private",
        filterValue: true
      }, {
        key: "is_public",
        label: "Public",
        filterValue: false
      }]
    },
    searchFilter: {
      inputPlaceholder: "Searching all variables",
      column: "name"
    },
    filters: <BooleanFilter column="is_public" label="Visibility" switchLabel="Private" />,
    onRowClick: variable => router.push(`/app/admin/variables/${variable.name}`)
  }} fetchData={fetchVariables} />;
}