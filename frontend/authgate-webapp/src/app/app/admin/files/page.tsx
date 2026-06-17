"use client";

import { useRouter } from "next/navigation";
import { BooleanFilter, DataViewPage, EnumFilter } from "@/app/app/admin/components/data-view-page";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { columns } from "./columns";
import noDataIllustration from "./files-uploading.svg";
type File = components["schemas"]["File"];
export default function Page() {
  const application = useApplication();
  const router = useRouter();
  const fetchFiles = async (): Promise<File[] | null> => {
    const res = await client.GET("/applications/{application_id}/files", {
      params: {
        path: {
          application_id: application.id
        }
      }
    });
    return res.data || null;
  };
  return <DataViewPage title="Files" learnMoreLink={{
    href: "/features/files",
    text: "files"
  }} newItemButton={{
    type: "single",
    href: "/app/admin/files/new",
    text: "Upload file"
  }} noDataSection={{
    imageSrc: noDataIllustration,
    imageAlt: "A file being uploaded",
    title: "Store and manage your files",
    description: "Upload files to store them securely and make them available to your application. You can control access and monitor processing status."
  }} tableConfig={{
    columns,
    tabs: {
      filterColumn: "is_public",
      tabs: [{
        key: "all",
        label: "All",
        filterValue: undefined
      }, {
        key: "private",
        label: "Private",
        filterValue: false
      }, {
        key: "public",
        label: "Public",
        filterValue: true
      }]
    },
    searchFilter: {
      inputPlaceholder: "Search files",
      column: "name"
    },
    filters: <>
            <BooleanFilter column="is_public" label="Visibility" switchLabel="Public" />
            <EnumFilter column="storage_status" label="Storage Status" placeholder="Any Status" multiSelect={true} fetchEnumValues={() => client.GET("/applications/files/storage-status-options").then(res => res.data || [])} />
          </>,
    onRowClick: file => router.push(`/app/admin/files/${file.id}`),
    enableRowSelection: false
  }} fetchData={fetchFiles} />;
}