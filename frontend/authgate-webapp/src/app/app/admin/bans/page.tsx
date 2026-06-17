"use client";

import { useRouter } from "next/navigation";
import { BooleanFilter, DataViewPage, EnumFilter } from "@/app/app/admin/components/data-view-page";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { client } from "@/lib/api";
import noDataIllustration from "./cancel.svg";
import { createColumns } from "./columns";
import { BulkDeleteBans } from "./components/bulk-delete-bans";
import type { CompactBan } from "./types";
export default function Page() {
  const application = useApplication();
  const router = useRouter();
  const settings = useAdminSettings();
  const columns = createColumns(settings);
  const fetchBans = async (): Promise<CompactBan[] | null> => {
    const res = await client.GET("/applications/{application_id}/bans", {
      params: {
        path: {
          application_id: application.id
        }
      }
    });
    return res.data || null;
  };
  return <DataViewPage title="Bans" learnMoreLink={{
    href: "/features/bans",
    text: "bans"
  }} newItemButton={{
    type: "single",
    href: "/app/admin/bans/new",
    text: "Add ban"
  }} noDataSection={{
    imageSrc: noDataIllustration,
    imageAlt: "User being banned",
    title: "Time to Take Control",
    description: "No bans have been created yet. You can ban users, IP addresses, hardware IDs, or licenses to prevent access to your application."
  }} tableConfig={{
    columns,
    tabs: {
      filterColumn: "is_active",
      tabs: [{
        key: "all",
        label: "All",
        filterValue: undefined
      }, {
        key: "banned",
        label: "Banned",
        filterValue: true
      }, {
        key: "unbanned",
        label: "Unbanned",
        filterValue: false
      }]
    },
    searchFilter: {
      inputPlaceholder: "Search bans",
      column: "identifier"
    },
    filters: <>
            <EnumFilter column="type" label="Ban Type" placeholder="All Types" multiSelect={true} fetchEnumValues={async () => ["user", "ip_address", "hardware_id", "license"]} />
            <BooleanFilter column="is_active" label="Ban Status" switchLabel="Banned" />
          </>,
    onRowClick: ban => router.push(`/app/admin/bans/${ban.id}`),
    enableRowSelection: true,
    bulkActions: (table, selectedBans) => <>
            <BulkDeleteBans selectedBans={selectedBans} />
          </>
  }} fetchData={fetchBans} />;
}