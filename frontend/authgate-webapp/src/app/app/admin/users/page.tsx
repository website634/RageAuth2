"use client";

import { useRouter } from "next/navigation";
import { BooleanFilter, DataViewPage, MinMaxFilter } from "@/app/app/admin/components/data-view-page";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { columns } from "./columns";
import { BulkAdjustMemberships } from "./components/bulk-adjust-memberships";
import { BulkDeleteUserVariable } from "./components/bulk-delete-user-variable";
import { BulkDeleteUsers } from "./components/bulk-delete-users";
import { BulkSetUserVariable } from "./components/bulk-set-user-variable";
import noDataIllustration from "./male-avatar.svg";
import { CompactUser } from "./types";
export default function Page() {
  const application = useApplication();
  const router = useRouter();
  const fetchUsers = async (): Promise<CompactUser[] | null> => {
    const res = await client.GET("/applications/{application_id}/users", {
      params: {
        path: {
          application_id: application.id
        }
      }
    });
    return res.data || null;
  };
  return <DataViewPage title="Users" learnMoreLink={{
    href: "/features/users",
    text: "users"
  }} newItemButton={{
    type: "single",
    href: "/app/admin/users/new",
    text: "Add user"
  }} noDataSection={{
    imageSrc: noDataIllustration,
    imageAlt: "A male avatar",
    title: "Manage your user base",
    description: "Your application is ready, but there are no users yet. Start adding users to ensure your software reaches the right people and maximize the potential of your software."
  }} tableConfig={{
    columns,
    tabs: {
      filterColumn: "membership_is_active",
      tabs: [{
        key: "all",
        label: "All",
        filterValue: undefined
      }, {
        key: "active",
        label: "Active",
        filterValue: true
      }, {
        key: "inactive",
        label: "Inactive",
        filterValue: false
      }]
    },
    searchFilter: {
      inputPlaceholder: "Searching all users",
      column: "credentials"
    },
    filters: <>
            <BooleanFilter column="membership_is_active" label="Membership status" switchLabel="Active" />
            <MinMaxFilter column="membership_adjustment_count" label="Membership adjustment count" />
            <BooleanFilter column="is_banned" label="Ban status" switchLabel="Banned" />
          </>,
    onRowClick: user => router.push(`/app/admin/users/${user.id}`),
    enableRowSelection: true,
    bulkActions: (table, selectedUsers) => <>
            <BulkAdjustMemberships selectedUsers={selectedUsers} />
            <BulkSetUserVariable selectedUsers={selectedUsers} />
            <BulkDeleteUserVariable selectedUsers={selectedUsers} />
            <BulkDeleteUsers selectedUsers={selectedUsers} />
          </>
  }} fetchData={fetchUsers} />;
}