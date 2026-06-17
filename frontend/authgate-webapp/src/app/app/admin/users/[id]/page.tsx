"use client";

import { useParams } from "next/navigation";
import { useRef } from "react";
import { toast } from "sonner";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { DataUpdatePage, DataUpdatePageHandle } from "../../components/data-update-page";
import { User } from "../types";
import { BanAction } from "./actions/ban-action";
import { ChangePasswordAction } from "./actions/change-password-action";
import { UpdateUserForm } from "./form";
export default function Page() {
  const dataUpdatePageRef = useRef<DataUpdatePageHandle<User>>(null);
  const params = useParams<{
    id: string;
  }>();
  const application = useApplication();
  const fetchUser = async (): Promise<User | null> => {
    const res = await client.GET("/applications/{application_id}/users/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: params.id
        }
      }
    });
    return res.data || null;
  };
  const actionsCallback = (user: User) => {
    const actions = [];
    if (user.credential_type === "username_password") {
      actions.push(<ChangePasswordAction key="change-password" user={user} onSuccess={async () => {
        toast("Password changed");
        return true;
      }} />);
    }
    actions.push(<BanAction key="ban" user={user} onSuccess={async () => {
      const updatedUser = await fetchUser();
      if (updatedUser) {
        dataUpdatePageRef.current?.setObject(updatedUser);
      }
      toast("User banned");
      return true;
    }} />);
    return actions;
  };
  return <DataUpdatePage<User> ref={dataUpdatePageRef} title="User" backUrl="/app/admin/users" fetchObject={fetchUser} justCreatedAlert={{
    title: "Added user",
    newItemLink: "/app/admin/users/new",
    newItemText: "add another user",
    viewAllLink: "/app/admin/users",
    viewAllText: "view users"
  }} formComponent={UpdateUserForm} successToastMessage="User updated" actionsCallback={actionsCallback} />;
}