"use client";

import { useParams } from "next/navigation";
import { useRef } from "react";
import { toast } from "sonner";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { DataUpdatePage, DataUpdatePageHandle } from "../../components/data-update-page";
import { Ban } from "../types";
import { ReportAction } from "./actions/report-action";
import { UnbanAction } from "./actions/unban-action";
import { UpdateBanForm } from "./form";
export default function Page() {
  const dataUpdatePageRef = useRef<DataUpdatePageHandle<Ban>>(null);
  const params = useParams<{
    id: string;
  }>();
  const application = useApplication();
  const fetchBan = async (): Promise<Ban | null> => {
    const res = await client.GET("/applications/{application_id}/bans/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: params.id
        }
      }
    });
    return res.data || null;
  };
  const actionsCallback = (ban: Ban) => {
    const actions = [];
    actions.push(<ReportAction key="report" ban={ban} onSuccess={updatedBan => {
      dataUpdatePageRef.current?.setObject(updatedBan);
      toast("Ban reported");
      return true;
    }} />);
    if (ban.is_active) {
      actions.push(<UnbanAction key="unban" ban={ban} onSuccess={updatedBan => {
        dataUpdatePageRef.current?.setObject(updatedBan);
        toast("Ban removed");
        return true;
      }} />);
    }
    return actions;
  };
  return <DataUpdatePage<Ban> ref={dataUpdatePageRef} title="Ban" backUrl="/app/admin/bans" fetchObject={fetchBan} justCreatedAlert={{
    title: "Added ban",
    newItemLink: "/app/admin/bans/new",
    newItemText: "add another ban",
    viewAllLink: "/app/admin/bans",
    viewAllText: "view bans"
  }} formComponent={UpdateBanForm} successToastMessage="Ban updated" disabledCallback={() => true} actionsCallback={actionsCallback} />;
}