"use client";

import { useParams } from "next/navigation";
import { useRef } from "react";
import { toast } from "sonner";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { DataUpdatePage, DataUpdatePageHandle } from "../../components/data-update-page";
import { License } from "../types";
import { ActivateAction } from "./actions/activate-action";
import { UpdateLicenseForm } from "./form";
export default function Page() {
  const dataUpdatePageRef = useRef<DataUpdatePageHandle<License>>(null);
  const params = useParams<{
    id: string;
  }>();
  const application = useApplication();
  const fetchLicense = async (): Promise<License | null> => {
    const res = await client.GET("/applications/{application_id}/licenses/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: params.id
        }
      }
    });
    return res.data || null;
  };
  const alertCallback = (obj: License) => {
    if (obj.activated_by_user_id) {
      return {
        title: "Activated license",
        description: "This license has been activated and cannot be updated."
      };
    }
    return null;
  };
  const actionsCallback = (obj: License) => {
    let actions = [];
    if (obj.activated_by_user_id === null) {
      actions.push(<ActivateAction license={obj} onSuccess={obj => {
        dataUpdatePageRef.current?.setObject(obj);
        toast("License activated");
        return true;
      }} />);
    }
    return actions;
  };
  return <DataUpdatePage<License> ref={dataUpdatePageRef} title="License" backUrl="/app/admin/licenses" fetchObject={fetchLicense} justCreatedAlert={{
    title: "Added license",
    newItemLink: "/app/admin/licenses/new",
    newItemText: "add another license",
    viewAllLink: "/app/admin/licenses",
    viewAllText: "view licenses"
  }} formComponent={UpdateLicenseForm} successToastMessage="License updated" alertCallback={alertCallback} disabledCallback={o => o.activated_by_user_id !== null} actionsCallback={actionsCallback} />;
}