"use client";

import { useState } from "react";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { client } from "@/lib/api";
import { DeleteDataButton } from "../../components/delete-data-button";
import type { License } from "../types";
export function DeleteLicenseButton({
  license
}: {
  license: License;
}) {
  const application = useApplication();
  const [revokeGrantedTime, setRevokeGrantedTime] = useState(true);
  const isActivated = license.activated_by_user_id !== null;
  function handleConfirm() {
    return client.DELETE("/applications/{application_id}/licenses/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: license.id
        },
        query: {
          revoke_granted_time: isActivated ? revokeGrantedTime : false
        }
      }
    });
  }
  return <DeleteDataButton redirectUrl="/app/admin/licenses" successToastMessage="License deleted" dialog={{
    title: "Delete license",
    description: "Are you sure you want to delete this license?",
    deleteButtonText: "Delete license"
  }} onConfirm={handleConfirm}>
      {isActivated && <div className="flex items-center space-x-2 py-4">
          <Checkbox id="revoke-granted-time" checked={revokeGrantedTime} onCheckedChange={checked => setRevokeGrantedTime(checked === true)} />
          <Label htmlFor="revoke-granted-time" className="cursor-pointer text-sm font-normal">
            Revoke granted time from user
          </Label>
        </div>}
    </DeleteDataButton>;
}