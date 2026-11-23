"use client";

import { useState } from "react";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { BulkAction } from "../../components/data-view-page";
import { bulkDeleteLicenses } from "../actions";
import { License } from "../types";
interface BulkDeleteLicensesProps {
  selectedLicenses: License[];
}
export function BulkDeleteLicenses({
  selectedLicenses
}: BulkDeleteLicensesProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const [revokeGrantedTime, setRevokeGrantedTime] = useState(true);
  const hasActivatedLicenses = selectedLicenses.some(license => license.activated_by_user_id !== null);
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedLicenses.length === 0) return false;
    setIsLoading(true);
    try {
      const res = await bulkDeleteLicenses(application.id, {
        license_ids: selectedLicenses.map(license => license.id),
        revoke_granted_time: hasActivatedLicenses ? revokeGrantedTime : false
      });
      if (res.response.ok) {
        return true;
      } else {
        console.error("Failed to delete licenses:", res.error);
        return false;
      }
    } catch (error) {
      console.error("Failed to delete licenses:", error);
      return false;
    } finally {
      setIsLoading(false);
    }
  };
  const content = <div className="space-y-4 p-4">
      <p className="text-sm text-neutral-600 dark:text-neutral-400">
        Are you sure you want to delete {selectedLicenses.length} license(s)?
      </p>
      {hasActivatedLicenses && <div className="flex items-center space-x-2">
          <Checkbox id="revoke-granted-time" checked={revokeGrantedTime} onCheckedChange={checked => setRevokeGrantedTime(checked === true)} />
          <Label htmlFor="revoke-granted-time" className="cursor-pointer text-sm font-normal">
            Revoke granted time from users
          </Label>
        </div>}
    </div>;
  return <BulkAction button={{
    label: "Delete",
    variant: "destructive-outline"
  }} dialog={{
    title: "Bulk Delete Licenses",
    description: "Delete multiple licenses at once.",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} loading={isLoading} />;
}