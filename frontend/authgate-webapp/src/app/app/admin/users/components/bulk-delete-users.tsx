"use client";

import { useState } from "react";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { BulkAction } from "../../components/data-view-page";
import { bulkDeleteUsers } from "../actions";
import { CompactUser } from "../types";
interface BulkDeleteUsersProps {
  selectedUsers: CompactUser[];
}
export function BulkDeleteUsers({
  selectedUsers
}: BulkDeleteUsersProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedUsers.length === 0) return false;
    setIsLoading(true);
    try {
      const res = await bulkDeleteUsers(application.id, {
        user_ids: selectedUsers.map(user => user.id)
      });
      if (res.response.ok) {
        return true;
      } else {
        console.error("Failed to delete users:", res.error);
        return false;
      }
    } catch (error) {
      console.error("Failed to delete users:", error);
      return false;
    } finally {
      setIsLoading(false);
    }
  };
  const content = <div className="space-y-4 p-4">
      <p className="text-sm text-neutral-600 dark:text-neutral-400">
        Are you sure you want to delete {selectedUsers.length} user(s)?
      </p>
    </div>;
  return <BulkAction button={{
    label: "Delete",
    variant: "destructive-outline"
  }} dialog={{
    title: "Bulk Delete Users",
    description: "Delete multiple users at once.",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} loading={isLoading} />;
}