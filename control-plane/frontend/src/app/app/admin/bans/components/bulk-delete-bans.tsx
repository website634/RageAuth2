"use client";

import { useState } from "react";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { BulkAction } from "../../components/data-view-page";
import { bulkDeleteBans } from "../actions";
import type { CompactBan } from "../types";
interface BulkDeleteBansProps {
  selectedBans: CompactBan[];
}
export function BulkDeleteBans({
  selectedBans
}: BulkDeleteBansProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedBans.length === 0) return false;
    setIsLoading(true);
    try {
      const res = await bulkDeleteBans(application.id, {
        ban_ids: selectedBans.map(ban => ban.id)
      });
      if (res.response.ok) {
        return true;
      } else {
        console.error("Failed to delete bans:", res.error);
        return false;
      }
    } catch (error) {
      console.error("Failed to delete bans:", error);
      return false;
    } finally {
      setIsLoading(false);
    }
  };
  const content = <div className="space-y-4 p-4">
      <p className="text-sm text-neutral-600 dark:text-neutral-400">
        Are you sure you want to delete {selectedBans.length} ban(s)?
      </p>
    </div>;
  return <BulkAction button={{
    label: "Delete",
    variant: "destructive-outline"
  }} dialog={{
    title: "Bulk Delete Bans",
    description: "Delete multiple bans at once.",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} loading={isLoading} />;
}