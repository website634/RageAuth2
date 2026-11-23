"use client";

import { Label } from "@/components/ui/label";
export function SubscriptionSettingsMainContent() {
  return <div className="flex flex-col gap-4">
      <div>
        <Label className="font-bold">Plan</Label>
        <p className="text-sm">Selfhosted</p>
      </div>
      <hr className="h-px shrink-0 border-0 bg-zinc-300 dark:bg-zinc-700" />
    </div>;
}