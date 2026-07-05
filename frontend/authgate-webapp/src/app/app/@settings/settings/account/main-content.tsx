"use client";

import { useSession } from "next-auth/react";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Label } from "@/components/ui/label";
export function AccountSettingsMainContent() {
  const session = useSession();
  const user = session.data?.user;
  if (!user) {
    return;
  }
  return <div className="flex flex-col gap-4">
      <div className="flex items-center gap-4">
        <Avatar className="ring-1 ring-neutral-500">
          {}
          <AvatarFallback>{user.username.substring(0, 2).toUpperCase()}</AvatarFallback>
        </Avatar>
        <div>
          <Label className="font-bold">Username</Label>
          <p className="text-sm">{user.username}</p>
        </div>
      </div>
      <hr className="h-px shrink-0 border-0 bg-zinc-300 dark:bg-zinc-700" />
      <div>
        <p className="text-sm">
          Your account settings are managed through your RageAuth configuration. Please make changes
          directly there.
        </p>
      </div>
    </div>;
}
