"use client";

import { useSession } from "next-auth/react";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { DropdownMenu, DropdownMenuContent, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { LogoutDropdownMenuItem } from "./logout-dropdown-menu-item";
import { SettingsDropdownMenuItem } from "./settings-dropdown-menu-item";
import { SwitchThemeDropdownMenuItem } from "./switch-theme-dropdown-menu-item";
export function AvatarDropdownMenu() {
  const user = useSession().data?.user;
  if (!user) {
    return null;
  }
  return <DropdownMenu>
      <DropdownMenuTrigger asChild className="group">
        <button className="outline-none">
          <Avatar className="ring-neutral-500 group-data-[state=closed]:ring-[1px] group-data-[state=open]:ring-2">
            {}
            <AvatarFallback>{user.username.substring(0, 2).toUpperCase()}</AvatarFallback>
          </Avatar>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="mr-4 w-56">
        <SettingsDropdownMenuItem />
        <DropdownMenuSeparator />
        <SwitchThemeDropdownMenuItem />
        <DropdownMenuSeparator />
        <LogoutDropdownMenuItem />
        {}
        {}
      </DropdownMenuContent>
    </DropdownMenu>;
}
