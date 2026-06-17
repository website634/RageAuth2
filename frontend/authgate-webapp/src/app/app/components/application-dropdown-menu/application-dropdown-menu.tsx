"use client";

import { useSession } from "next-auth/react";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { DropdownMenu, DropdownMenuContent, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { ApplicationsDropdownMenuItem } from "./applications-dropdown-menu-item";
import { LogoutDropdownMenuItem } from "./logout-dropdown-menu-item";
import { SelectedApplicationsDropdownMenuItem } from "./selected-application-dropdown-menu-item";
import { SettingsDropdownMenuItem } from "./settings-dropdown-menu-item";
import { SwitchThemeDropdownMenuItem } from "./switch-theme-dropdown-menu-item";
import { generateColorFromString, getInitials } from "./utils";
export function ApplicationDropdownMenu() {
  const user = useSession().data?.user;
  const application = useApplication();
  if (!user) {
    return null;
  }
  if (!application) {
    return null;
  }
  const appName = application.name;
  const initials = getInitials(appName);
  const bgColor = generateColorFromString(appName);
  return <DropdownMenu>
      <DropdownMenuTrigger asChild className="group">
        <button className="relative outline-none">
          <div className="absolute bottom-0 left-0 right-0 top-0 -mb-1 -ml-1 -mr-2 -mt-1 rounded-lg transition duration-200 
                  group-hover:bg-black/10 group-data-[state=open]:bg-black/10
                  group-data-[state=open]:ring-1 group-data-[state=open]:ring-neutral-400/50
                  dark:group-hover:bg-white/10 dark:group-data-[state=open]:bg-white/10
                  dark:group-data-[state=open]:ring-white/30"></div>
          <div className="flex items-center gap-2">
            <div className="
                  flex
                  h-7
                  w-7
                  items-center
                  justify-center
                  rounded-lg
                  text-xs
                  font-light
                  text-neutral-900
                  dark:text-neutral-100
                " style={{
            backgroundColor: bgColor
          }}>
              {initials}
            </div>
            <span className="max-w-[88px] overflow-hidden text-ellipsis whitespace-nowrap text-[12px] text-neutral-900 dark:text-neutral-100" style={{
            fontWeight: 550
          }}>
              {appName}
            </span>
          </div>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="mr-4 w-56 border-zinc-300 bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-800">
        <SelectedApplicationsDropdownMenuItem />
        <DropdownMenuSeparator className="my-[0.1rem]" />
        <ApplicationsDropdownMenuItem />
        <DropdownMenuSeparator className="bg-zinc-300 dark:bg-zinc-700" />
        <SwitchThemeDropdownMenuItem />
        <DropdownMenuSeparator className="bg-zinc-300 dark:bg-zinc-700" />
        <SettingsDropdownMenuItem />
        <DropdownMenuSeparator className="bg-zinc-300 dark:bg-zinc-700" />
        <LogoutDropdownMenuItem />
      </DropdownMenuContent>
    </DropdownMenu>;
}