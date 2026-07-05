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
                  group-hover:bg-primary-color/10 group-data-[state=open]:bg-primary-color/10
                  group-data-[state=open]:ring-1 group-data-[state=open]:ring-primary-color/30"></div>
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
                  text-white
                " style={{
            backgroundColor: bgColor
          }}>
              {initials}
            </div>
            <span className="max-w-[88px] overflow-hidden text-ellipsis whitespace-nowrap text-[12px] text-[rgb(var(--rage-foreground))]" style={{
            fontWeight: 550
          }}>
              {appName}
            </span>
          </div>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className="mr-4 w-56">
        <SelectedApplicationsDropdownMenuItem />
        <DropdownMenuSeparator className="my-[0.1rem]" />
        <ApplicationsDropdownMenuItem />
        <DropdownMenuSeparator />
        <SwitchThemeDropdownMenuItem />
        <DropdownMenuSeparator />
        <SettingsDropdownMenuItem />
        <DropdownMenuSeparator />
        <LogoutDropdownMenuItem />
      </DropdownMenuContent>
    </DropdownMenu>;
}
