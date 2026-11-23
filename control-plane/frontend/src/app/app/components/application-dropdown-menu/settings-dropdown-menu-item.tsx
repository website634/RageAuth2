import { useSession } from "next-auth/react";
import { usePathname, useRouter } from "next/navigation";
import { HiCog8Tooth } from "react-icons/hi2";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { useSettingsModalStore } from "@/store/settings-modal";
export function SettingsDropdownMenuItem() {
  const router = useRouter();
  const currentPath = usePathname();
  const settingsModalStore = useSettingsModalStore();
  const user = useSession().data?.user;
  if (!user) {
    return null;
  }
  function handleClick() {
    settingsModalStore.setClosePath(currentPath);
    router.push("/app/settings/account");
  }
  return <DropdownMenuItem className="cursor-pointer" onClick={handleClick}>
      <div>
        <div className="mb-2 flex w-full items-center gap-2">
          <Avatar className="h-10 w-10 ring-[1px] ring-neutral-500">
            {}
            <AvatarFallback className="text-lg">
              {user.username.substring(0, 2).toUpperCase()}
            </AvatarFallback>
          </Avatar>
          <div className="w-full text-left text-xs">
            <div className="mb-1 font-bold">{user.username}</div>
            {}
          </div>
        </div>
        <div className="flex">
          <HiCog8Tooth className="mr-2 h-5 w-5 text-[rgb(var(--rage-muted))]" />
          <span>Settings</span>
        </div>
      </div>
    </DropdownMenuItem>;
}
