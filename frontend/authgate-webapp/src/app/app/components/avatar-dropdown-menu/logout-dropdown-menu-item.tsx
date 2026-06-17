import { signOut } from "next-auth/react";
import { HiArrowLeftOnRectangle } from "react-icons/hi2";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { resetApplication } from "../../providers/application-provider/provider";
export function LogoutDropdownMenuItem() {
  async function handleLogout() {
    await resetApplication();
    signOut({
      callbackUrl: "/auth/login?logout_reason=logged_out"
    });
  }
  return <DropdownMenuItem className="cursor-pointer data-[highlighted]:bg-black/10 dark:data-[highlighted]:bg-white/10" onClick={handleLogout}>
      <div className="flex">
        <HiArrowLeftOnRectangle className="mr-2 h-5 w-5 text-neutral-600 dark:text-neutral-400" />
        <span>Log out</span>
      </div>
    </DropdownMenuItem>;
}