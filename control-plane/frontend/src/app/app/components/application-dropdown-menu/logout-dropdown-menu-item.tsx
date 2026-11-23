import { signOut } from "next-auth/react";
import { HiArrowLeftOnRectangle } from "react-icons/hi2";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { publicPath } from "@/lib/public-path";
import { resetApplication } from "../../providers/application-provider/provider";
export function LogoutDropdownMenuItem() {
  async function handleLogout() {
    await resetApplication();
    signOut({
      callbackUrl: publicPath("/auth/login?logout_reason=logged_out")
    });
  }
  return <DropdownMenuItem className="cursor-pointer" onClick={handleLogout}>
      <div className="flex">
        <HiArrowLeftOnRectangle className="mr-2 h-5 w-5 text-[rgb(var(--rage-muted))]" />
        <span>Log out</span>
      </div>
    </DropdownMenuItem>;
}
