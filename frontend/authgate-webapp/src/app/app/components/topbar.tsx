import Image from "next/image";
import Link from "next/link";
import { HiBars3BottomLeft } from "react-icons/hi2";
import { SCREENSHOT_MODE } from "@/constants";
import { APP_VERSION } from "@/version";
import { ApplicationDropdownMenu } from "./application-dropdown-menu/application-dropdown-menu";
export function TopBar({
  onOpenMobileSidebar
}: {
  onOpenMobileSidebar: () => void;
}) {
  return <div className="fixed top-0 z-20 h-14 w-full border-b border-b-zinc-300 bg-zinc-50 shadow-sm dark:border-b-zinc-700 dark:bg-zinc-800 dark:shadow-black/30">
      <div className="flex h-full items-center">
        <div className="hidden w-60 px-4 md:block">
          <div className="flex items-center">
            <Link href="/app/admin/users" className="flex shrink-0 items-center">
              <Image className="inline-block h-9 w-auto" src="/img/logos/Authgate_logo_letters_transparent.png" width={400} height={100} alt="Authgate Logo" />
            </Link>
            {!SCREENSHOT_MODE && <span className="ml-2 font-mono text-xs text-zinc-500">{APP_VERSION}</span>}
          </div>
        </div>
        <HiBars3BottomLeft className="mx-4 h-5 w-5 md:hidden" onClick={onOpenMobileSidebar} />
        <div className="mr-4 flex w-full items-center justify-end gap-5">
          <ApplicationDropdownMenu />
        </div>
      </div>
    </div>;
}