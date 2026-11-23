import Link from "next/link";
import { HiBars3BottomLeft } from "react-icons/hi2";
import { SCREENSHOT_MODE } from "@/constants";
import { APP_VERSION } from "@/version";
import { BrandLogo } from "@/components/brand-logo";
import { ApplicationDropdownMenu } from "./application-dropdown-menu/application-dropdown-menu";
export function TopBar({
  onOpenMobileSidebar
}: {
  onOpenMobileSidebar: () => void;
}) {
  return <div className="fixed top-0 z-20 h-14 w-full border-b border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] shadow-sm shadow-primary-color/5">
      <div className="flex h-full items-center">
        <div className="hidden w-60 px-4 md:block">
          <div className="flex items-center">
            <Link href="/app/admin/v2/overview" className="flex shrink-0 items-center">
              <BrandLogo brandText="RageAuth V2" textClassName="text-base" />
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
