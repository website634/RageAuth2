import { HiXMark } from "react-icons/hi2";
import { SCREENSHOT_MODE } from "@/constants";
import { APP_VERSION } from "@/version";
import { BrandLogo } from "@/components/brand-logo";
import { SideBarContent } from "./side-bar-content";
export function SideBar({
  isMobileSidebarVisible,
  onCloseMobileSidebar
}: {
  isMobileSidebarVisible: boolean;
  onCloseMobileSidebar: () => void;
}) {
  return <div id="sidebar-navigation-container" className={`sidebar-transition fixed left-0 top-0 z-30 flex h-full items-start md:top-14 md:z-10 md:ml-0 md:flex md:h-[calc(100%-3.5rem)] ${isMobileSidebarVisible ? "ml-0" : "ml-[calc(-1*(100vw-4rem))]"}`}>
      <nav className="flex h-full min-h-full w-[calc(100vw-4rem)] max-w-[22.5rem] flex-col border-r border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-elevated))] md:w-60">
        <div id="sidebar-mobile-logo-container" className="mb-4 flex h-14 items-center border-b border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 shadow-sm shadow-primary-color/5 md:hidden">
          <div className="flex items-center">
            <BrandLogo brandText="RageAuth V2" textClassName="text-base" />
            {!SCREENSHOT_MODE && <span className="ml-2 font-mono text-xs text-zinc-500">{APP_VERSION}</span>}
          </div>
        </div>
        <SideBarContent onNavigateMobile={onCloseMobileSidebar} />
      </nav>
      {isMobileSidebarVisible ? <button id="sidebar-mobile-close-button" className="absolute left-full top-0 m-4 rounded-full bg-transparent px-0 py-0 hover:bg-white/50 md:hidden" onClick={onCloseMobileSidebar}>
          <HiXMark className="h-8 w-8 text-white"></HiXMark>
        </button> : null}
    </div>;
}
