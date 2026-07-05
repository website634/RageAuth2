"use client";

import { useState } from "react";
import { SCREENSHOT_MODE_HIDE_SIDEBAR } from "@/constants";
import { SideBarBackdrop } from "./sidebar/side-bar-backdrop";
import { SideBar } from "./sidebar/sidebar";
import { TopBar } from "./topbar";
function Layout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  const [isMobileSidebarVisible, setIsMobileSidebarVisible] = useState(false);
  return <div className="flex min-h-screen">
      <TopBar onOpenMobileSidebar={() => setIsMobileSidebarVisible(true)} />
      {!SCREENSHOT_MODE_HIDE_SIDEBAR && <>
          <SideBar isMobileSidebarVisible={isMobileSidebarVisible} onCloseMobileSidebar={() => setIsMobileSidebarVisible(false)} />
          <SideBarBackdrop isMobileSidebarVisible={isMobileSidebarVisible} onBackdropClick={() => setIsMobileSidebarVisible(false)} />
        </>}
      <main className={`w-full pt-14 ${SCREENSHOT_MODE_HIDE_SIDEBAR ? "" : "md:pl-60"}`}>
        {children}
      </main>
    </div>;
}

export default Layout;
