"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useSettingsModalStore } from "@/store/settings-modal";
import { SettingsModalNavigationMenu } from "./settings-modal-navigation-menu";
import { SettingsModalPage } from "./settings-modal-page";
export function SettingsModalDialog({
  pageTitle,
  pageMainContent,
  pageFooterContent,
  pageAsForm = false,
  backTo
}: {
  pageTitle: string;
  pageMainContent?: React.ReactNode;
  pageFooterContent?: React.ReactNode;
  pageAsForm?: boolean;
  backTo?: string;
}) {
  const [showMobileNavigationMenu, setShowMobileNavigationMenu] = useState(false);
  const router = useRouter();
  const settingsModalStore = useSettingsModalStore();
  useEffect(() => {
    window.addEventListener("keydown", handleKeyDown, false);
    return () => window.removeEventListener("keydown", handleKeyDown, false);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape") {
      handleClose();
    }
  };
  function handleClose() {
    router.push(settingsModalStore.closePath);
  }
  return createPortal(<div>
      <div className="fixed bottom-0 left-0 right-0 top-0 isolate z-50 flex items-center justify-center overflow-hidden bg-black/50" onClick={handleClose}>
        <div className="flex h-full w-full flex-col items-center pt-8 min-[580px]:p-8">
          <div className="relative m-auto flex h-full max-h-[690px] w-[768px] max-w-full overflow-hidden rounded-md lg:w-[960px] xl:w-[1060px]">
            <div id="settings-modal-dialog" className="flex h-full w-full grow overflow-hidden" onClick={e => e.stopPropagation()}>
              <SettingsModalNavigationMenu showMobileNavigationMenu={showMobileNavigationMenu} onNavigation={() => setShowMobileNavigationMenu(false)} onCloseNavigationMenu={() => setShowMobileNavigationMenu(false)} />
              <SettingsModalPage title={pageTitle} mainContent={pageMainContent} footerContent={pageFooterContent} backTo={backTo} asForm={pageAsForm} onOpenMobileNavigationMenu={() => setShowMobileNavigationMenu(true)} onCloseDialog={handleClose} />
            </div>
          </div>
        </div>
      </div>
    </div>, document.body);
}