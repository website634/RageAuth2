import Link from "next/link";
import { useSession } from "next-auth/react";
import { usePathname } from "next/navigation";
import { HiCog8Tooth, HiCreditCard, HiPaintBrush, HiUserCircle, HiXMark } from "react-icons/hi2";
export function SettingsModalNavigationMenu({
  showMobileNavigationMenu,
  onNavigation,
  onCloseNavigationMenu
}: {
  showMobileNavigationMenu: boolean;
  onNavigation: () => void;
  onCloseNavigationMenu: () => void;
}) {
  const path = usePathname();
  const isApplicationScoped = useSession().data?.user.adminScope === "application";
  const items = [{
    name: "Account",
    icon: HiUserCircle,
    to: "/app/settings/account"
  }, {
    name: "General",
    icon: HiCog8Tooth,
    to: "/app/settings/general",
    globalOnly: true
  }, {
    name: "Subscription",
    icon: HiCreditCard,
    to: "/app/settings/subscription",
    globalOnly: true
  }, {
    name: "Theme",
    icon: HiPaintBrush,
    to: "/app/settings/theme"
  }];
  return <div className={"flex flex-col bg-[rgb(var(--rage-surface))] transition-[width] duration-200 ease-out " + (showMobileNavigationMenu ? "absolute bottom-0 left-0 right-0 top-0 z-[2] w-full sm:static sm:bottom-auto sm:left-auto sm:right-auto sm:top-auto sm:w-[220px]" : "static bottom-auto left-auto right-auto top-auto w-0 sm:w-[220px]")}>
      <header className="flex h-12 min-w-[220px] items-center py-3 pl-3 pr-2">
        <div className="grow basis-auto">
          <h1 className="font-bold">Settings</h1>
        </div>
        <div aria-label="Close settings" className="h-full shrink-0 grow-0 sm:hidden">
          <button className="flex h-8 w-8 items-center justify-center rounded-md hover:bg-black/10 dark:hover:bg-white/10" onClick={onCloseNavigationMenu}>
            <HiXMark className="h-6 w-6" />
          </button>
        </div>
      </header>
      <div className="flex overflow-auto">
        <ul className="flex w-full flex-col gap-1 p-3">
          {items.filter(item => !isApplicationScoped || !("globalOnly" in item && item.globalOnly)).map((item, index) => {
          return <Link key={index} href={item.to} onClick={onNavigation} className={"flex items-center rounded-md p-1.5 text-sm " + (path.startsWith(item.to) && "bg-primary-color/15")}>
                <item.icon className="mr-2 h-5 w-5 text-[rgb(var(--rage-muted))]" />
                {item.name}
              </Link>;
        })}
        </ul>
      </div>
    </div>;
}
