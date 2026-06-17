import Link from "next/link";
import { HiArrowLeft, HiXMark } from "react-icons/hi2";
export function SettingsModalPageHeader({
  title,
  backTo,
  onOpenMobileNavigationMenu,
  onCloseDialog
}: {
  title: string;
  backTo?: string;
  onOpenMobileNavigationMenu: () => void;
  onCloseDialog: () => void;
}) {
  return <header className="flex h-12 items-center py-2 pl-4 pr-2">
      {backTo ? <div aria-label="Go back" className="h-full shrink-0 grow-0">
          <Link className="mr-2 flex h-8 w-8 items-center justify-center rounded-md hover:bg-black/10 dark:hover:bg-white/10" href={backTo}>
            <HiArrowLeft className="h-5 w-5" />
          </Link>
        </div> : <div aria-label="Open navigation menu" className="h-full shrink-0 grow-0">
          <button className="mr-2 flex h-8 w-8 items-center justify-center rounded-md hover:bg-black/10 dark:hover:bg-white/10 sm:hidden" onClick={onOpenMobileNavigationMenu}>
            <HiArrowLeft className="h-5 w-5" />
          </button>
        </div>}
      <div className="flex grow items-center">
        <h2 className="font-bold">{title}</h2>
      </div>
      <div aria-label="Close settings" className="h-full shrink-0 grow-0">
        <button className="flex h-8 w-8 items-center justify-center rounded-md hover:bg-black/10 dark:hover:bg-white/10" onClick={onCloseDialog}>
          <HiXMark className="h-6 w-6" />
        </button>
      </div>
    </header>;
}