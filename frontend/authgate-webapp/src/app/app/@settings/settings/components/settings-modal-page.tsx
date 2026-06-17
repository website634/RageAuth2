import { SettingsModalPageHeader } from "./settings-modal-page-header";
export function SettingsModalPage({
  title,
  backTo,
  mainContent,
  footerContent,
  asForm,
  onOpenMobileNavigationMenu,
  onCloseDialog
}: {
  title: string;
  asForm: boolean;
  mainContent?: React.ReactNode;
  footerContent?: React.ReactNode;
  backTo?: string;
  onOpenMobileNavigationMenu: () => void;
  onCloseDialog: () => void;
}) {
  const Wrapper = asForm ? "form" : "div";
  return <Wrapper className="flex w-full flex-col bg-zinc-100 dark:bg-zinc-900">
      <SettingsModalPageHeader title={title} backTo={backTo} onCloseDialog={onCloseDialog} onOpenMobileNavigationMenu={onOpenMobileNavigationMenu} />
      <hr className="h-px shrink-0 border-0 bg-zinc-300 dark:bg-zinc-700" />
      <div className="h-full overflow-auto">
        <div className="px-4 pb-6 pt-4">{mainContent}</div>
      </div>
      {footerContent && <>
          <hr className="h-px shrink-0 border-0 bg-zinc-300 dark:bg-zinc-800" />
          {footerContent}
        </>}
    </Wrapper>;
}