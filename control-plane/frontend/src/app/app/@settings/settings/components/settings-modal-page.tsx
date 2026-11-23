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
  return <Wrapper className="flex w-full flex-col bg-[rgb(var(--rage-bg))]">
      <SettingsModalPageHeader title={title} backTo={backTo} onCloseDialog={onCloseDialog} onOpenMobileNavigationMenu={onOpenMobileNavigationMenu} />
      <hr className="h-px shrink-0 border-0 bg-[rgb(var(--rage-border))]" />
      <div className="h-full overflow-auto">
        <div className="px-4 pb-6 pt-4">{mainContent}</div>
      </div>
      {footerContent && <>
          <hr className="h-px shrink-0 border-0 bg-[rgb(var(--rage-border))]" />
          {footerContent}
        </>}
    </Wrapper>;
}
