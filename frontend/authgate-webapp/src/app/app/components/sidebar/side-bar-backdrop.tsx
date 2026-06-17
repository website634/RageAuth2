export function SideBarBackdrop({
  isMobileSidebarVisible,
  onBackdropClick
}: {
  isMobileSidebarVisible: boolean;
  onBackdropClick: () => void;
}) {
  return <div className={`sidebar-backdrop-transition fixed left-0 top-0 z-20 h-screen w-screen bg-black md:hidden ${isMobileSidebarVisible ? "visible opacity-50" : "invisible opacity-0"}`} onClick={onBackdropClick}></div>;
}