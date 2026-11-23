import { Spinner } from "@/components/spinner";
import { BrandLogo } from "@/components/brand-logo";
export function LoadingScreen({
  finished
}: {
  finished: boolean;
}) {
  return <div aria-hidden={finished} className={"auth-wrapper-loading-screen-transition fixed inset-0 z-[60] flex h-dvh w-full flex-col items-center justify-center bg-[rgb(var(--rage-bg))] " + (finished ? "pointer-events-none invisible opacity-0" : "visible opacity-100")}>
      <BrandLogo className="mb-6" markClassName="h-20 w-20 rounded-2xl" showText={false} priority />
      <Spinner size="lg" />
    </div>;
}
