import { Spinner } from "@/components/spinner";
import { BrandLogo } from "@/components/brand-logo";
export function LoadingScreen({
  finished
}: {
  finished: boolean;
}) {
  return <div className={"auth-wrapper-loading-screen-transition flex h-dvh w-full flex-col items-center justify-center " + (finished ? "invisible max-h-0 opacity-0" : "visible max-h-full opacity-100")}>
      <BrandLogo className="mb-6" markClassName="h-20 w-20 rounded-2xl" showText={false} priority />
      <Spinner size="lg" />
    </div>;
}
