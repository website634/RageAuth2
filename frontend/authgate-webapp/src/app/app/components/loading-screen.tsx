import Image from "next/image";
import { Spinner } from "@/components/spinner";
export function LoadingScreen({
  finished
}: {
  finished: boolean;
}) {
  return <div className={"auth-wrapper-loading-screen-transition flex h-dvh w-full flex-col items-center justify-center " + (finished ? "invisible max-h-0 opacity-0" : "visible max-h-full opacity-100")}>
      <Image className="mb-6 h-20 w-20" src="/img/logos/Authgate_logo_transparent.png" width="256" height="256" alt="Authgate Logo" priority />
      <Spinner size="lg" />
    </div>;
}