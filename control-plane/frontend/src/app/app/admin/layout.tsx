import { JustCreatedProvider } from "./providers/just-created-provider";
import { DeveloperAccess } from "./developer-access";
export default function Layout({
  children
}: {
  children: React.ReactNode;
}) {
  return <JustCreatedProvider><DeveloperAccess>{children}</DeveloperAccess></JustCreatedProvider>;
}
