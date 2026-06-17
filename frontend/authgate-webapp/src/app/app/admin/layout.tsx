import { JustCreatedProvider } from "./providers/just-created-provider";
export default function Layout({
  children
}: {
  children: React.ReactNode;
}) {
  return <JustCreatedProvider>{children}</JustCreatedProvider>;
}