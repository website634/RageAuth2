import type { Viewport } from "next";
import { Layout } from "./components/layout";
import { ApplicationProvider } from "./providers/application-provider/provider";
import { AdminSettingsProvider } from "./providers/customer-settings-provider/provider";
import { OnboardingProvider } from "./providers/onboarding-provider/provider";
export const viewport: Viewport = {
  themeColor: [{
    media: "(prefers-color-scheme: dark)",
    color: "#18181b"
  }, {
    media: "(prefers-color-scheme: light)",
    color: "#e4e4e7"
  }]
};
export default function AppLayout({
  settings,
  children
}: Readonly<{
  settings: React.ReactNode;
  children: React.ReactNode;
}>) {
  return <>
      <OnboardingProvider>
        <AdminSettingsProvider>
          <ApplicationProvider>
            <Layout>{children}</Layout>
          </ApplicationProvider>
          {settings}
        </AdminSettingsProvider>
      </OnboardingProvider>
    </>;
}