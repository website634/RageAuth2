import { SettingsModalDialog } from "../components/settings-modal-dialog";
import { SubscriptionSettingsMainContent } from "./main-content";
export default function Page() {
  return <SettingsModalDialog pageTitle="Subscription" pageMainContent=<SubscriptionSettingsMainContent /> />;
}