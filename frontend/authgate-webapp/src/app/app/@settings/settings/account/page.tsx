import { SettingsModalDialog } from "../components/settings-modal-dialog";
import { AccountSettingsMainContent } from "./main-content";
export default function Page() {
  return <SettingsModalDialog pageTitle="Account" pageMainContent=<AccountSettingsMainContent /> />;
}