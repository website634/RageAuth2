import { SettingsModalDialog } from "../components/settings-modal-dialog";
import { ThemeSettingsMainContent } from "./main-content";
export default function Page() {
  return <SettingsModalDialog pageTitle="Theme" pageMainContent=<ThemeSettingsMainContent /> />;
}