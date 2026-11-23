"use client";

import { useEffect, useRef, useState } from "react";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { SettingsModalDialog } from "../components/settings-modal-dialog";
import { getAdminSettingsOptions } from "./actions";
import { UpdateAdminSettingsForm, UpdateAdminSettingsFormHandle } from "./form";
import { AdminSettings, AdminSettingsOptions } from "./types";
export default function Page() {
  const formRef = useRef<UpdateAdminSettingsFormHandle>(null);
  const {
    settings,
    setSettings
  } = useAdminSettings();
  const [isLoading, setIsLoading] = useState(false);
  const [isFormDirty, setIsFormDirty] = useState<boolean>(false);
  const [settingsOptions, setSettingsOptions] = useState<AdminSettingsOptions | undefined>(undefined);
  useEffect(() => {
    async function fetchSettingsOptions() {
      const rv = await getAdminSettingsOptions();
      if (rv) {
        setSettingsOptions(rv);
      }
    }
    fetchSettingsOptions();
  }, []);
  function handleSuccess(newSettings: AdminSettings) {
    setSettings(newSettings);
  }
  function handleCancel() {
    formRef.current?.resetForm();
  }
  function handleUpdate() {
    formRef.current?.submitForm();
  }
  let pageMainContent = <Spinner size="sm" className="mx-0" />;
  if (settings && settingsOptions) {
    pageMainContent = <UpdateAdminSettingsForm ref={formRef} currentSettings={settings} settingsOptions={settingsOptions} onDirtyChanged={setIsFormDirty} onLoadingChanged={setIsLoading} onSuccess={handleSuccess} />;
  }
  let pageFooterContent = undefined;
  if (isFormDirty) {
    pageFooterContent = <div className="flex items-center justify-end gap-3 p-3">
        <Button variant="ghost" size="lg" className="shrink" onClick={handleCancel}>
          Cancel
        </Button>
        <Button variant="primary" size="lg" className="shrink" disabled={isLoading} onClick={handleUpdate}>
          {isLoading && <Spinner size="xs" className="mr-2" />}
          Update
        </Button>
      </div>;
  }
  return <SettingsModalDialog pageTitle="General" pageMainContent={pageMainContent} pageFooterContent={pageFooterContent} />;
}