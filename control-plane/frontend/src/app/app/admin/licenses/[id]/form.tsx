"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { ApprovalDialog } from "@/app/app/admin/v2/approval-dialog";
import { v2ApiFetch } from "@/app/app/admin/v2/api";
import type { ApprovalCredentials } from "@/app/app/admin/v2/types";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { adminApiFetch } from "@/lib/extra-api";
import { FormCard, FormCardSection, FormLayout, FormSaveButton, UpdateFormProps } from "../../components/form-layout";
import { LicenseDurationInput } from "../components/license-duration-input";
import { LicenseUsageStatus } from "../components/license-usage-status";
import type { License } from "../types";
import { DeleteLicenseButton } from "./delete-license-button";
import { useDeveloperRole } from "../../developer-access";
import { DeveloperLicense } from "../developer-license";
type LicenseType = {
  id: string;
  name: string;
  limited_to_minutes: number | null;
  is_credentials_license: boolean;
  is_active: boolean;
};
const formSchema = z.object({
  code: z.string({
    required_error: "Code is required"
  }).min(3, "Must be at least 3 characters").max(255, "Must be a maximum of 255 characters"),
  license_type_id: z.string().nullable(),
  limited_to_minutes: z.number().nullable(),
  is_credentials_license: z.boolean()
});
export const UpdateLicenseForm: React.FC<UpdateFormProps<License>> = ({
  object,
  onSuccess,
  disabled,
  ...props
}) => {
  const application = useApplication();
  const developer = useDeveloperRole();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [note, setNote] = useState(object.note || "");
  const [savingNote, setSavingNote] = useState(false);
  const [savingBan, setSavingBan] = useState(false);
  const [resettingHwid, setResettingHwid] = useState(false);
  const [resettingGpuHwid, setResettingGpuHwid] = useState(false);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      code: object.code,
      license_type_id: object.license_type_id ?? null,
      limited_to_minutes: object.limited_to_minutes,
      is_credentials_license: object.is_credentials_license
    },
    mode: "onChange"
  });
  const selectedLicenseTypeId = form.watch("license_type_id");
  useEffect(() => {
    adminApiFetch<LicenseType[]>(`/applications/${application.id}/license_types`).then(types => {
      setLicenseTypes(types.filter(type => type.is_active !== false || type.id === object.license_type_id));
    });
  }, [application.id, object.license_type_id]);
  useEffect(() => {
    setNote(object.note || "");
    form.reset({
      code: object.code,
      license_type_id: object.license_type_id ?? null,
      limited_to_minutes: object.limited_to_minutes,
      is_credentials_license: object.is_credentials_license
    });
  }, [form, object]);
  async function saveNote() {
    setSavingNote(true);
    try {
      await adminApiFetch<License>(`/applications/${application.id}/licenses/${object.id}/note`, {
        method: "POST",
        body: JSON.stringify({
          note: note.trim() || null
        })
      });
      onSuccess();
    } finally {
      setSavingNote(false);
    }
  }
  async function toggleBan() {
    setSavingBan(true);
    try {
      await adminApiFetch<License>(`/applications/${application.id}/licenses/${object.id}/${object.is_banned ? "unban" : "ban"}`, {
        method: "POST"
      });
      onSuccess();
    } finally {
      setSavingBan(false);
    }
  }
  async function resetHwid() {
    if (!window.confirm("Reset the machine HWID binding for this license? The user will need to authenticate from a device again.")) {
      return;
    }
    setResettingHwid(true);
    try {
      await adminApiFetch<License>(`/applications/${application.id}/licenses/${object.id}/reset_hwid`, {
        method: "POST"
      });
      toast("HWID reset");
      onSuccess();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "HWID reset failed");
    } finally {
      setResettingHwid(false);
    }
  }
  async function resetGpuHwid() {
    if (!window.confirm("Reset only the GPU HWID binding for this license? The machine HWID will stay registered.")) {
      return;
    }
    setResettingGpuHwid(true);
    try {
      await adminApiFetch<License>(`/applications/${application.id}/licenses/${object.id}/reset_gpu_hwid`, {
        method: "POST"
      });
      toast("GPU HWID reset");
      onSuccess();
    } finally {
      setResettingGpuHwid(false);
    }
  }
  async function resetV2DeviceKey(credentials: ApprovalCredentials) {
    const userId = object.activated_by_user_id;
    if (!userId) {
      throw new Error("This license has no activated V2 user to reset.");
    }
    await v2ApiFetch(application.id, `/device-bindings/${encodeURIComponent(userId)}/reset`, {
      method: "POST",
      body: JSON.stringify(credentials)
    });
    toast("V2 device key reset");
    onSuccess();
  }
  function applyLicenseType(id: string | null) {
    form.setValue("license_type_id", id, {
      shouldDirty: true,
      shouldValidate: true
    });
    const licenseType = licenseTypes.find(type => type.id === id);
    if (licenseType) {
      form.setValue("limited_to_minutes", licenseType.limited_to_minutes, {
        shouldDirty: true,
        shouldValidate: true
      });
      form.setValue("is_credentials_license", licenseType.is_credentials_license, {
        shouldDirty: true,
        shouldValidate: true
      });
    }
  }
  function onSubmit(values: z.infer<typeof formSchema>) {
    client.PUT("/applications/{application_id}/licenses/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: object.id
        }
      },
      body: {
        code: values.code,
        limited_to_minutes: values.limited_to_minutes,
        is_credentials_license: values.is_credentials_license,
        license_type_id: values.license_type_id
      } as any
    }).then(res => {
      if (res.data) {
        form.reset({
          code: res.data.code,
          license_type_id: (res.data as License).license_type_id ?? null,
          limited_to_minutes: res.data.limited_to_minutes,
          is_credentials_license: res.data.is_credentials_license
        });
        onSuccess();
      } else if (res.response.status === 422) {
        setBackendValidationErrors(res, form);
      }
    });
  }
  if (developer) return <DeveloperLicense license={object} resetHwid={resetHwid} resetting={resettingHwid} />;
  return <Form {...form} {...props}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout primaryCards={<fieldset disabled={disabled}>
              <FormCard>
                <FormCardSection>
                  <FormField name="code" render={({
              field
            }) => <FormItem>
                        <FormLabel>Code</FormLabel>
                        <FormControl>
                          <Input placeholder="code" {...field} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>} />
                  <FormField name="license_type_id" render={({
              field
            }) => <FormItem className="mt-5">
                        <FormLabel>License Type</FormLabel>
                        <FormControl>
                          <select className="flex h-9 w-full rounded-md border border-zinc-200 bg-transparent px-3 py-1 text-sm shadow-sm dark:border-zinc-700 dark:bg-zinc-900" value={field.value ?? ""} onChange={event => applyLicenseType(event.target.value || null)}>
                            <option value="">Custom</option>
                            {licenseTypes.map(licenseType => <option key={licenseType.id} value={licenseType.id}>
                                {licenseType.name}
                              </option>)}
                          </select>
                        </FormControl>
                        <FormDescription>
                          Selecting a type locks this key to that duration and credential mode.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                </FormCardSection>
              </FormCard>
            </fieldset>} secondaryCards={<>
              <FormCard title="Source">
                <FormCardSection>
                  <div className="space-y-3 text-sm">
                    <div>
                      <div className="text-xs font-medium uppercase text-neutral-500 dark:text-neutral-400">License Type</div>
                      <div>{object.license_type_name || "Custom"}</div>
                    </div>
                    <div>
                      <div className="text-xs font-medium uppercase text-neutral-500 dark:text-neutral-400">Reseller</div>
                      <div>{object.reseller_name || "Admin"}</div>
                    </div>
                  </div>
                </FormCardSection>
              </FormCard>
              <FormCard title="Duration">
                <FormCardSection>
                  <fieldset disabled={disabled || !!selectedLicenseTypeId}>
                    <FormField name="limited_to_minutes" render={({
              field
            }) => <FormItem>
                        <FormControl>
                          <LicenseDurationInput form={form} name={field.name} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>} />
                  </fieldset>
                </FormCardSection>
              </FormCard>
              <FormCard>
                <LicenseUsageStatus className="p-5" license={object} />
              </FormCard>
              <FormCard title="License Controls">
                <FormCardSection>
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <Label htmlFor="license-note">Note</Label>
                      <Textarea id="license-note" value={note} onChange={event => setNote(event.target.value)} />
                      <Button type="button" variant="secondary" onClick={saveNote} disabled={savingNote}>
                        Save note
                      </Button>
                    </div>
                    <div className="space-y-2">
                      <div className="text-xs font-medium uppercase text-neutral-500 dark:text-neutral-400">Access</div>
                      <div className="text-sm">{object.is_banned ? "License is banned" : "License is allowed"}</div>
                      <Button type="button" variant={object.is_banned ? "secondary" : "destructive-outline"} onClick={toggleBan} disabled={savingBan}>
                        {object.is_banned ? "Unban license" : "Ban license"}
                      </Button>
                    </div>
                    <div className="space-y-3">
                      <div>
                        <div className="text-xs font-medium uppercase text-neutral-500 dark:text-neutral-400">Device bindings</div>
                        <div className="mt-2 space-y-2 text-xs">
                          <div>
                            <div className="font-medium text-neutral-600 dark:text-neutral-300">HWID</div>
                            {(object.hardware_ids?.length || 0) > 0 ? <div className="mt-1 space-y-1">
                                {object.hardware_ids?.map(hwid => <div key={hwid} className="break-all rounded-md border border-zinc-200 bg-zinc-50 px-2 py-1 font-mono dark:border-zinc-800 dark:bg-zinc-950">
                                    {hwid}
                                  </div>)}
                              </div> : <div className="text-neutral-500 dark:text-neutral-400">No HWID registered</div>}
                          </div>
                          <div>
                            <div className="font-medium text-neutral-600 dark:text-neutral-300">GPU ID</div>
                            {(object.gpu_hardware_ids?.length || 0) > 0 ? <div className="mt-1 space-y-1">
                                {object.gpu_hardware_ids?.map(gpuHwid => <div key={gpuHwid} className="break-all rounded-md border border-zinc-200 bg-zinc-50 px-2 py-1 font-mono dark:border-zinc-800 dark:bg-zinc-950">
                                    {gpuHwid}
                                  </div>)}
                              </div> : <div className="text-neutral-500 dark:text-neutral-400">No GPU ID registered</div>}
                          </div>
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button type="button" variant="destructive-outline" onClick={resetHwid} disabled={!object.activated_by_user_id || resettingHwid || (object.hardware_ids?.length || 0) === 0}>
                          Reset HWID
                        </Button>
                        <Button type="button" variant="secondary" onClick={resetGpuHwid} disabled={!object.activated_by_user_id || resettingGpuHwid || (object.gpu_hardware_ids?.length || 0) === 0}>
                          Reset GPU ID
                        </Button>
                        <ApprovalDialog
                          title="Reset V2 protected device key"
                          description="Use this for RA2-105. This revokes active V2 sessions and lets the next successful license login bind a new protected device key. Machine HWID and GPU ID are unchanged."
                          actionLabel="Reset V2 device key"
                          variant="destructive"
                          disabled={!object.activated_by_user_id}
                          onApprove={resetV2DeviceKey}
                        />
                      </div>
                    </div>
                  </div>
                </FormCardSection>
              </FormCard>
              <FormCard title="Misc">
                <FormCardSection>
                  <fieldset disabled={disabled || !!selectedLicenseTypeId}>
                    <FormField name="is_credentials_license" render={({
              field
            }) => <FormItem>
                        <FormControl>
                          <div className="flex items-center space-x-2">
                            <Label>Credentials License</Label>
                            <Switch className="dark:data-[state=unchecked]:bg-zinc-700" checked={field.value} onCheckedChange={field.onChange} />
                          </div>
                        </FormControl>
                        <FormDescription>
                          When enabled, license activation creates a new user account where the
                          license code serves as the login credentials. When disabled, the license
                          can only be activated by existing users.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                  </fieldset>
                </FormCardSection>
              </FormCard>
            </>} actions={<>
              <DeleteLicenseButton license={object} />
              <fieldset disabled={disabled}>
                <FormSaveButton form={form} />
              </fieldset>
            </>}></FormLayout>
      </form>
    </Form>;
};
