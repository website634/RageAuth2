"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { forwardRef, useEffect, useImperativeHandle, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useAltFormState } from "@/lib/use-alt-form-state";
import { updateAdminSettings } from "./actions";
import { AdminSettings, AdminSettingsOptions, UpdateAdminSettingsRequest } from "./types";
export type UpdateAdminSettingsFormHandle = {
  resetForm: () => void;
  submitForm: () => Promise<void>;
};
const formSchema = z.object({
  time_zone: z.string({
    required_error: "Time zone is required"
  }),
  date_format: z.string({
    required_error: "Date format is required"
  }),
  time_format: z.string({
    required_error: "Time format is required"
  })
});
export const UpdateAdminSettingsForm = forwardRef<UpdateAdminSettingsFormHandle, React.HTMLAttributes<HTMLFormElement> & {
  currentSettings: AdminSettings;
  settingsOptions: AdminSettingsOptions;
  onSuccess: (obj: AdminSettings) => void;
  onDirtyChanged: (dirty: boolean) => void;
  onLoadingChanged: (loading: boolean) => void;
}>(({
  currentSettings,
  settingsOptions,
  onSuccess,
  onDirtyChanged,
  onLoadingChanged
}, ref) => {
  const [message, setMessage] = useState<string | undefined>();
  const form = useForm<z.infer<typeof formSchema>>({
    mode: "onSubmit",
    resolver: zodResolver(formSchema),
    defaultValues: currentSettings
  });
  const {
    isDirtyAlt
  } = useAltFormState(form);
  async function onSubmit(values: z.infer<typeof formSchema>) {
    onLoadingChanged(true);
    const rv = await updateAdminSettings(values as UpdateAdminSettingsRequest);
    if (rv) {
      form.reset(rv);
      onSuccess(rv);
    } else {
      setMessage("An unknown error occured.");
    }
    onLoadingChanged(false);
  }
  useEffect(() => {
    onDirtyChanged(isDirtyAlt);
  }, [isDirtyAlt, onDirtyChanged]);
  useImperativeHandle(ref, () => ({
    resetForm: () => form.reset(currentSettings),
    submitForm: () => form.handleSubmit(onSubmit)()
  }));
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <div className="flex flex-col gap-6">
          <div id="date-time-settings">
            <h3 className="pb-3 text-lg font-bold">Date & time</h3>
            <div className="flex max-w-sm flex-col gap-5">
              <FormField control={form.control} name="time_zone" render={({
              field
            }) => <FormItem>
                    <FormLabel>Time zone</FormLabel>
                    <FormControl>
                      <Select onValueChange={field.onChange} defaultValue={field.value} value={field.value}>
                        <FormControl>
                          <SelectTrigger>
                            <SelectValue placeholder="Select a time zone" />
                          </SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          {settingsOptions.time_zone.sort((a, b) => a.localeCompare(b)).map((tz, idx) => <SelectItem key={idx} value={tz}>
                                {tz}
                              </SelectItem>)}
                        </SelectContent>
                      </Select>
                    </FormControl>
                    <FormMessage />
                  </FormItem>} />
              <FormField control={form.control} name="time_format" render={({
              field
            }) => <FormItem>
                    <FormLabel>Time format</FormLabel>
                    <FormControl>
                      <Select onValueChange={field.onChange} defaultValue={field.value} value={field.value}>
                        <FormControl>
                          <SelectTrigger>
                            <SelectValue placeholder="Select a time format" />
                          </SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          {settingsOptions.time_format.sort((a, b) => a.localeCompare(b)).map((fmt, idx) => <SelectItem key={idx} value={fmt}>
                                {fmt}
                              </SelectItem>)}
                        </SelectContent>
                      </Select>
                    </FormControl>
                    <FormMessage />
                  </FormItem>} />
              <FormField control={form.control} name="date_format" render={({
              field
            }) => <FormItem>
                    <FormLabel>Date format</FormLabel>
                    <FormControl>
                      <Select onValueChange={field.onChange} defaultValue={field.value} value={field.value}>
                        <FormControl>
                          <SelectTrigger>
                            <SelectValue placeholder="Select a date format" />
                          </SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          {settingsOptions.date_format.sort((a, b) => a.localeCompare(b)).map((fmt, idx) => <SelectItem key={idx} value={fmt}>
                                {fmt}
                              </SelectItem>)}
                        </SelectContent>
                      </Select>
                    </FormControl>
                    <FormMessage />
                  </FormItem>} />
            </div>
          </div>
        </div>
        {message && <p className="mt-8 text-sm">{message}</p>}
      </form>
    </Form>;
});

// @ts-ignore
UpdateAdminSettingsForm.displayName = "UpdateAdminSettingsForm";