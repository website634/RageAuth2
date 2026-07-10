"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { CopyableParagraph } from "@/components/ui/copyable-paragraph";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { client } from "@/lib/api";
import { FormSaveButton } from "../components/form-layout";
import { Application } from "./types";
const formSchema = z.object({
  name: z.string({
    required_error: "Name is required"
  }).min(3, "Must be at least 3 characters").max(255, "Must be a maximum of 255 characters"),
  settings: z.object({
    allow_anonymous_access: z.boolean(),
    enable_token_auth: z.boolean(),
    enable_request_signing: z.boolean(),
    enable_response_signing: z.boolean(),
    enable_legacy_auth: z.boolean(),
    use_device_authentication: z.boolean()
  })
});
export const UpdateApplicationForm: React.FC<React.HTMLAttributes<HTMLFormElement> & {
  application: Application;
  onSuccess: (obj: Application) => void;
}> = ({
  application,
  onSuccess
}) => {
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const form = useForm<z.infer<typeof formSchema>>({
    mode: "onChange",
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: application.name,
      settings: {
        allow_anonymous_access: application.settings.allow_anonymous_access,
        enable_token_auth: application.settings.enable_token_auth,
        enable_request_signing: application.settings.enable_request_signing,
        enable_response_signing: application.settings.enable_response_signing,
        enable_legacy_auth: application.settings.enable_legacy_auth,
        use_device_authentication: application.settings.use_device_authentication
      }
    }
  });
  function onSubmit(values: z.infer<typeof formSchema>) {
    setLoading(true);
    client.PUT("/applications/{application_id}", {
      params: {
        path: {
          application_id: application.id
        }
      },
      body: values
    }).then(res => {
      if (res.data) {
        form.reset(res.data);
        onSuccess(res.data);
      } else {
        setMessage("An unknown error occured.");
      }
    }).finally(() => {
      setLoading(false);
    });
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)} className="relative space-y-4">
        <div className="space-y-1">
          <Label>Application ID</Label>
          <CopyableParagraph className="text-sm">{application.id}</CopyableParagraph>
        </div>
        <FormField control={form.control} name="name" render={({
        field
      }) => <FormItem>
              <FormLabel>Application name</FormLabel>
              <FormControl>
                <Input placeholder="name" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />
        <div className="space-y-4 border-t border-zinc-200 dark:border-zinc-700"></div>

        <FormField control={form.control} name="settings.enable_token_auth" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Enable token auth</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} disabled={loading} />
                </div>
              </FormControl>
              <FormDescription>
                Recommended. Uses session-based opaque tokens handled by the RageAuth SDK.
              </FormDescription>
              <FormMessage />
            </FormItem>} />
        <FormField control={form.control} name="settings.enable_legacy_auth" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Enable legacy auth</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} disabled={loading} />
                </div>
              </FormControl>
              <FormDescription>
                Not recommended. Accepts legacy license-code headers (x-api-key/secret/license-code).
              </FormDescription>
              <FormMessage />
            </FormItem>} />

        <FormField control={form.control} name="settings.allow_anonymous_access" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Allow anonymous access</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} />
                </div>
              </FormControl>
              <FormDescription>
                Enable this to allow users to access your app without logging in. Anonymous users
                will only see public content.
              </FormDescription>
              <FormMessage />
            </FormItem>} />

        <FormField control={form.control} name="settings.use_device_authentication" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Use device authentication</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} disabled={loading} />
                </div>
              </FormControl>
              <FormDescription>
                Device tracking by hardware ID. When enabled, users can only log in from registered
                devices. New devices are registered automatically on first successful login.
              </FormDescription>
              <FormMessage />
            </FormItem>} />

        <FormField control={form.control} name="settings.enable_request_signing" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Request signing</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} disabled={loading} />
                </div>
              </FormControl>
              <FormDescription>
                When enabled, RageAuth expects and verifies HMAC-SHA256 signature for every request
                to prevent tampering/replay.
              </FormDescription>
              <FormMessage />
            </FormItem>} />

        <FormField control={form.control} name="settings.enable_response_signing" render={({
        field
      }) => <FormItem>
              <FormControl>
                <div className="flex items-center space-x-2">
                  <Label>Response signing</Label>
                  <Switch checked={field.value} onCheckedChange={field.onChange} disabled={loading} />
                </div>
              </FormControl>
              <FormDescription>
                When enabled, RageAuth signs all API responses with HMAC-SHA256 signature so clients
                can verify response authenticity.
              </FormDescription>
              <FormMessage />
            </FormItem>} />

        <FormSaveButton form={form} loading={loading} className="absolute right-0" text="Update" />
        {message && <p className="mt-8 text-sm">{message}</p>}
      </form>
    </Form>;
};
