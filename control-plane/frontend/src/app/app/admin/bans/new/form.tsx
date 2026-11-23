"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { CreateFormProps, FormCard, FormCardSection, FormLayout, FormSaveButton } from "../../components/form-layout";
import type { Ban } from "../types";
const ipAddressRegex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
const formSchema = z.object({
  type: z.enum(["ip_address", "hardware_id"], {
    required_error: "Type is required"
  }),
  identifier: z.string({
    required_error: "Identifier is required"
  }).min(1, "Identifier is required").max(255, "Must be a maximum of 255 characters"),
  reason: z.string().max(500, "Must be a maximum of 500 characters").optional().nullable()
}).refine(data => {
  if (data.type === "ip_address") {
    return ipAddressRegex.test(data.identifier);
  }
  return true;
}, {
  message: "Please enter a valid IP address",
  path: ["identifier"]
});
export const CreateBanForm: React.FC<CreateFormProps<Ban>> = ({
  onSuccess
}) => {
  const application = useApplication();
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      type: "hardware_id",
      identifier: "",
      reason: null
    },
    mode: "onChange"
  });
  const selectedType = form.watch("type");
  function onSubmit(values: z.infer<typeof formSchema>) {
    client.POST("/applications/{application_id}/bans", {
      params: {
        path: {
          application_id: application.id
        }
      },
      body: {
        type: values.type,
        identifier: values.identifier,
        reason: values.reason || null
      }
    }).then(res => {
      if (res.data) {
        onSuccess(res.data);
      } else if (res.response.status === 422) {
        setBackendValidationErrors(res, form);
      }
    });
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout primaryCards={<FormCard>
              <FormCardSection>
                <FormField name="type" render={({
            field
          }) => <FormItem>
                      <FormLabel>Type</FormLabel>
                      <Select onValueChange={field.onChange} defaultValue={field.value}>
                        <FormControl>
                          <SelectTrigger>
                            <SelectValue placeholder="Select a type" />
                          </SelectTrigger>
                        </FormControl>
                        <SelectContent>
                          <SelectItem value="hardware_id">Hardware ID</SelectItem>
                          <SelectItem value="ip_address">IP Address</SelectItem>
                        </SelectContent>
                      </Select>
                      <FormDescription>
                        Choose what type of identifier you want to ban.
                      </FormDescription>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
              <FormCardSection>
                <FormField name="identifier" render={({
            field
          }) => <FormItem>
                      <FormLabel>
                        {selectedType === "ip_address" ? "IP Address" : "Hardware ID"}
                      </FormLabel>
                      <FormControl>
                        <Textarea className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" rows={3} placeholder={selectedType === "ip_address" ? "192.168.1.1" : "ABC123-DEF456-GHI789"} {...field} />
                      </FormControl>
                      <FormDescription>
                        {selectedType === "ip_address" ? "Enter the IP address to ban (e.g., 192.168.1.1)." : "Enter the hardware ID to ban. This can be any identifier used by your application."}
                      </FormDescription>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
            </FormCard>} secondaryCards={<FormCard title="Reason">
              <FormCardSection>
                <FormField name="reason" render={({
            field
          }) => <FormItem>
                      <FormLabel>Reason (Optional)</FormLabel>
                      <FormControl>
                        <Textarea className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" rows={4} placeholder="Describe why this ban was created..." {...field} value={field.value || ""} />
                      </FormControl>
                      <FormDescription>
                        Optionally provide a reason for this ban. This will be recorded in the ban
                        history.
                      </FormDescription>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
            </FormCard>} actions={<FormSaveButton form={form} />}></FormLayout>
      </form>
    </Form>;
};