"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { FormAction, FormActionSection } from "../../../components/form-layout";
import type { User } from "../../types";
const formSchema = z.object({
  new_password: z.string().min(1, "Password is required"),
  confirm_password: z.string().min(1, "Please confirm the password")
}).refine(data => data.new_password === data.confirm_password, {
  message: "Passwords do not match",
  path: ["confirm_password"]
});
export function ChangePasswordAction({
  user,
  onSuccess
}: {
  user: User;
  onSuccess: () => Promise<boolean> | boolean;
}) {
  const [message, setMessage] = useState<string | undefined>(undefined);
  const [open, setOpen] = useState<boolean>(false);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      new_password: "",
      confirm_password: ""
    },
    mode: "onChange"
  });
  useEffect(() => {
    if (!open) {
      form.reset();
      setMessage(undefined);
    }
  }, [open, form]);
  async function onSubmit(values: z.infer<typeof formSchema>) {
    const res = await client.POST("/applications/{application_id}/users/{id}/change_password", {
      params: {
        path: {
          application_id: user.application_id,
          id: user.id
        }
      },
      body: {
        new_password: values.new_password
      }
    });
    if (res.data) {
      const close = await onSuccess();
      if (close) {
        setOpen(false);
      }
    } else if (res.response.status === 422) {
      setBackendValidationErrors(res, form);
    } else {
      setMessage("An unknown error occurred.");
    }
  }
  return <FormAction open={open} onOpenChange={setOpen} button={{
    label: "Change Password"
  }} dialog={{
    title: "Change Password",
    description: "Enter a new password for this user.",
    confirmButtonLabel: "Change Password",
    showCancel: true
  }} content={<>
          {message && <FormActionSection>
              <div className="text-sm text-red-600 dark:text-red-400">{message}</div>
            </FormActionSection>}
          <FormActionSection>
            <Form {...form}>
              <form className="space-y-4">
                <FormField name="new_password" render={({
            field
          }) => <FormItem>
                      <FormLabel>New Password</FormLabel>
                      <FormControl>
                        <Input type="password" placeholder="Enter new password" autoComplete="new-password" className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
                <FormField name="confirm_password" render={({
            field
          }) => <FormItem>
                      <FormLabel>Confirm Password</FormLabel>
                      <FormControl>
                        <Input type="password" placeholder="Confirm new password" autoComplete="new-password" className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </form>
            </Form>
          </FormActionSection>
        </>} onConfirm={form.handleSubmit(onSubmit)} />;
}