"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { BulkAction } from "../../components/data-view-page";
import { bulkSetUserVariable } from "../actions";
import { CompactUser } from "../types";
const formSchema = z.object({
  name: z.string().min(1, "Name is required").max(64, "Name must be at most 64 characters"),
  value: z.string()
});
interface BulkSetUserVariableProps {
  selectedUsers: CompactUser[];
}
export function BulkSetUserVariable({
  selectedUsers
}: BulkSetUserVariableProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: "",
      value: ""
    },
    mode: "onChange"
  });
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedUsers.length === 0) return false;
    const values = form.getValues();
    setIsLoading(true);
    try {
      const res = await bulkSetUserVariable(application.id, {
        user_ids: selectedUsers.map(user => user.id),
        name: values.name.trim(),
        value: values.value
      });
      if (res.response.ok) {
        form.reset();
        return true;
      } else {
        setBackendValidationErrors(res, form, []);
        return false;
      }
    } catch (error) {
      console.error("Failed to set user variable:", error);
      return false;
    } finally {
      setIsLoading(false);
    }
  };
  const content = <Form {...form}>
      <div className="space-y-4 p-4">
        <FormField control={form.control} name="name" render={({
        field
      }) => <FormItem>
              <FormLabel>Name</FormLabel>
              <FormControl>
                <Input placeholder="variable_name" className="font-mono text-sm" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />

        <FormField control={form.control} name="value" render={({
        field
      }) => <FormItem>
              <FormLabel>Value</FormLabel>
              <FormControl>
                <Textarea placeholder="value" className="max-h-72 min-h-32 font-mono text-xs" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />

        <div className="rounded-md border border-amber-200 bg-amber-50 p-3 dark:border-amber-900/50 dark:bg-amber-950/30">
          <p className="text-sm text-amber-700 dark:text-amber-400">
            This sets the variable on the {selectedUsers.length} selected user(s),
            <strong> overwriting any existing value</strong> for this name.
          </p>
        </div>
      </div>
    </Form>;
  return <BulkAction button={{
    label: "Set variable"
  }} dialog={{
    title: "Set user variable",
    description: "Set a variable to the same value across the selected users.",
    confirmButtonLabel: "Set variable",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} form={form} loading={isLoading} />;
}