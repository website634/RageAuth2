"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { BulkAction } from "../../components/data-view-page";
import { bulkDeleteUserVariable } from "../actions";
import { CompactUser } from "../types";
const formSchema = z.object({
  name: z.string().min(1, "Name is required").max(64, "Name must be at most 64 characters")
});
interface BulkDeleteUserVariableProps {
  selectedUsers: CompactUser[];
}
export function BulkDeleteUserVariable({
  selectedUsers
}: BulkDeleteUserVariableProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: ""
    },
    mode: "onChange"
  });
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedUsers.length === 0) return false;
    const values = form.getValues();
    setIsLoading(true);
    try {
      const res = await bulkDeleteUserVariable(application.id, {
        user_ids: selectedUsers.map(user => user.id),
        name: values.name.trim()
      });
      if (res.response.ok) {
        form.reset();
        return true;
      } else {
        setBackendValidationErrors(res, form, []);
        return false;
      }
    } catch (error) {
      console.error("Failed to delete user variable:", error);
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

        <div className="rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900/50 dark:bg-red-950/30">
          <p className="text-sm text-red-700 dark:text-red-400">
            This permanently removes the variable from the {selectedUsers.length} selected user(s).
            Users without it are left unchanged.
          </p>
        </div>
      </div>
    </Form>;
  return <BulkAction button={{
    label: "Delete variable",
    variant: "destructive-outline"
  }} dialog={{
    title: "Delete user variable",
    description: "Remove a variable by name across the selected users.",
    confirmButtonLabel: "Delete variable",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} form={form} loading={isLoading} />;
}