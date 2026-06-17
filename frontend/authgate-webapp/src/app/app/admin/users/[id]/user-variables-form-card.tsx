"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { HiOutlineTrash } from "react-icons/hi2";
import { z } from "zod";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { FormAction, FormActionSection, FormCard, FormCardSection } from "../../components/form-layout";
export interface VariableRow {
  key: string;
  id: string | null;
  name: string;
  value: string;
}
export function makeVariableRow(name = "", value = "", id: string | null = null): VariableRow {
  return {
    key: crypto.randomUUID(),
    id,
    name,
    value
  };
}
interface UserVariableDialogProps {
  mode: "add" | "edit";
  initialName?: string;
  initialValue?: string;
  takenNames: string[];
  onSubmit: (name: string, value: string) => void;
  disabled?: boolean;
}
function UserVariableDialog({
  mode,
  initialName = "",
  initialValue = "",
  takenNames,
  onSubmit,
  disabled
}: UserVariableDialogProps) {
  const [open, setOpen] = useState(false);
  const formSchema = z.object({
    name: z.string().min(1, "Name is required").max(64, "Name must be at most 64 characters").refine(name => !takenNames.includes(name.trim()), "A variable with this name already exists"),
    value: z.string()
  });
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: initialName,
      value: initialValue
    },
    mode: "onChange"
  });
  useEffect(() => {
    if (open) {
      form.reset({
        name: initialName,
        value: initialValue
      });
    }
  }, [open, initialName, initialValue, form]);
  const buttonLabel = mode === "add" ? "Add variable" : "Edit";
  if (disabled) {
    return <Button type="button" variant="secondary" className="h-7 px-3" disabled>
        {buttonLabel}
      </Button>;
  }
  const handleConfirm = form.handleSubmit(values => {
    onSubmit(values.name.trim(), values.value);
    setOpen(false);
  });
  return <FormAction open={open} onOpenChange={setOpen} button={{
    label: buttonLabel
  }} dialog={{
    title: mode === "add" ? "Add user variable" : "Edit user variable",
    description: mode === "add" ? "Create a new variable for this user." : "Update this variable's name or value.",
    confirmButtonLabel: mode === "add" ? "Add" : "Save",
    showCancel: true
  }} content={<FormActionSection>
          <Form {...form}>
            <form className="space-y-4" onSubmit={e => e.preventDefault()}>
              <FormField name="name" render={({
          field
        }) => <FormItem>
                    <FormLabel>Name</FormLabel>
                    <FormControl>
                      <Input placeholder="variable_name" className="font-mono text-sm" {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>} />
              <FormField name="value" render={({
          field
        }) => <FormItem>
                    <FormLabel>Value</FormLabel>
                    <FormControl>
                      <Textarea placeholder="value" className="max-h-72 min-h-32 font-mono text-xs" {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>} />
            </form>
          </Form>
        </FormActionSection>} onConfirm={handleConfirm} />;
}
interface UserVariablesFormCardProps {
  rows: VariableRow[];
  variablesToDelete: string[];
  addedCount: number;
  updatedCount: number;
  onAdd: (name: string, value: string) => void;
  onEdit: (key: string, name: string, value: string) => void;
  onToggleDelete: (row: VariableRow) => void;
  disabled?: boolean;
}
export const UserVariablesFormCard: React.FC<UserVariablesFormCardProps> = ({
  rows,
  variablesToDelete,
  addedCount,
  updatedCount,
  onAdd,
  onEdit,
  onToggleDelete,
  disabled
}) => {
  const activeRows = rows.filter(row => row.id === null || !variablesToDelete.includes(row.id));
  const activeNames = activeRows.map(row => row.name.trim());
  return <FormCard title="User Variables">
      <FormCardSection>
        {activeRows.length === 0 ? <p className="text-sm text-zinc-600 dark:text-zinc-300">No variables stored yet</p> : <div className="overflow-hidden rounded-md border border-zinc-200 bg-white dark:border-zinc-700 dark:bg-zinc-800">
            <Accordion type="multiple" className="w-full">
              {activeRows.map(row => <AccordionItem key={row.key} value={row.key} className="border-b border-zinc-200 last:border-b-0 dark:border-zinc-700">
                  <div className="flex items-center justify-between gap-2 pr-3">
                    <AccordionTrigger className="flex-1 px-4 py-3 hover:bg-zinc-100 hover:no-underline dark:hover:bg-zinc-700/50">
                      <span className="flex items-center gap-2">
                        <span className="font-mono text-sm font-medium">{row.name}</span>
                        {row.id === null && <span className="rounded bg-zinc-200 px-1.5 py-0.5 text-[10px] font-medium uppercase text-zinc-600 dark:bg-zinc-700 dark:text-zinc-300">
                            New
                          </span>}
                      </span>
                    </AccordionTrigger>
                    <div className="flex shrink-0 items-center gap-1">
                      <UserVariableDialog mode="edit" initialName={row.name} initialValue={row.value} takenNames={activeNames.filter(name => name !== row.name.trim())} onSubmit={(name, value) => onEdit(row.key, name, value)} disabled={disabled} />
                      <Button type="button" variant="ghost" size="icon" className="h-7 w-7 text-zinc-500 hover:text-red-600 dark:text-zinc-400 dark:hover:bg-zinc-50/5 dark:hover:text-red-400" onClick={e => {
                  e.stopPropagation();
                  onToggleDelete(row);
                }} disabled={disabled}>
                        <HiOutlineTrash className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                  <AccordionContent className="bg-zinc-50 px-4 pb-4 pt-0 dark:bg-zinc-900/50">
                    <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border border-zinc-200 bg-zinc-100 p-3 font-mono text-xs text-zinc-700 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-300">
                      {row.value}
                    </pre>
                  </AccordionContent>
                </AccordionItem>)}
            </Accordion>
          </div>}

        <div className="mt-4">
          <UserVariableDialog mode="add" takenNames={activeNames} onSubmit={onAdd} disabled={disabled} />
        </div>

        {(addedCount > 0 || updatedCount > 0 || variablesToDelete.length > 0) && <div className="mt-4 space-y-2">
            {addedCount > 0 && <div className="rounded-md bg-blue-50 p-3 dark:bg-blue-950">
                <p className="text-sm text-blue-800 dark:text-blue-200">
                  {addedCount} variable(s) will be added when you save
                </p>
              </div>}
            {updatedCount > 0 && <div className="rounded-md bg-blue-50 p-3 dark:bg-blue-950">
                <p className="text-sm text-blue-800 dark:text-blue-200">
                  {updatedCount} variable(s) will be updated when you save
                </p>
              </div>}
            {variablesToDelete.length > 0 && <div className="rounded-md bg-yellow-50 p-3 dark:bg-yellow-950">
                <p className="text-sm text-yellow-800 dark:text-yellow-200">
                  {variablesToDelete.length} variable(s) will be deleted when you save
                </p>
              </div>}
          </div>}
      </FormCardSection>
    </FormCard>;
};