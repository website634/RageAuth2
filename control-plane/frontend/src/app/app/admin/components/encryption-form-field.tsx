"use client";

import { ControllerRenderProps, FieldValues, Path } from "react-hook-form";
import { FormControl, FormDescription, FormItem, FormMessage } from "@/components/ui/form";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
interface EncryptionFormFieldProps<T extends FieldValues> {
  field: ControllerRenderProps<T, Path<T>>;
  disabled?: boolean;
  description?: string;
}
export function EncryptionFormField<T extends FieldValues>({
  field,
  disabled = false,
  description = "Encrypted files are stored securely and require decryption to access. Unencrypted files are stored as-is."
}: EncryptionFormFieldProps<T>) {
  return <FormItem>
      <FormControl>
        <div className="flex items-center space-x-2">
          <Label>Encrypted</Label>
          <Switch className="dark:data-[state=unchecked]:bg-zinc-700" checked={field.value} onCheckedChange={field.onChange} disabled={disabled} />
        </div>
      </FormControl>
      <FormDescription>{description}</FormDescription>
      <FormMessage />
    </FormItem>;
}