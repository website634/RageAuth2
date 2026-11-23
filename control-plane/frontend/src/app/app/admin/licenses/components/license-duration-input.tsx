"use client";

import { useCallback, useEffect, useState } from "react";
import { UseFormReturn } from "react-hook-form";
import { z } from "zod";
import { Checkbox } from "@/components/ui/checkbox";
import { FormDescription } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { dhmToMinutes, isValidDHM, minutesToDHMString } from "@/lib/dhmUtils";
const schema = z.object({
  isLifetime: z.boolean(),
  duration: z.string().optional()
}).refine(data => data.isLifetime || data.duration, {
  message: "Duration is required for non-lifetime licenses",
  path: ["duration"]
}).refine(data => data.isLifetime || data.duration && isValidDHM(data.duration), {
  message: "Invalid time duration",
  path: ["duration"]
}).transform(data => {
  let limitedToMinutes = null;
  if (!data.isLifetime && data.duration) {
    limitedToMinutes = dhmToMinutes(data.duration);
  }
  return {
    ...data,
    limitedToMinutes: limitedToMinutes
  };
});
export function LicenseDurationInput({
  form,
  name
}: {
  form: UseFormReturn<any>;
  name: string;
}) {
  const limitedToMinutesDefault = form.getValues()[name];
  const [isLifetime, setIsLifetime] = useState<boolean>(limitedToMinutesDefault === null);
  const [duration, setDuration] = useState<string | undefined>(limitedToMinutesDefault ? minutesToDHMString(limitedToMinutesDefault) : undefined);
  const validateSchema = useCallback(() => {
    try {
      const rv = schema.parse({
        isLifetime: isLifetime,
        duration: duration
      });
      form.clearErrors(name);
      form.setValue(name, rv.limitedToMinutes, {
        shouldValidate: true,
        shouldDirty: true
      });
    } catch (err) {
      if (err instanceof z.ZodError) {
        form.setError(name, {
          type: "custom",
          message: err.issues[0].message
        });
      }
    }
  }, [duration, form, isLifetime, name]);
  useEffect(() => {
    validateSchema();
  }, [validateSchema]);
  return <div>
      <div className="mb-4 flex flex-row items-start space-x-3 space-y-0">
        <Checkbox id="isLifetime" checked={isLifetime} onCheckedChange={checked => setIsLifetime(checked === true)} />
        <Label htmlFor="isLifetime">Lifetime</Label>
      </div>
      <Input placeholder="30d" disabled={isLifetime} value={duration || ""} onChange={e => setDuration(e.target.value)} />
      <FormDescription className="mt-2">
        Enter values for days (d), hours (h), minutes (m) (example: &apos;2d 4h 30m&apos; = 2 days,
        4 hours and 30 minutes)
      </FormDescription>
    </div>;
}
