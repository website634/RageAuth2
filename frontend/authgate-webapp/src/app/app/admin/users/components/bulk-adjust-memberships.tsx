"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormField, FormItem, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { dhmToMinutes, formatDurationHumanReadable, isValidDHM } from "@/lib/dhmUtils";
import { BulkAction } from "../../components/data-view-page";
import { bulkAdjustMemberships } from "../actions";
import { CompactUser } from "../types";
const formSchema = z.object({
  duration: z.string(),
  setLifetime: z.boolean(),
  removeLifetime: z.boolean(),
  reason: z.string().optional()
}).refine(data => !(data.setLifetime && data.removeLifetime), {
  message: "Cannot set and remove lifetime at the same time",
  path: ["setLifetime"]
}).refine(data => !data.duration || isValidDHM(data.duration), {
  message: "Invalid time duration",
  path: ["duration"]
}).refine(data => !(data.duration && data.setLifetime), {
  message: "Cannot set both adjustment delta minutes and lifetime",
  path: ["duration"]
});
interface BulkAdjustMembershipsProps {
  selectedUsers: CompactUser[];
}
export function BulkAdjustMemberships({
  selectedUsers
}: BulkAdjustMembershipsProps) {
  const application = useApplication();
  const [isLoading, setIsLoading] = useState(false);
  const [adjustmentType, setAdjustmentType] = useState<"extend" | "reduce">("extend");
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      duration: "",
      setLifetime: false,
      removeLifetime: false,
      reason: ""
    },
    mode: "onChange"
  });
  const handleConfirm = async (): Promise<boolean> => {
    if (selectedUsers.length === 0) return false;
    const values = form.getValues();
    setIsLoading(true);
    try {
      let adjustmentDeltaMinutes = null;
      if (values.duration && isValidDHM(values.duration) && !values.setLifetime) {
        const minutes = dhmToMinutes(values.duration);
        adjustmentDeltaMinutes = adjustmentType === "reduce" ? -minutes : minutes;
      }
      const res = await bulkAdjustMemberships(application.id, {
        user_ids: selectedUsers.map(user => user.id),
        adjustment_delta_minutes: adjustmentDeltaMinutes,
        set_lifetime: values.setLifetime,
        remove_lifetime: values.removeLifetime,
        reason: values.reason || null
      });
      if (res.response.ok) {
        form.reset();
        setAdjustmentType("extend");
        return true;
      } else {
        const nameMap = [{
          src: "adjustment_delta_minutes",
          dst: "duration"
        }, {
          src: "set_lifetime",
          dst: "setLifetime"
        }, {
          src: "remove_lifetime",
          dst: "removeLifetime"
        }, {
          src: "reason",
          dst: "reason"
        }, {
          src: "user_ids",
          dst: "duration"
        }];
        setBackendValidationErrors(res, form, nameMap);
        return false;
      }
    } catch (error) {
      console.error("Failed to adjust memberships:", error);
      return false;
    } finally {
      setIsLoading(false);
    }
  };
  const watchedValues = form.watch();
  useEffect(() => {
    form.trigger();
  }, [watchedValues.duration, watchedValues.setLifetime, watchedValues.removeLifetime, watchedValues.reason, form]);
  const getExplanationText = () => {
    const userCount = selectedUsers.length;
    const parts = [];
    if (watchedValues.duration && isValidDHM(watchedValues.duration) && !watchedValues.setLifetime) {
      const action = adjustmentType === "extend" ? "extended by" : "reduced by";
      const humanReadableDuration = formatDurationHumanReadable(watchedValues.duration);
      parts.push(`Membership duration will be ${action} ${humanReadableDuration}`);
    }
    if (watchedValues.setLifetime) {
      parts.push("Lifetime access will be granted");
    }
    if (watchedValues.removeLifetime) {
      parts.push("Lifetime access will be removed");
    }
    if (parts.length === 0) {
      return `No changes will be made to the ${userCount} selected user(s).`;
    }
    const changes = parts.join(" and ");
    return `${changes} for ${userCount} selected user(s).`;
  };
  const content = <Form {...form}>
      <div className="space-y-6 p-4">
        {}
        <div className="space-y-4">
          <Label className="text-sm font-medium">Duration Adjustment</Label>

          <div className="space-y-3">
            <div>
              <RadioGroup value={adjustmentType} onValueChange={(value: "extend" | "reduce") => setAdjustmentType(value)} className="flex flex-row gap-6">
                <div className="flex items-center space-x-2">
                  <RadioGroupItem value="extend" id="extend" />
                  <Label htmlFor="extend" className="font-normal">
                    Extend
                  </Label>
                </div>
                <div className="flex items-center space-x-2">
                  <RadioGroupItem value="reduce" id="reduce" />
                  <Label htmlFor="reduce" className="font-normal">
                    Reduce
                  </Label>
                </div>
              </RadioGroup>
            </div>

            <FormField control={form.control} name="duration" render={({
            field
          }) => <FormItem>
                  <FormControl>
                    <Input {...field} placeholder="30d 4h 30m" disabled={watchedValues.setLifetime} />
                  </FormControl>
                  <p className="text-xs text-neutral-500">
                    Enter values for days (d), hours (h), minutes (m). Example: &apos;2d 4h
                    30m&apos; = 2 days, 4 hours and 30 minutes
                  </p>
                  <FormMessage />
                  {watchedValues.setLifetime && <p className="text-xs text-amber-600">
                      Duration adjustment is disabled when granting lifetime access
                    </p>}
                </FormItem>} />
          </div>
        </div>

        {}
        <div className="space-y-3">
          <Label className="text-sm font-medium">Lifetime Access</Label>

          <div className="space-y-3">
            <FormField control={form.control} name="setLifetime" render={({
            field
          }) => <FormItem>
                  <FormControl>
                    <div className="flex items-center justify-between">
                      <Label htmlFor="set-lifetime" className="font-normal">
                        Grant Lifetime Access
                      </Label>
                      <Switch id="set-lifetime" checked={field.value} onCheckedChange={checked => {
                  field.onChange(checked);
                  if (checked) {
                    form.setValue("removeLifetime", false);
                    form.setValue("duration", "");
                  }
                }} />
                    </div>
                  </FormControl>
                  <FormMessage />
                </FormItem>} />

            <FormField control={form.control} name="removeLifetime" render={({
            field
          }) => <FormItem>
                  <FormControl>
                    <div className="flex items-center justify-between">
                      <Label htmlFor="remove-lifetime" className="font-normal">
                        Remove Lifetime Access
                      </Label>
                      <Switch id="remove-lifetime" checked={field.value} onCheckedChange={checked => {
                  field.onChange(checked);
                  if (checked) {
                    form.setValue("setLifetime", false);
                  }
                }} />
                    </div>
                  </FormControl>
                  <FormMessage />
                </FormItem>} />
          </div>
        </div>

        {}
        <div className="space-y-3">
          <Label className="text-sm font-medium">Reason</Label>

          <FormField control={form.control} name="reason" render={({
          field
        }) => <FormItem>
                <FormControl>
                  <Textarea {...field} placeholder="Enter reason for this adjustment (optional)..." rows={3} className="resize-none" />
                </FormControl>
                <p className="text-xs text-neutral-500">
                  Provide a reason for this adjustment, if needed. Useful for record-keeping.
                </p>
                <FormMessage />
              </FormItem>} />
        </div>

        {}
        <div className="rounded-md border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-700 dark:bg-zinc-800">
          <p className="text-sm text-neutral-700 dark:text-neutral-300">
            <strong>What will happen:</strong>
          </p>
          <p className="mt-1 text-sm text-neutral-600 dark:text-neutral-400">
            {getExplanationText()}
          </p>
        </div>

        {}
        {form.formState.errors.root && <p className="text-sm text-red-500">
            <strong>Error:</strong> {form.formState.errors.root.message}
          </p>}
      </div>
    </Form>;
  return <BulkAction button={{
    label: "Adjust Memberships"
  }} dialog={{
    title: "Bulk Adjust Memberships",
    description: "Adjust memberships for multiple users at once.",
    showCancel: true
  }} content={content} onConfirm={handleConfirm} form={form} loading={isLoading} />;
}