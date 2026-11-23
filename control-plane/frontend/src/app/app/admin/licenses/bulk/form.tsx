"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { HiPlus, HiCheck, HiArrowPath } from "react-icons/hi2";
import { toast } from "sonner";
import { useDeveloperRole } from "../../developer-access";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { adminApiFetch } from "@/lib/extra-api";
import { CreateFormProps } from "../../components/form-layout";
import {
  characterSetOptions,
  durationToMinutes,
  durationUnitOptions,
  durationUnitValues,
  formatLicenseDuration,
  licenseCodeCharacterSets,
  licenseMaskPresets,
  MAX_BULK_LICENSE_COUNT,
  MAX_LICENSE_DURATION_MINUTES,
  maxDurationValue,
  previewLicenseCode,
} from "./generation-options";

type Task = components["schemas"]["Task"];
type LicenseType = {
  id: string;
  application_id?: string;
  name: string;
  description: string | null;
  limited_to_minutes: number | null;
  is_credentials_license: boolean;
  is_active: boolean;
};

const inputClass =
  "h-10 min-w-0 border-neutral-300 bg-white text-neutral-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100 placeholder:text-neutral-500 shadow-none focus-visible:ring-primary-color/60";
const selectClass =
  "flex h-10 min-w-0 w-full rounded-md border border-neutral-300 bg-white px-3 py-1 text-sm text-neutral-900 dark:border-neutral-700 dark:bg-neutral-950 dark:text-neutral-100 shadow-none outline-none focus-visible:ring-2 focus-visible:ring-primary-color/60 disabled:opacity-50";
const labelClass = "text-sm font-semibold text-neutral-900 dark:text-neutral-100";

function durationText(minutes: number | null) {
  return formatLicenseDuration(minutes);
}

function planLabel(licenseType: LicenseType) {
  return `${licenseType.name} (${durationText(licenseType.limited_to_minutes)})`;
}

const formSchema = z
  .object({
    number_of_licenses: z
      .number({
        required_error: "Amount is required",
      })
      .int("Amount must be a whole number")
      .min(1, "Must be at least 1")
      .max(MAX_BULK_LICENSE_COUNT, `Must be at most ${MAX_BULK_LICENSE_COUNT}`),
    license_type_id: z.string().nullable(),
    custom_duration_value: z
      .number({ required_error: "Duration is required" })
      .int("Duration must be a whole number")
      .min(1, "Duration must be at least 1"),
    custom_duration_unit: z.enum(durationUnitValues),
    custom_duration_lifetime: z.boolean(),
    is_credentials_license: z.boolean(),
    code_pattern: z
      .string()
      .min(1, "Mask is required")
      .max(64, "Mask must be 64 characters or fewer")
      .regex(
        /^[A-Za-z0-9_-]+$/,
        "Use only letters, numbers, hyphens, and underscores",
      )
      .refine(
        (value) => /[xX]/.test(value),
        "Mask must contain at least one x placeholder",
      ),
    code_character_set: z.enum(licenseCodeCharacterSets),
    note: z.string().max(500, "Note must be 500 characters or fewer"),
  })
  .superRefine((values, ctx) => {
    if (
      !values.license_type_id &&
      !values.custom_duration_lifetime &&
      durationToMinutes(
        values.custom_duration_value,
        values.custom_duration_unit,
      ) > MAX_LICENSE_DURATION_MINUTES
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["custom_duration_value"],
        message: "Duration cannot exceed 10 years",
      });
    }

    const placeholders = values.code_pattern.match(/[xX]/g)?.length ?? 0;
    const option =
      characterSetOptions.find(
        (item) => item.value === values.code_character_set,
      ) ?? characterSetOptions[0];
    const maxCaseFoldCopies =
      values.code_character_set.startsWith("mixed_") ? 2 : 1;
    if (placeholders > 0 && placeholders * Math.log2(option.size / maxCaseFoldCopies) < 80) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["code_pattern"],
        message: "Mask needs at least 80 bits of randomness. Add more x placeholders or choose a larger character set.",
      });
    }
  });

export const BulkLicenseGenerationForm: React.FC<CreateFormProps<Task>> = ({
  onSuccess,
}) => {
  const application = useApplication();
  const developer = useDeveloperRole();
  const [savingDefaults, setSavingDefaults] = useState(false);
  const [settingsError, setSettingsError] = useState("");
  const [groups, setGroups] = useState(6);
  const [groupLength, setGroupLength] = useState(6);
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [loadingTypes, setLoadingTypes] = useState(true);
  const [durationName, setDurationName] = useState("");
  const [durationValue, setDurationValue] = useState("1");
  const [durationUnit, setDurationUnit] =
    useState<(typeof durationUnitValues)[number]>("months");
  const [durationLifetime, setDurationLifetime] = useState(false);
  const [maskStyle, setMaskStyle] = useState<string>(
    "xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  );
  const [durationSaving, setDurationSaving] = useState(false);
  const [durationError, setDurationError] = useState<string | null>(null);

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      number_of_licenses: 1,
      license_type_id: null,
      custom_duration_value: 1,
      custom_duration_unit: "months",
      custom_duration_lifetime: false,
      is_credentials_license: true,
      code_pattern: "xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx",
      code_character_set: "lower_alnum",
      note: "",
    },
    mode: "onChange",
  });

  const activeLicenseTypes = useMemo(
    () => licenseTypes.filter((type) => type.is_active !== false),
    [licenseTypes],
  );
  const selectedLicenseTypeId = form.watch("license_type_id");
  const customDurationValue = form.watch("custom_duration_value");
  const customDurationUnit = form.watch("custom_duration_unit");
  const customDurationLifetime = form.watch("custom_duration_lifetime");
  const codePattern = form.watch("code_pattern");
  const codeCharacterSet = form.watch("code_character_set");
  const codePreview = previewLicenseCode(codePattern, codeCharacterSet);
  const customDurationSummary = customDurationLifetime
    ? "Lifetime"
    : formatLicenseDuration(
        durationToMinutes(customDurationValue, customDurationUnit),
      );

  useEffect(() => {
    const controller = new AbortController();
    setLoadingTypes(true); setSettingsError(""); setLicenseTypes([]);
    Promise.all([
      adminApiFetch<LicenseType[]>(`/applications/${application.id}/license_types`, { signal: controller.signal, cache: "no-store" }),
      adminApiFetch<Omit<z.infer<typeof formSchema>, "note" | "is_credentials_license">>(`/applications/${application.id}/license-generation-defaults`, { signal: controller.signal, cache: "no-store" })
    ]).then(([types, defaults]) => {
      if (controller.signal.aborted) return;
      setLicenseTypes(types);
      const plan = types.find(type => type.id === defaults.license_type_id && type.is_active !== false);
      form.reset({ ...defaults, license_type_id: plan?.id ?? null, is_credentials_license: plan?.is_credentials_license ?? true, note: "" });
      setMaskStyle(licenseMaskPresets.some(preset => preset.value === defaults.code_pattern) ? defaults.code_pattern : "custom");
      const parts = defaults.code_pattern.split("-");
      if (parts.every(part => /^x+$/i.test(part)) && parts.every(part => part.length === parts[0].length)) {
        setGroups(parts.length); setGroupLength(parts[0].length);
      }
      void form.trigger();
    }).catch(error => {
      if (!controller.signal.aborted) setSettingsError(error instanceof Error ? error.message : "Could not load saved generator settings");
    }).finally(() => { if (!controller.signal.aborted) setLoadingTypes(false); });
    return () => controller.abort();
  }, [application.id, form]);

  async function persistDefaults(values: z.infer<typeof formSchema>) {
    const defaults = {
      number_of_licenses: values.number_of_licenses, license_type_id: values.license_type_id,
      custom_duration_value: values.custom_duration_value, custom_duration_unit: values.custom_duration_unit,
      custom_duration_lifetime: values.custom_duration_lifetime,
      code_pattern: values.code_pattern, code_character_set: values.code_character_set
    };
    await adminApiFetch(`/applications/${application.id}/license-generation-defaults`, {
      method: "PUT", body: JSON.stringify(defaults)
    });
  }

  async function saveDefaults() {
    if (!(await form.trigger())) return;
    setSavingDefaults(true);
    try { await persistDefaults(form.getValues()); toast.success("Application defaults saved"); }
    catch (error) { toast.error(error instanceof Error ? error.message : "Could not save defaults"); }
    finally { setSavingDefaults(false); }
  }

  function buildMask() {
    if (!Number.isInteger(groups) || !Number.isInteger(groupLength) || groups < 1 || groupLength < 1 || groups * (groupLength + 1) - 1 > 64) {
      toast.error("Choose a mask between 1 and 64 characters"); return;
    }
    form.setValue("code_pattern", Array(groups).fill("x".repeat(groupLength)).join("-"), { shouldDirty: true, shouldValidate: true });
    setMaskStyle("custom");
  }

  function applyLicenseType(
    licenseType: LicenseType | null,
    shouldDirty = true,
  ) {
    form.setValue("license_type_id", licenseType?.id ?? null, {
      shouldDirty,
      shouldValidate: true,
    });
    if (licenseType) {
      form.setValue(
        "is_credentials_license",
        licenseType.is_credentials_license,
        {
          shouldDirty,
          shouldValidate: true,
        },
      );
      return;
    }
    form.setValue("is_credentials_license", true, {
      shouldDirty,
      shouldValidate: true,
    });
  }

  async function createDurationOption() {
    if (!durationName.trim()) {
      setDurationError("Duration option name is required");
      return;
    }
    const parsedDurationValue = Number(durationValue);
    if (
      !durationLifetime &&
      (!Number.isInteger(parsedDurationValue) || parsedDurationValue < 1)
    ) {
      setDurationError("Duration must be a positive whole number");
      return;
    }
    const minutes = durationLifetime
      ? null
      : durationToMinutes(parsedDurationValue, durationUnit);
    if (minutes !== null && minutes > MAX_LICENSE_DURATION_MINUTES) {
      setDurationError("Duration cannot exceed 10 years");
      return;
    }
    setDurationSaving(true);
    setDurationError(null);
    try {
      const created = await adminApiFetch<LicenseType>(
        `/applications/${application.id}/license_types`,
        {
          method: "POST",
          body: JSON.stringify({
            name: durationName.trim(),
            description: null,
            limited_to_minutes: minutes,
            is_credentials_license: true,
            is_active: true,
          }),
        },
      );
      setLicenseTypes((types) => [created, ...types]);
      setDurationName("");
      setDurationValue("1");
      setDurationUnit("months");
      setDurationLifetime(false);
      applyLicenseType(created);
    } catch (err) {
      setDurationError(
        err instanceof Error ? err.message : "Failed to create duration option",
      );
    } finally {
      setDurationSaving(false);
    }
  }

  async function onSubmit(values: z.infer<typeof formSchema>) {
    const limitedToMinutes = values.license_type_id
      ? null
      : values.custom_duration_lifetime
        ? null
        : durationToMinutes(
            values.custom_duration_value,
            values.custom_duration_unit,
          );
    try {
    await persistDefaults(values);
    await client
      .POST("/applications/{application_id}/licenses/tasks/generate_bulk", {
        params: {
          path: {
            application_id: application.id,
          },
        },
        body: {
          number_of_licenses: values.number_of_licenses,
          limited_to_minutes: limitedToMinutes,
          is_credentials_license: values.is_credentials_license,
          license_type_id: values.license_type_id,
          code_prefix: "",
          code_pattern: values.code_pattern.trim(),
          code_character_set: values.code_character_set,
          note: values.note.trim() || null,
        },
      })
      .then((res) => {
        if (res.data) {
          onSuccess(res.data);
        } else if (res.response.status === 422) {
          setBackendValidationErrors(res, form, [
            {
              src: "number_of_licenses",
              dst: "number_of_licenses",
            },
            {
              src: "limited_to_minutes",
              dst: "custom_duration_value",
            },
            {
              src: "code_pattern",
              dst: "code_pattern",
            },
          ]);
        } else {
          throw new Error(`Generation failed (HTTP ${res.response.status})`);
        }
      });
    } catch (error) { toast.error(error instanceof Error ? error.message : "Generation failed"); }
  }

  return (
    <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <fieldset disabled={loadingTypes || !!settingsError || savingDefaults || form.formState.isSubmitting} className="min-w-0 space-y-4">
          {settingsError && <p role="alert" className="break-words text-sm text-red-600 dark:text-red-400">{settingsError}</p>}
          <div className="grid gap-3 md:grid-cols-2">
            <FormField
              name="license_type_id"
              render={({ field }) => (
                <FormItem>
                  <FormLabel className={labelClass}>Duration / Plan</FormLabel>
                  <FormControl>
                    <select
                      className={selectClass}
                      value={field.value ?? ""}
                      disabled={loadingTypes}
                      onChange={(event) => {
                        const licenseType =
                          activeLicenseTypes.find(
                            (type) => type.id === event.target.value,
                          ) ?? null;
                        applyLicenseType(licenseType);
                      }}
                    >
                      <option value="">Custom duration</option>
                      {activeLicenseTypes.map((licenseType) => (
                        <option key={licenseType.id} value={licenseType.id}>
                          {planLabel(licenseType)}
                        </option>
                      ))}
                    </select>
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              name="number_of_licenses"
              render={({ field }) => (
                <FormItem>
                  <FormLabel className={labelClass}>Amount</FormLabel>
                  <FormControl>
                    <Input
                      type="number"
                      min={1}
                      max={MAX_BULK_LICENSE_COUNT}
                      step={1}
                      className={inputClass}
                      {...field}
                      onChange={(event) =>
                        field.onChange(parseInt(event.target.value) || 1)
                      }
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>

          {!selectedLicenseTypeId && (
            <div className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(12rem,0.65fr)_auto]">
              <FormField
                name="custom_duration_value"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel className={labelClass}>Duration</FormLabel>
                    <FormControl>
                      <Input
                        type="number"
                        min={1}
                        max={maxDurationValue(customDurationUnit)}
                        step={1}
                        className={inputClass}
                        disabled={customDurationLifetime}
                        value={field.value}
                        onChange={(event) =>
                          field.onChange(Number(event.target.value))
                        }
                      />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                name="custom_duration_unit"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel className={labelClass}>Unit</FormLabel>
                    <FormControl>
                      <select
                        className={selectClass}
                        disabled={customDurationLifetime}
                        value={field.value}
                        onChange={field.onChange}
                      >
                        {durationUnitOptions.map((option) => (
                          <option key={option.value} value={option.value}>
                            {option.label}
                          </option>
                        ))}
                      </select>
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                name="custom_duration_lifetime"
                render={({ field }) => (
                  <FormItem className="flex min-h-[4.25rem] items-end pb-2">
                    <label className="flex cursor-pointer items-center gap-2 text-sm font-medium">
                      <Checkbox
                        checked={field.value}
                        onCheckedChange={(checked) =>
                          field.onChange(checked === true)
                        }
                      />
                      Lifetime
                    </label>
                  </FormItem>
                )}
              />
              <div className="text-xs text-neutral-500 dark:text-neutral-400 sm:col-span-3">
                {customDurationSummary} (months = 30 days; years = 365 days)
              </div>
            </div>
          )}

          <div className="mt-4 grid gap-3 lg:grid-cols-[18rem_minmax(0,1fr)]">
            <div className="space-y-2">
              <label className={labelClass} htmlFor="license-mask-style">
                Key style
              </label>
              <select
                id="license-mask-style"
                className={selectClass}
                value={maskStyle}
                onChange={(event) => {
                  setMaskStyle(event.target.value);
                  if (event.target.value !== "custom") {
                    form.setValue("code_pattern", event.target.value, {
                      shouldDirty: true,
                      shouldValidate: true,
                    });
                  }
                }}
              >
                {licenseMaskPresets.map((preset) => (
                  <option key={preset.value} value={preset.value}>
                    {preset.label}
                  </option>
                ))}
                <option value="custom">Custom mask</option>
              </select>
            </div>
            <FormField
              name="code_pattern"
              render={({ field }) => (
                <FormItem>
                  <FormLabel className={labelClass}>Mask</FormLabel>
                  <FormControl>
                    <Input
                      placeholder="xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx"
                      className={`${inputClass} font-mono`}
                      {...field}
                      onChange={(event) => {
                        field.onChange(event);
                        setMaskStyle("custom");
                      }}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
            <div className="space-y-2"><label className={labelClass} htmlFor="mask-groups">Groups</label><Input className={inputClass} id="mask-groups" type="number" min={1} max={32} value={groups} onChange={event => setGroups(Number(event.target.value))} /></div>
            <div className="space-y-2"><label className={labelClass} htmlFor="mask-group-length">Characters per group</label><Input className={inputClass} id="mask-group-length" type="number" min={1} max={64} value={groupLength} onChange={event => setGroupLength(Number(event.target.value))} /></div>
            <Button type="button" variant="secondary" className="self-end gap-2" onClick={buildMask}><HiArrowPath className="h-4 w-4" />Apply length</Button>
          </div>

          <div className="mt-3 grid gap-3 lg:grid-cols-[18rem_1fr]">
            <FormField
              name="code_character_set"
              render={({ field }) => (
                <FormItem>
                  <FormLabel className={labelClass}>Characters</FormLabel>
                  <FormControl>
                    <select
                      className={selectClass}
                      value={field.value}
                      onChange={field.onChange}
                    >
                      {characterSetOptions.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div className="space-y-2">
              <div className={labelClass}>Preview</div>
              <div className="min-h-10 min-w-0 break-all rounded-md border border-neutral-300 bg-neutral-50 px-3 py-2 font-mono text-sm dark:border-neutral-700 dark:bg-neutral-950">
                {codePreview}
              </div>
              <div className="text-xs text-neutral-500 dark:text-neutral-400">{codePattern.length} total characters; {codePattern.match(/[xX]/g)?.length ?? 0} random</div>
            </div>
          </div>

          <FormField
            name="note"
            render={({ field }) => (
              <FormItem className="mt-4">
                <FormLabel className={labelClass}>Note (optional)</FormLabel>
                <FormControl>
                  <Textarea
                    className={`${inputClass} min-h-10`}
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          {!developer && <section className="mt-5 border-t border-neutral-200 pt-4 dark:border-neutral-800">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className={labelClass}>
                  Duration options
                </h2>
              </div>
              <div className="text-xs text-neutral-500">
                {activeLicenseTypes.length} active
              </div>
            </div>
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-[minmax(0,1fr)_6rem_12rem_auto_auto]">
              <div className="space-y-2">
                <label className={labelClass} htmlFor="duration-option-name">
                  Option label
                </label>
                <Input
                  id="duration-option-name"
                  value={durationName}
                  placeholder="1 Month - $30.00"
                  className={inputClass}
                  onChange={(event) => setDurationName(event.target.value)}
                />
              </div>
              <div className="space-y-2">
                <label className={labelClass} htmlFor="duration-option-value">
                  Duration
                </label>
                <Input
                  id="duration-option-value"
                  type="number"
                  min={1}
                  max={maxDurationValue(durationUnit)}
                  step={1}
                  value={durationValue}
                  disabled={durationLifetime}
                  className={inputClass}
                  onChange={(event) => setDurationValue(event.target.value)}
                />
              </div>
              <div className="space-y-2">
                <label className={labelClass} htmlFor="duration-option-unit">
                  Unit
                </label>
                <select
                  id="duration-option-unit"
                  className={selectClass}
                  value={durationUnit}
                  disabled={durationLifetime}
                  onChange={(event) =>
                    setDurationUnit(
                      event.target.value as (typeof durationUnitValues)[number],
                    )
                  }
                >
                  {durationUnitOptions.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>
              <label className="flex min-h-[4.25rem] cursor-pointer items-end gap-2 pb-2 text-sm font-medium">
                <Checkbox
                  checked={durationLifetime}
                  onCheckedChange={(checked) =>
                    setDurationLifetime(checked === true)
                  }
                />
                Lifetime
              </label>
              <div className="flex items-end">
                <Button
                  type="button"
                  variant="secondary"
                  className="h-10 w-full px-4 lg:w-auto"
                  disabled={durationSaving || !durationName.trim()}
                  onClick={createDurationOption}
                >
                  <HiPlus className="mr-2 h-4 w-4" />
                  Add option
                </Button>
              </div>
            </div>
            <div className="mt-2 text-xs text-neutral-400">
              New option:{" "}
              {durationLifetime
                ? "Lifetime"
                : formatLicenseDuration(
                    durationToMinutes(Number(durationValue) || 0, durationUnit),
                  )}
            </div>
            {durationError && (
              <div className="mt-3 rounded-md border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-sm text-rose-100">
                {durationError}
              </div>
            )}
          </section>}

          <div className="mt-4 flex flex-wrap gap-3">
            <Button
              type="submit"
              variant="primary"
              className="min-h-10 h-auto max-w-full whitespace-normal break-words rounded-md px-5 py-2 text-sm font-semibold"
              disabled={!form.formState.isValid || form.formState.isSubmitting}
            >
              {form.formState.isSubmitting ? "Generating..." : `Generate for ${application.name}`}
            </Button>
            <Button type="button" variant="outline" onClick={saveDefaults} disabled={!form.formState.isValid || savingDefaults} className="gap-2"><HiCheck className="h-4 w-4" />{savingDefaults ? "Saving..." : "Save defaults"}</Button>
          </div>
        </fieldset>
      </form>
    </Form>
  );
};
