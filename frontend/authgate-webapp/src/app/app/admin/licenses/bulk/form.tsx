"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { HiPlus } from "react-icons/hi2";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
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
import { minutesToDHMString } from "@/lib/dhmUtils";
import { adminApiFetch } from "@/lib/extra-api";
import { CreateFormProps } from "../../components/form-layout";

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

const licenseCodeCharacterSets = [
  "upper_alnum",
  "lower_alnum",
  "letters",
  "lower_letters",
  "numbers",
  "hex",
] as const;

type LicenseCodeCharacterSet = (typeof licenseCodeCharacterSets)[number];

const characterSetOptions: {
  value: LicenseCodeCharacterSet;
  label: string;
  preview: string;
  size: number;
}[] = [
  {
    value: "upper_alnum",
    label: "A-Z + 0-9",
    preview: "A",
    size: 36,
  },
  {
    value: "lower_alnum",
    label: "a-z + 0-9",
    preview: "a",
    size: 36,
  },
  {
    value: "letters",
    label: "A-Z only",
    preview: "A",
    size: 26,
  },
  {
    value: "lower_letters",
    label: "a-z only",
    preview: "a",
    size: 26,
  },
  {
    value: "numbers",
    label: "Numbers only",
    preview: "7",
    size: 10,
  },
  {
    value: "hex",
    label: "Hex",
    preview: "f",
    size: 16,
  },
];

const inputClass =
  "h-10 border-[#27272a] bg-[#080808] text-neutral-100 placeholder:text-neutral-500 shadow-none focus-visible:ring-primary-color/60";
const selectClass =
  "flex h-10 w-full rounded-md border border-[#27272a] bg-[#080808] px-3 py-1 text-sm text-neutral-100 shadow-none outline-none transition-colors focus-visible:ring-2 focus-visible:ring-primary-color/60 disabled:cursor-not-allowed disabled:opacity-50";
const labelClass = "text-sm font-semibold text-neutral-100";

function previewLicenseCode(
  pattern: string,
  characterSet: LicenseCodeCharacterSet,
) {
  const option =
    characterSetOptions.find((item) => item.value === characterSet) ??
    characterSetOptions[0];
  return pattern.replace(/[xX]/g, option.preview);
}

function durationText(minutes: number | null) {
  return minutes ? minutesToDHMString(minutes) : "Lifetime";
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
      .min(1, "Must be at least 1")
      .max(1000, "Must be at most 1000"),
    license_type_id: z.string().nullable(),
    limited_to_minutes: z.number().nullable(),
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
    const placeholders = values.code_pattern.match(/[xX]/g)?.length ?? 0;
    const option =
      characterSetOptions.find(
        (item) => item.value === values.code_character_set,
      ) ?? characterSetOptions[0];
    if (
      placeholders > 0 &&
      Math.pow(option.size, placeholders) < values.number_of_licenses
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["code_pattern"],
        message: "Mask cannot create enough unique keys for this amount",
      });
    }
  });

export const BulkLicenseGenerationForm: React.FC<CreateFormProps<Task>> = ({
  onSuccess,
}) => {
  const application = useApplication();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [loadingTypes, setLoadingTypes] = useState(true);
  const [durationName, setDurationName] = useState("");
  const [durationMinutes, setDurationMinutes] = useState("43200");
  const [durationSaving, setDurationSaving] = useState(false);
  const [durationError, setDurationError] = useState<string | null>(null);

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      number_of_licenses: 1,
      license_type_id: null,
      limited_to_minutes: 43200,
      is_credentials_license: true,
      code_pattern: "rage-x-x-x-x-x-x-xx-x",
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
  const codePattern = form.watch("code_pattern");
  const codeCharacterSet = form.watch("code_character_set");
  const codePreview = previewLicenseCode(codePattern, codeCharacterSet);

  async function loadLicenseTypes(selectFirst = false) {
    setLoadingTypes(true);
    setDurationError(null);
    try {
      const types = await adminApiFetch<LicenseType[]>(
        `/applications/${application.id}/license_types`,
      );
      const activeTypes = types.filter((type) => type.is_active !== false);
      setLicenseTypes(types);
      if (selectFirst && activeTypes.length > 0) {
        applyLicenseType(activeTypes[0], false);
      }
    } catch (err) {
      setDurationError(
        err instanceof Error ? err.message : "Failed to load duration options",
      );
    } finally {
      setLoadingTypes(false);
    }
  }

  useEffect(() => {
    loadLicenseTypes(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [application.id]);

  function applyLicenseType(
    licenseType: LicenseType | null,
    shouldDirty = true,
  ) {
    form.setValue("license_type_id", licenseType?.id ?? null, {
      shouldDirty,
      shouldValidate: true,
    });
    if (licenseType) {
      form.setValue("limited_to_minutes", licenseType.limited_to_minutes, {
        shouldDirty,
        shouldValidate: true,
      });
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
    form.setValue("limited_to_minutes", 43200, {
      shouldDirty,
      shouldValidate: true,
    });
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
    const minutes = durationMinutes ? Number(durationMinutes) : null;
    if (minutes !== null && (!Number.isFinite(minutes) || minutes < 1)) {
      setDurationError(
        "Duration minutes must be empty for lifetime or at least 1",
      );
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
      setDurationMinutes("43200");
      applyLicenseType(created);
    } catch (err) {
      setDurationError(
        err instanceof Error ? err.message : "Failed to create duration option",
      );
    } finally {
      setDurationSaving(false);
    }
  }

  function onSubmit(values: z.infer<typeof formSchema>) {
    client
      .POST("/applications/{application_id}/licenses/tasks/generate_bulk", {
        params: {
          path: {
            application_id: application.id,
          },
        },
        body: {
          number_of_licenses: values.number_of_licenses,
          limited_to_minutes: values.limited_to_minutes,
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
              src: "code_pattern",
              dst: "code_pattern",
            },
          ]);
        }
      });
  }

  return (
    <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <div className="rounded-md border border-[#202020] bg-[#111111] p-4 shadow-[0_18px_60px_rgba(0,0,0,0.28)]">
          <div className="grid gap-3 lg:grid-cols-[1fr_1fr_1fr]">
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
                      max={1000}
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
            <div className="space-y-2">
              <label className={labelClass} htmlFor="license-level">
                Level
              </label>
              <Input
                id="license-level"
                value="1"
                disabled
                className={inputClass}
                aria-label="License level"
              />
            </div>
          </div>

          {!selectedLicenseTypeId && (
            <FormField
              name="limited_to_minutes"
              render={({ field }) => (
                <FormItem className="mt-4">
                  <FormLabel className={labelClass}>
                    Custom duration minutes
                  </FormLabel>
                  <FormControl>
                    <Input
                      type="number"
                      min={1}
                      placeholder="43200"
                      className={inputClass}
                      value={field.value ?? ""}
                      onChange={(event) =>
                        field.onChange(
                          event.target.value
                            ? Number(event.target.value)
                            : null,
                        )
                      }
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          )}

          <FormField
            name="code_pattern"
            render={({ field }) => (
              <FormItem className="mt-4">
                <FormLabel className={labelClass}>Mask</FormLabel>
                <FormControl>
                  <Input
                    placeholder="rage-x-x-x-x-x-x-xx-x"
                    className={inputClass}
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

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
              <div className="flex min-h-10 items-center break-all rounded-md border border-[#27272a] bg-[#080808] px-3 py-2 font-mono text-sm text-neutral-100">
                {codePreview}
              </div>
            </div>
          </div>

          <FormField
            name="note"
            render={({ field }) => (
              <FormItem className="mt-4">
                <FormLabel className={labelClass}>Note (optional)</FormLabel>
                <FormControl>
                  <Textarea
                    className="min-h-10 border-[#27272a] bg-[#080808] text-neutral-100 placeholder:text-neutral-500 shadow-none focus-visible:ring-primary-color/60"
                    {...field}
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />

          <div className="mt-4 rounded-md border border-[#252525] bg-[#0b0b0b] p-3">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-neutral-100">
                  Duration options
                </h2>
                <p className="text-xs text-neutral-400">
                  Create reusable plans for this dropdown.
                </p>
              </div>
              <div className="text-xs text-neutral-500">
                {activeLicenseTypes.length} active
              </div>
            </div>
            <div className="grid gap-3 lg:grid-cols-[1fr_12rem_auto]">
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
                <label className={labelClass} htmlFor="duration-option-minutes">
                  Minutes
                </label>
                <Input
                  id="duration-option-minutes"
                  type="number"
                  min={1}
                  value={durationMinutes}
                  placeholder="43200"
                  className={inputClass}
                  onChange={(event) => setDurationMinutes(event.target.value)}
                />
              </div>
              <div className="flex items-end">
                <Button
                  type="button"
                  variant="secondary"
                  className="h-10 w-full border border-primary-color/30 bg-primary-color/15 px-4 text-neutral-100 hover:bg-primary-color/25 lg:w-auto"
                  disabled={durationSaving || !durationName.trim()}
                  onClick={createDurationOption}
                >
                  <HiPlus className="mr-2 h-4 w-4" />
                  Add option
                </Button>
              </div>
            </div>
            {durationError && (
              <div className="mt-3 rounded-md border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-sm text-rose-100">
                {durationError}
              </div>
            )}
          </div>

          <div className="mt-4">
            <Button
              type="submit"
              variant="primary"
              className="h-10 rounded-md px-5 text-sm font-semibold"
              disabled={!form.formState.isValid}
            >
              Generate for {application.name}
            </Button>
          </div>
        </div>
      </form>
    </Form>
  );
};
