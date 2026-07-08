"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { adminApiFetch } from "@/lib/extra-api";
import {
  CreateFormProps,
  FormCard,
  FormCardSection,
  FormLayout,
  FormSaveButton,
} from "../../components/form-layout";
import { LicenseDurationInput } from "../components/license-duration-input";
type Task = components["schemas"]["Task"];
type LicenseType = {
  id: string;
  name: string;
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
    label: "Uppercase letters + numbers",
    preview: "A",
    size: 36,
  },
  {
    value: "lower_alnum",
    label: "Lowercase letters + numbers",
    preview: "a",
    size: 36,
  },
  {
    value: "letters",
    label: "Uppercase letters only",
    preview: "A",
    size: 26,
  },
  {
    value: "lower_letters",
    label: "Lowercase letters only",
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
    label: "Lowercase hex",
    preview: "f",
    size: 16,
  },
];
function previewLicenseCode(
  prefix: string,
  pattern: string,
  characterSet: LicenseCodeCharacterSet,
) {
  const option =
    characterSetOptions.find((item) => item.value === characterSet) ??
    characterSetOptions[0];
  return `${prefix}${pattern}`.replace(/[xX]/g, option.preview);
}
const formSchema = z
  .object({
    number_of_licenses: z
      .number({
        required_error: "Number of licenses is required",
      })
      .min(1, "Must be at least 1")
      .max(1000, "Must be at most 1000"),
    license_type_id: z.string().nullable(),
    limited_to_minutes: z.number().nullable(),
    is_credentials_license: z.boolean(),
    code_prefix: z
      .string()
      .max(32, "Prefix must be 32 characters or fewer")
      .regex(
        /^[A-Za-z0-9_-]*$/,
        "Use only letters, numbers, hyphens, and underscores",
      ),
    code_pattern: z
      .string()
      .min(1, "Pattern is required")
      .max(64, "Pattern must be 64 characters or fewer")
      .regex(
        /^[A-Za-z0-9_-]+$/,
        "Use only letters, numbers, hyphens, and underscores",
      )
      .refine(
        (value) => /[xX]/.test(value),
        "Pattern must contain at least one x placeholder",
      ),
    code_character_set: z.enum(licenseCodeCharacterSets),
  })
  .superRefine((values, ctx) => {
    if (values.code_prefix.length + values.code_pattern.length > 64) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["code_pattern"],
        message: "Generated license codes must be 64 characters or fewer",
      });
    }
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
        message: "Pattern cannot create enough unique keys for this amount",
      });
    }
  });
export const BulkLicenseGenerationForm: React.FC<CreateFormProps<Task>> = ({
  onSuccess,
}) => {
  const application = useApplication();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      number_of_licenses: 1,
      license_type_id: null,
      limited_to_minutes: null,
      is_credentials_license: false,
      code_prefix: "",
      code_pattern: "XXXX-XXXX-XXXX-XXXX",
      code_character_set: "upper_alnum",
    },
    mode: "onChange",
  });
  const selectedLicenseTypeId = form.watch("license_type_id");
  const codePrefix = form.watch("code_prefix");
  const codePattern = form.watch("code_pattern");
  const codeCharacterSet = form.watch("code_character_set");
  const codePreview = previewLicenseCode(
    codePrefix,
    codePattern,
    codeCharacterSet,
  );
  useEffect(() => {
    adminApiFetch<LicenseType[]>(
      `/applications/${application.id}/license_types`,
    ).then((types) => {
      setLicenseTypes(types.filter((type) => type.is_active !== false));
    });
  }, [application.id]);
  function applyLicenseType(id: string | null) {
    form.setValue("license_type_id", id, {
      shouldDirty: true,
      shouldValidate: true,
    });
    const licenseType = licenseTypes.find((type) => type.id === id);
    if (licenseType) {
      form.setValue("limited_to_minutes", licenseType.limited_to_minutes, {
        shouldDirty: true,
        shouldValidate: true,
      });
      form.setValue(
        "is_credentials_license",
        licenseType.is_credentials_license,
        {
          shouldDirty: true,
          shouldValidate: true,
        },
      );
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
          code_prefix: values.code_prefix.trim(),
          code_pattern: values.code_pattern.trim(),
          code_character_set: values.code_character_set,
        },
      })
      .then((res) => {
        if (res.data) {
          onSuccess(res.data);
        } else if (res.response.status === 422) {
          setBackendValidationErrors(res, form);
        }
      });
  }
  return (
    <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout
          primaryCards={
            <>
              <FormCard>
                <FormCardSection>
                  <FormField
                    name="number_of_licenses"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Number of Licenses</FormLabel>
                        <FormControl>
                          <Input
                            type="number"
                            placeholder="1"
                            {...field}
                            onChange={(e) =>
                              field.onChange(parseInt(e.target.value) || 1)
                            }
                          />
                        </FormControl>
                        <FormDescription>
                          Enter the number of licenses to generate (maximum
                          1000)
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <FormField
                    name="license_type_id"
                    render={({ field }) => (
                      <FormItem className="mt-5">
                        <FormLabel>License Type</FormLabel>
                        <FormControl>
                          <select
                            className="flex h-9 w-full rounded-md border border-zinc-200 bg-transparent px-3 py-1 text-sm shadow-sm dark:border-zinc-700 dark:bg-zinc-900"
                            value={field.value ?? ""}
                            onChange={(event) =>
                              applyLicenseType(event.target.value || null)
                            }
                          >
                            <option value="">Custom</option>
                            {licenseTypes.map((licenseType) => (
                              <option
                                key={licenseType.id}
                                value={licenseType.id}
                              >
                                {licenseType.name}
                              </option>
                            ))}
                          </select>
                        </FormControl>
                        <FormDescription>
                          Selecting a type locks generated keys to that duration
                          and credential mode.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </FormCardSection>
              </FormCard>
              <FormCard title="Key Format">
                <FormCardSection>
                  <FormField
                    name="code_prefix"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Prefix</FormLabel>
                        <FormControl>
                          <Input placeholder="rage-" {...field} />
                        </FormControl>
                        <FormDescription>
                          Optional fixed text placed before every generated key.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <FormField
                    name="code_pattern"
                    render={({ field }) => (
                      <FormItem className="mt-5">
                        <FormLabel>Pattern</FormLabel>
                        <FormControl>
                          <Input placeholder="x-x-x-x-x-x-xx-x" {...field} />
                        </FormControl>
                        <FormDescription>
                          Use x or X for generated characters. Other letters,
                          numbers, hyphens, and underscores stay fixed.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                  <FormField
                    name="code_character_set"
                    render={({ field }) => (
                      <FormItem className="mt-5">
                        <FormLabel>Character Set</FormLabel>
                        <FormControl>
                          <select
                            className="flex h-9 w-full rounded-md border border-zinc-200 bg-transparent px-3 py-1 text-sm shadow-sm dark:border-zinc-700 dark:bg-zinc-900"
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
                  <div className="mt-5 rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950">
                    <div className="text-xs font-medium uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                      Preview
                    </div>
                    <div className="mt-1 break-all font-mono text-sm text-zinc-950 dark:text-zinc-100">
                      {codePreview}
                    </div>
                  </div>
                </FormCardSection>
              </FormCard>
            </>
          }
          secondaryCards={
            <>
              <FormCard title="Duration">
                <FormCardSection>
                  <fieldset disabled={!!selectedLicenseTypeId}>
                    <FormField
                      name="limited_to_minutes"
                      render={({ field }) => (
                        <FormItem>
                          <FormControl>
                            <LicenseDurationInput
                              form={form}
                              name={field.name}
                            />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </fieldset>
                </FormCardSection>
              </FormCard>
              <FormCard title="Misc">
                <FormCardSection>
                  <fieldset disabled={!!selectedLicenseTypeId}>
                    <FormField
                      name="is_credentials_license"
                      render={({ field }) => (
                        <FormItem>
                          <FormControl>
                            <div className="flex items-center space-x-2">
                              <Label>Credentials License</Label>
                              <Switch
                                className="dark:data-[state=unchecked]:bg-zinc-700"
                                checked={field.value}
                                onCheckedChange={field.onChange}
                              />
                            </div>
                          </FormControl>
                          <FormDescription>
                            When enabled, license activation creates a new user
                            account where the license code serves as the login
                            credentials. When disabled, the license can only be
                            activated by existing users.
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </fieldset>
                </FormCardSection>
              </FormCard>
            </>
          }
          actions={<FormSaveButton form={form} text="Generate" />}
        ></FormLayout>
      </form>
    </Form>
  );
};
