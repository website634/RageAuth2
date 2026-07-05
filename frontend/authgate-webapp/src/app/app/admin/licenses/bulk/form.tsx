"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { adminApiFetch } from "@/lib/extra-api";
import { CreateFormProps, FormCard, FormCardSection, FormLayout, FormSaveButton } from "../../components/form-layout";
import { LicenseDurationInput } from "../components/license-duration-input";
type Task = components["schemas"]["Task"];
type LicenseType = {
  id: string;
  name: string;
  limited_to_minutes: number | null;
  is_credentials_license: boolean;
  is_active: boolean;
};
const formSchema = z.object({
  number_of_licenses: z.number({
    required_error: "Number of licenses is required"
  }).min(1, "Must be at least 1").max(1000, "Must be at most 1000"),
  license_type_id: z.string().nullable(),
  limited_to_minutes: z.number().nullable(),
  is_credentials_license: z.boolean()
});
export const BulkLicenseGenerationForm: React.FC<CreateFormProps<Task>> = ({
  onSuccess
}) => {
  const application = useApplication();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      number_of_licenses: 1,
      license_type_id: null,
      limited_to_minutes: null,
      is_credentials_license: false
    },
    mode: "onChange"
  });
  const selectedLicenseTypeId = form.watch("license_type_id");
  useEffect(() => {
    adminApiFetch<LicenseType[]>(`/applications/${application.id}/license_types`).then(types => {
      setLicenseTypes(types.filter(type => type.is_active !== false));
    });
  }, [application.id]);
  function applyLicenseType(id: string | null) {
    form.setValue("license_type_id", id, {
      shouldDirty: true,
      shouldValidate: true
    });
    const licenseType = licenseTypes.find(type => type.id === id);
    if (licenseType) {
      form.setValue("limited_to_minutes", licenseType.limited_to_minutes, {
        shouldDirty: true,
        shouldValidate: true
      });
      form.setValue("is_credentials_license", licenseType.is_credentials_license, {
        shouldDirty: true,
        shouldValidate: true
      });
    }
  }
  function onSubmit(values: z.infer<typeof formSchema>) {
    client.POST("/applications/{application_id}/licenses/tasks/generate_bulk", {
      params: {
        path: {
          application_id: application.id
        }
      },
      body: {
        number_of_licenses: values.number_of_licenses,
        limited_to_minutes: values.limited_to_minutes,
        is_credentials_license: values.is_credentials_license,
        license_type_id: values.license_type_id
      } as any
    }).then(res => {
      if (res.data) {
        onSuccess(res.data);
      } else if (res.response.status === 422) {
        setBackendValidationErrors(res, form);
      }
    });
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout primaryCards={<FormCard>
              <FormCardSection>
                <FormField name="number_of_licenses" render={({
            field
          }) => <FormItem>
                      <FormLabel>Number of Licenses</FormLabel>
                      <FormControl>
                        <Input type="number" placeholder="1" {...field} onChange={e => field.onChange(parseInt(e.target.value) || 1)} />
                      </FormControl>
                      <FormDescription>
                        Enter the number of licenses to generate (maximum 1000)
                      </FormDescription>
                      <FormMessage />
                    </FormItem>} />
                <FormField name="license_type_id" render={({
            field
          }) => <FormItem className="mt-5">
                      <FormLabel>License Type</FormLabel>
                      <FormControl>
                        <select className="flex h-9 w-full rounded-md border border-zinc-200 bg-transparent px-3 py-1 text-sm shadow-sm dark:border-zinc-700 dark:bg-zinc-900" value={field.value ?? ""} onChange={event => applyLicenseType(event.target.value || null)}>
                          <option value="">Custom</option>
                          {licenseTypes.map(licenseType => <option key={licenseType.id} value={licenseType.id}>
                              {licenseType.name}
                            </option>)}
                        </select>
                      </FormControl>
                      <FormDescription>
                        Selecting a type locks generated keys to that duration and credential mode.
                      </FormDescription>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
            </FormCard>} secondaryCards={<>
              <FormCard title="Duration">
                <FormCardSection>
                  <fieldset disabled={!!selectedLicenseTypeId}>
                    <FormField name="limited_to_minutes" render={({
              field
            }) => <FormItem>
                        <FormControl>
                          <LicenseDurationInput form={form} name={field.name} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>} />
                  </fieldset>
                </FormCardSection>
              </FormCard>
              <FormCard title="Misc">
                <FormCardSection>
                  <fieldset disabled={!!selectedLicenseTypeId}>
                    <FormField name="is_credentials_license" render={({
              field
            }) => <FormItem>
                        <FormControl>
                          <div className="flex items-center space-x-2">
                            <Label>Credentials License</Label>
                            <Switch className="dark:data-[state=unchecked]:bg-zinc-700" checked={field.value} onCheckedChange={field.onChange} />
                          </div>
                        </FormControl>
                        <FormDescription>
                          When enabled, license activation creates a new user account where the
                          license code serves as the login credentials. When disabled, the license
                          can only be activated by existing users.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                  </fieldset>
                </FormCardSection>
              </FormCard>
            </>} actions={<FormSaveButton form={form} text="Generate" />}></FormLayout>
      </form>
    </Form>;
};
