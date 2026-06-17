"use client";

import { zodResolver } from "@hookform/resolvers/zod";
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
import { CreateFormProps, FormCard, FormCardSection, FormLayout, FormSaveButton } from "../../components/form-layout";
import { LicenseDurationInput } from "../components/license-duration-input";
type Task = components["schemas"]["Task"];
const formSchema = z.object({
  number_of_licenses: z.number({
    required_error: "Number of licenses is required"
  }).min(1, "Must be at least 1").max(1000, "Must be at most 1000"),
  limited_to_minutes: z.number().nullable(),
  is_credentials_license: z.boolean()
});
export const BulkLicenseGenerationForm: React.FC<CreateFormProps<Task>> = ({
  onSuccess
}) => {
  const application = useApplication();
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      number_of_licenses: 1,
      limited_to_minutes: null,
      is_credentials_license: false
    },
    mode: "onChange"
  });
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
        is_credentials_license: values.is_credentials_license
      }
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
              </FormCardSection>
            </FormCard>} secondaryCards={<>
              <FormCard title="Duration">
                <FormCardSection>
                  <FormField name="limited_to_minutes" render={({
              field
            }) => <FormItem>
                        <FormControl>
                          <LicenseDurationInput form={form} name={field.name} />
                        </FormControl>
                        <FormMessage />
                      </FormItem>} />
                </FormCardSection>
              </FormCard>
              <FormCard title="Misc">
                <FormCardSection>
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
                </FormCardSection>
              </FormCard>
            </>} actions={<FormSaveButton form={form} text="Generate" />}></FormLayout>
      </form>
    </Form>;
};