"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { DeleteDataButton } from "../../components/delete-data-button";
import { FormCard, FormCardSection, FormLayout, FormSaveButton, UpdateFormProps } from "../../components/form-layout";
import { VisibilityFormField } from "../../components/visibility-form-field";
import type { Variable } from "../types";
const formSchema = z.object({
  name: z.string({
    required_error: "Name is required"
  }).min(1, "Must be at least 1 characters").max(64, "Must be a maximum of 64 characters"),
  value: z.string({
    required_error: "Value is required"
  }).min(1, "Must be at least 1 characters").max(2000, "Must be a maximum of 2000 characters"),
  is_public: z.boolean({
    required_error: "Visibility is required"
  }).default(false)
});
export const UpdateVariableForm: React.FC<UpdateFormProps<Variable>> = ({
  object,
  onSuccess,
  disabled,
  ...props
}) => {
  const application = useApplication();
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: object.name,
      value: object.value,
      is_public: object.is_public
    },
    mode: "onChange"
  });
  function onSubmit(values: z.infer<typeof formSchema>) {
    client.PUT("/applications/{application_id}/variables/{name}", {
      params: {
        path: {
          application_id: application.id,
          name: object.name
        }
      },
      body: {
        name: values.name,
        value: values.value,
        is_public: values.is_public
      }
    }).then(res => {
      if (res.data) {
        form.reset(res.data);
        onSuccess();
      } else if (res.response.status === 422) {
        setBackendValidationErrors(res, form);
      }
    });
  }
  return <Form {...form} {...props}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <fieldset disabled={disabled}>
          <FormLayout primaryCards={<>
                <FormCard>
                  <FormCardSection>
                    <FormField name="name" render={({
                field
              }) => <FormItem>
                          <FormLabel>Name</FormLabel>
                          <FormControl>
                            <Input placeholder="API_KEY" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>} />
                  </FormCardSection>
                </FormCard>
                <FormCard>
                  <FormCardSection>
                    <FormField name="value" render={({
                field
              }) => <FormItem>
                          <FormLabel>Value</FormLabel>
                          <FormControl>
                            <Textarea className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950  dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" rows={5} placeholder="1234567890abcdef" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>} />
                  </FormCardSection>
                </FormCard>
              </>} secondaryCards={<>
                <FormCard title="Visibility">
                  <FormCardSection>
                    <FormField name="is_public" render={({
                field
              }) => <VisibilityFormField field={field} disabled={disabled} description="When this is switch is on, the variable can be accessed by non-logged in users." />} />
                  </FormCardSection>
                </FormCard>
              </>} actions={<>
                <DeleteDataButton url={`/applications/${object.application_id}/variables/${object.name}`} redirectUrl="/app/admin/variables" successToastMessage="Variable deleted" dialog={{
            title: "Delete variable",
            description: "Are you sure you want to delete this variable?",
            deleteButtonText: "Delete variable"
          }} disabled={disabled} />
                <FormSaveButton form={form} />
              </>}></FormLayout>
        </fieldset>
      </form>
    </Form>;
};