"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { CreateFormProps, FormCard, FormCardSection, FormLayout, FormSaveButton } from "../../components/form-layout";
import type { User } from "../types";
const formSchema = z.object({
  username: z.string({
    required_error: "Username is required"
  }).min(3, "Must be at least 3 characters").max(255, "Must be a maximum of 255 characters"),
  password: z.string({
    required_error: "Password is required"
  }).min(6, "Must be at least 6 characters").max(255, "Must be a maximum of 255 characters")
});
export const CreateUserForm: React.FC<CreateFormProps<User>> = ({
  onSuccess
}) => {
  const application = useApplication();
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      username: "",
      password: ""
    },
    mode: "onChange"
  });
  function onSubmit(values: z.infer<typeof formSchema>) {
    client.POST("/applications/{application_id}/users", {
      params: {
        path: {
          application_id: application.id
        }
      },
      body: {
        username: values.username,
        password: values.password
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
                <FormField name="username" render={({
            field
          }) => <FormItem>
                      <FormLabel>Username</FormLabel>
                      <FormControl>
                        <Input placeholder="anonymous" {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
            </FormCard>} secondaryCards={<FormCard>
              <FormCardSection>
                <FormField name="password" render={({
            field
          }) => <FormItem>
                      <FormLabel>Password</FormLabel>
                      <FormControl>
                        <Input placeholder="secret" {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </FormCardSection>
            </FormCard>} actions={<FormSaveButton form={form} />}></FormLayout>
      </form>
    </Form>;
};