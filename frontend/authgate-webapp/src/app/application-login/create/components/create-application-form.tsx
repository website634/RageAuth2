"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { FormSaveButton } from "@/app/app/admin/components/form-layout";
import { selectApplication } from "@/app/app/providers/application-provider/provider";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import { cn } from "@/lib/utils";
const formSchema = z.object({
  name: z.string({
    required_error: "Name is required"
  }).min(3, "Must be at least 3 characters").max(255, "Must be a maximum of 255 characters")
});
export const CreateApplicationForm: React.FC<React.HTMLAttributes<HTMLFormElement>> = ({
  className
}) => {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: ""
    }
  });
  function onSubmit(values: z.infer<typeof formSchema>) {
    setLoading(true);
    client.POST("/applications/", {
      body: values
    }).then(res => {
      if (res.data) {
        selectApplication(res.data);
        router.push("/app/admin/users");
      } else {
        setMessage("An unknown error occured.");
      }
    }).finally(() => {
      setLoading(false);
    });
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)} className={cn("space-y-8", className)}>
        <FormField control={form.control} name="name" render={({
        field
      }) => <FormItem>
              <FormLabel>Application name</FormLabel>
              <FormControl>
                <Input placeholder="name" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />
        <FormSaveButton form={form} loading={loading} text="Create application" />
        {message && <p className="mt-8 text-sm">{message}</p>}
      </form>
    </Form>;
};