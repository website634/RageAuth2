"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { signIn } from "next-auth/react";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { useForm } from "react-hook-form";
import * as z from "zod";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
const loginFormSchema = z.object({
  username: z.string().min(1, {
    message: "Username is required"
  }),
  password: z.string().min(1, {
    message: "Password is required"
  })
});
type LoginFormValues = z.infer<typeof loginFormSchema>;
export function LoginForm() {
  const searchParams = useSearchParams();
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const form = useForm<LoginFormValues>({
    resolver: zodResolver(loginFormSchema),
    defaultValues: {
      username: "",
      password: ""
    }
  });
  function onSubmit(data: LoginFormValues) {
    setIsLoading(true);
    const rawCallbackUrl = searchParams.get("callbackUrl");
    const callbackUrl = rawCallbackUrl && rawCallbackUrl.startsWith(window.location.origin)
      ? rawCallbackUrl
      : rawCallbackUrl?.startsWith("/")
        ? rawCallbackUrl
        : "/app/admin/users";
    signIn("credentials", {
      username: data.username,
      password: data.password,
      callbackUrl
    }).finally(() => setTimeout(() => setIsLoading(false), 5000));
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)} className="w-full space-y-4">
        <FormField control={form.control} name="username" render={({
        field
      }) => <FormItem>
              <FormLabel>Username</FormLabel>
              <FormControl>
                <Input placeholder="Enter username" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />
        <FormField control={form.control} name="password" render={({
        field
      }) => <FormItem>
              <FormLabel>Password</FormLabel>
              <FormControl>
                <Input type="password" placeholder="Enter password" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>} />
        <Button type="submit" variant="primary" className="w-full">
          <div className="flex items-center justify-center">
            {isLoading && <Spinner size="xs" className="mr-2" />}
            Login
          </div>
        </Button>
      </form>
    </Form>;
}
