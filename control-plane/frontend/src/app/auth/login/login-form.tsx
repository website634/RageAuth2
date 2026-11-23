"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { signIn } from "next-auth/react";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { useForm } from "react-hook-form";
import * as z from "zod";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { stripPublicBasePath } from "@/lib/public-path";
const loginFormSchema = z.object({
  username: z.string().min(1, {
    message: "Username is required"
  }),
  password: z.string().min(1, {
    message: "Password is required"
  })
});
type LoginFormValues = z.infer<typeof loginFormSchema>;

function getSafeCallbackUrl(rawCallbackUrl: string | null) {
  if (!rawCallbackUrl) {
    return "/application-login/select";
  }

  try {
    const parsedUrl = rawCallbackUrl.startsWith("/")
      ? new URL(rawCallbackUrl, window.location.origin)
      : new URL(rawCallbackUrl);
    const isSameOrigin = parsedUrl.origin === window.location.origin;
    const applicationPath = stripPublicBasePath(parsedUrl.pathname);
    const isAuthRoute = applicationPath.startsWith("/auth/") || applicationPath.startsWith("/api/auth/");

    if (isSameOrigin && !isAuthRoute) {
      return `${applicationPath}${parsedUrl.search}${parsedUrl.hash}`;
    }
  } catch {
    return "/application-login/select";
  }

  return "/application-login/select";
}

export function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [message, setMessage] = useState<string | undefined>();
  const form = useForm<LoginFormValues>({
    resolver: zodResolver(loginFormSchema),
    defaultValues: {
      username: "",
      password: ""
    }
  });
  async function onSubmit(data: LoginFormValues) {
    setIsLoading(true);
    setMessage(undefined);
    const callbackUrl = getSafeCallbackUrl(searchParams.get("callbackUrl"));
    const result = await signIn("credentials", {
      redirect: false,
      username: data.username,
      password: data.password
    });

    if (result?.ok) {
      router.replace(callbackUrl);
      router.refresh();
      return;
    }

    setMessage("Login failed. Check your username, password, and backend connection.");
    setIsLoading(false);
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
        {message && <p className="text-sm text-red-500">{message}</p>}
        <Button type="submit" variant="primary" className="w-full">
          <div className="flex items-center justify-center">
            {isLoading && <Spinner size="xs" className="mr-2" />}
            Login
          </div>
        </Button>
      </form>
    </Form>;
}
