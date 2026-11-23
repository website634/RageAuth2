import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { FormAction, FormActionSection } from "../../../components/form-layout";
import type { User } from "../../types";
const formSchema = z.object({
  reason: z.string().max(500, "Must be a maximum of 500 characters").optional().nullable()
});
export function BanAction({
  user,
  onSuccess
}: {
  user: User;
  onSuccess: () => Promise<boolean> | boolean;
}) {
  const [message, setMessage] = useState<string | undefined>(undefined);
  const [open, setOpen] = useState<boolean>(false);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      reason: null
    },
    mode: "onChange"
  });
  useEffect(() => {
    if (!open) {
      form.reset();
      setMessage(undefined);
    }
  }, [open, form]);
  async function onSubmit(values: z.infer<typeof formSchema>) {
    const res = await client.POST("/applications/{application_id}/users/{id}/ban", {
      params: {
        path: {
          application_id: user.application_id,
          id: user.id
        }
      },
      body: {
        reason: values.reason || null
      }
    });
    if (res.data) {
      const close = await onSuccess();
      if (close) {
        setOpen(false);
      }
    } else if (res.response.status === 422) {
      setBackendValidationErrors(res, form);
    } else {
      setMessage("An unknown error occurred.");
    }
  }
  return <FormAction open={open} onOpenChange={setOpen} button={{
    label: "Ban"
  }} dialog={{
    title: "Ban User",
    description: "This will ban the user and all associated IP addresses and hardware IDs. The user will be logged out immediately.",
    confirmButtonLabel: "Ban User",
    showCancel: true
  }} content={<>
          {message && <FormActionSection>
              <div className="text-sm text-red-600 dark:text-red-400">{message}</div>
            </FormActionSection>}
          <FormActionSection>
            <Form {...form}>
              <form>
                <FormField name="reason" render={({
            field
          }) => <FormItem>
                      <FormLabel>Reason (Optional)</FormLabel>
                      <FormControl>
                        <Textarea className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" rows={4} placeholder="Describe why this user is being banned..." {...field} value={field.value || ""} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </form>
            </Form>
          </FormActionSection>
          <FormActionSection>
            <div className="rounded-md border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-700 dark:bg-zinc-800">
              <p className="text-sm font-semibold text-neutral-700 dark:text-neutral-300">
                What will be banned:
              </p>
              <div className="mt-2 max-h-64 space-y-3 overflow-y-auto">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">
                    User (1)
                  </p>
                  <ul className="mt-1 space-y-0.5">
                    <li className="font-mono text-sm text-neutral-600 dark:text-neutral-400">
                      • {user.username}
                    </li>
                  </ul>
                </div>
                {user.known_ip_addresses.length > 0 && <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">
                      IP Addresses ({user.known_ip_addresses.length})
                    </p>
                    <ul className="mt-1 space-y-0.5">
                      {user.known_ip_addresses.map(ip => <li key={ip.id} className="font-mono text-sm text-neutral-600 dark:text-neutral-400">
                          • {ip.ip_address}
                        </li>)}
                    </ul>
                  </div>}
                {user.registered_devices.length > 0 && <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">
                      Hardware IDs ({user.registered_devices.length})
                    </p>
                    <ul className="mt-1 space-y-0.5">
                      {user.registered_devices.map(device => <li key={device.id} className="break-all font-mono text-sm text-neutral-600 dark:text-neutral-400">
                          <div>HWID: {device.hardware_id || (device.machine_hwid_reset_pending ? "Reset pending" : "None")}</div>
                          {device.gpu_hardware_id && <div>GPU: {device.gpu_hardware_id}</div>}
                        </li>)}
                    </ul>
                  </div>}
                {user.known_ip_addresses.length === 0 && user.registered_devices.length === 0 && <p className="text-sm italic text-neutral-500 dark:text-neutral-400">
                    No IP addresses or hardware IDs associated with this user yet.
                  </p>}
              </div>
            </div>
          </FormActionSection>
        </>} onConfirm={form.handleSubmit(onSubmit)} />;
}
