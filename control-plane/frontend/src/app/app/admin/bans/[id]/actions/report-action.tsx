import { zodResolver } from "@hookform/resolvers/zod";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Textarea } from "@/components/ui/textarea";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { FormAction, FormActionSection } from "../../../components/form-layout";
import type { Ban } from "../../types";
const formSchema = z.object({
  reason: z.string().max(500, "Must be a maximum of 500 characters").optional().nullable()
});
export function ReportAction({
  ban,
  onSuccess
}: {
  ban: Ban;
  onSuccess: (obj: Ban) => Promise<boolean> | boolean;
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
    const res = await client.POST("/applications/{application_id}/bans/{id}/report", {
      params: {
        path: {
          application_id: ban.application_id,
          id: ban.id
        }
      },
      body: {
        reason: values.reason || null
      }
    });
    if (res.data) {
      const close = await onSuccess(res.data);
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
    label: "Report"
  }} dialog={{
    title: "Report Ban",
    description: "Add a new report decision to this ban. This will mark it as banned again if it was unbanned.",
    confirmButtonLabel: "Report",
    showCancel: true
  }} content={<>
          {message && <FormActionSection>
              <div className="text-sm text-red-600 dark:text-red-400">{message}</div>
            </FormActionSection>}
          {ban.type === "user" && <FormActionSection>
              <Alert variant="ghost">
                <AlertDescription>
                  <strong>Heads up:</strong> Reporting a user here only re-bans the user account.
                  Any linked identifiers (HWIDs, IP addresses) won&apos;t be affected. For a
                  complete ban including identifiers, navigate to the user detail page.
                </AlertDescription>
              </Alert>
            </FormActionSection>}
          <FormActionSection>
            <Form {...form}>
              <form>
                <FormField name="reason" render={({
            field
          }) => <FormItem>
                      <FormLabel>Reason (Optional)</FormLabel>
                      <FormControl>
                        <Textarea className="border-zinc-200 placeholder:text-neutral-500 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300" rows={4} placeholder="Describe why this ban is being reported..." {...field} value={field.value || ""} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </form>
            </Form>
          </FormActionSection>
        </>} onConfirm={form.handleSubmit(onSubmit)} />;
}