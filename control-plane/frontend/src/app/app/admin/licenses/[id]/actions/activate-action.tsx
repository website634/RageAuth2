import { zodResolver } from "@hookform/resolvers/zod";
import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Combobox } from "@/components/combobox";
import { Form, FormControl, FormField, FormItem, FormMessage } from "@/components/ui/form";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { FormAction, FormActionSection } from "../../../components/form-layout";
import MembershipAdjustmentReview from "../../../components/membership-adjustment-review";
import { CompactUser, License, User } from "../../types";
const fetchUsers = async (license: License): Promise<CompactUser[] | null> => {
  const res = await client.GET("/applications/{application_id}/users", {
    params: {
      path: {
        application_id: license.application_id
      }
    }
  });
  return res.data || null;
};
const fetchUserDetail = async (application_id: string, user_id: string): Promise<User | null> => {
  const res = await client.GET("/applications/{application_id}/users/{id}", {
    params: {
      path: {
        application_id: application_id,
        id: user_id
      }
    }
  });
  return res.data || null;
};
export function ActivateAction({
  license,
  onSuccess
}: {
  license: License;
  onSuccess: (obj: License) => Promise<boolean> | boolean;
}) {
  const [users, setUsers] = useState<CompactUser[] | undefined>(undefined);
  const [selectedUser, setSelectedUser] = useState<User | undefined>(undefined);
  const [message, setMessage] = useState<string | undefined>(undefined);
  const [open, setOpen] = useState<boolean>(false);
  const formSchema = z.object({
    user_id: z.string({
      required_error: "User is required"
    })
  });
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      user_id: undefined
    },
    mode: "onChange"
  });
  const fetchAndSetUsers = useCallback(() => {
    fetchUsers(license).then(rv => {
      if (rv) {
        setUsers(rv);
      } else {
        setMessage("An unknown error occured.");
      }
    });
  }, [license]);
  useEffect(() => {
    if (open) {
      fetchAndSetUsers();
      setSelectedUser(undefined);
    } else {
      form.reset();
    }
  }, [fetchAndSetUsers, form, open]);
  async function onSubmit(values: z.infer<typeof formSchema>) {
    const res = await client.POST("/applications/{application_id}/licenses/{id}/activate", {
      params: {
        path: {
          application_id: license.application_id,
          id: license.id
        }
      },
      body: {
        user_id: values.user_id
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
      setMessage("An unknown error occured.");
    }
  }
  async function onUserSelected(user_id: string | undefined) {
    if (user_id) {
      form.setValue("user_id", user_id, {
        shouldValidate: true
      });
      const userDetail = await fetchUserDetail(license.application_id, user_id);
      if (userDetail) {
        setSelectedUser(userDetail);
      } else {
        setMessage("An unknown error occurred.");
      }
    } else {
      form.resetField("user_id");
      setSelectedUser(undefined);
    }
  }
  return <FormAction open={open} onOpenChange={setOpen} button={{
    label: "Activate"
  }} dialog={{
    title: "Activate License",
    confirmButtonLabel: "Activate",
    showCancel: true
  }} content={<>
          {message && <div>{message}</div>}
          <FormActionSection>
            <Form {...form}>
              <form>
                <FormField name="user_id" render={({
            field
          }) => <FormItem>
                      <FormControl>
                        {users ? <Combobox items={users.map(u => ({
                key: u.id,
                label: u.username,
                value: `${u.username} ${u.id}`
              }))} onValueChanged={v => onUserSelected(v?.key)} {...field} /> : <p className="text-sm">Loading users ...</p>}
                      </FormControl>
                      <FormMessage />
                    </FormItem>} />
              </form>
            </Form>
          </FormActionSection>
          <FormActionSection className="">
            <MembershipAdjustmentReview user={selectedUser} adjustmentCalculationParams={{
        minutes: license.limited_to_minutes || 0,
        grants_lifetime_access: license.limited_to_minutes === null
      }} />
          </FormActionSection>
        </>} onConfirm={form.handleSubmit(onSubmit)}></FormAction>;
}
