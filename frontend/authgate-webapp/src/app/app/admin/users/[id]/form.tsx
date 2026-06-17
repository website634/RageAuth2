"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { format } from "date-fns";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { CopyToClipboardButton } from "@/components/copy-to-clipboard-button";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { DeleteDataButton } from "../../components/delete-data-button";
import { FormCard, FormCardSection, FormDataTable, FormLayout, FormSaveButton, UpdateFormProps } from "../../components/form-layout";
import { MembershipTimeline } from "../components/membership-timeline";
import { MembershipValidityDisplay } from "../components/membership-validity-display";
import type { User } from "../types";
import { DevicesFormCard } from "./devices-form-card";
import { UserVariablesFormCard, VariableRow, makeVariableRow } from "./user-variables-form-card";
const formSchema = z.object({
  allowed_number_of_devices: z.coerce.number({
    required_error: "Required"
  }).int().min(1, "Must be at least 1").max(100, "Must be at most 100"),
  allowed_number_of_simultaneous_sessions: z.coerce.number({
    required_error: "Required"
  }).int().min(1, "Must be at least 1").max(100, "Must be at most 100")
});
export const UpdateUserForm: React.FC<UpdateFormProps<User>> = ({
  object,
  disabled,
  onSuccess,
  ...props
}) => {
  const isUsernamePassword = object.credential_type === "username_password";
  const application = useApplication();
  const settings = useAdminSettings();
  const [devicesToUnregister, setDevicesToUnregister] = useState<string[]>([]);
  const [variableRows, setVariableRows] = useState<VariableRow[]>(() => object.user_variables.map(variable => makeVariableRow(variable.name, variable.value, variable.id)));
  const [variablesToDelete, setVariablesToDelete] = useState<string[]>([]);
  const addVariable = (name: string, value: string) => {
    setVariableRows(rows => [...rows, makeVariableRow(name, value)]);
  };
  const editVariable = (key: string, name: string, value: string) => {
    setVariableRows(rows => rows.map(row => row.key === key ? {
      ...row,
      name,
      value
    } : row));
  };
  const toggleVariableDeletion = (row: VariableRow) => {
    if (row.id === null) {
      setVariableRows(rows => rows.filter(r => r.key !== row.key));
      return;
    }
    setVariablesToDelete(ids => ids.includes(row.id!) ? ids.filter(id => id !== row.id) : [...ids, row.id!]);
  };
  const originalVariablesById = new Map(object.user_variables.map(v => [v.id, v]));
  const variableUpserts = variableRows.filter(row => row.id === null || !variablesToDelete.includes(row.id)).filter(row => {
    if (row.id === null) return true;
    const original = originalVariablesById.get(row.id);
    return !original || original.name !== row.name || original.value !== row.value;
  }).map(row => ({
    id: row.id,
    name: row.name,
    value: row.value
  }));
  const addedVariableCount = variableUpserts.filter(upsert => upsert.id === null).length;
  const updatedVariableCount = variableUpserts.filter(upsert => upsert.id !== null).length;
  const variablesChanged = variableUpserts.length > 0 || variablesToDelete.length > 0;
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      allowed_number_of_devices: object.allowed_number_of_devices,
      allowed_number_of_simultaneous_sessions: object.allowed_number_of_simultaneous_sessions
    },
    mode: "onChange"
  });
  async function onSubmit(values: z.infer<typeof formSchema>) {
    const result = await client.PUT("/applications/{application_id}/users/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: object.id
        }
      },
      body: {
        allowed_number_of_devices: values.allowed_number_of_devices,
        allowed_number_of_simultaneous_sessions: values.allowed_number_of_simultaneous_sessions,
        devices_to_unregister: devicesToUnregister,
        user_variables_to_delete: variablesToDelete,
        user_variables_to_upsert: variableUpserts
      }
    });
    if (result.data) {
      form.reset({
        ...values,
        allowed_number_of_devices: result.data.allowed_number_of_devices,
        allowed_number_of_simultaneous_sessions: result.data.allowed_number_of_simultaneous_sessions
      });
      setDevicesToUnregister([]);
      setVariablesToDelete([]);
      setVariableRows(result.data.user_variables.map(variable => makeVariableRow(variable.name, variable.value, variable.id)));
      onSuccess();
    } else if (result.response?.status === 409) {
      toast.error("A variable with that name already exists for this user");
    } else if (result.response?.status === 422) {
      setBackendValidationErrors(result, form);
    }
  }
  return <Form {...form} {...props}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout primaryCards={<>
              <FormCard>
                <FormCardSection>
                  {isUsernamePassword ? <FormField name="username" render={() => <FormItem>
                          <FormLabel>Username</FormLabel>
                          <FormControl>
                            <Input disabled={true} placeholder="anonymous" value={object.username} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>} /> : <FormField name="license_code" render={() => <FormItem>
                          <FormLabel>License Code</FormLabel>
                          <FormControl>
                            <Input disabled={true} placeholder="ABC123-DEF456" value={object.username} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>} />}
                </FormCardSection>
              </FormCard>
              <FormCard title="Membership">
                <FormCardSection>
                  <MembershipValidityDisplay membership={object.membership} />
                </FormCardSection>
                {object.membership.adjustments.length > 0 && <FormCardSection>
                    <MembershipTimeline adjustments={object.membership.adjustments} />
                  </FormCardSection>}
              </FormCard>
              <DevicesFormCard user={object} disabled={disabled} devicesToUnregister={devicesToUnregister} onDevicesToUnregisterChange={setDevicesToUnregister} />
              <UserVariablesFormCard rows={variableRows} variablesToDelete={variablesToDelete} addedCount={addedVariableCount} updatedCount={updatedVariableCount} onAdd={addVariable} onEdit={editVariable} onToggleDelete={toggleVariableDeletion} disabled={disabled} />
            </>} secondaryCards={<>
              <FormCard title="Usage Limits">
                <FormCardSection>
                  <FormField name="allowed_number_of_devices" render={({
              field
            }) => <FormItem>
                        <FormLabel>Number of Devices</FormLabel>
                        <FormControl>
                          <Input type="number" disabled={disabled} placeholder="1" {...field} />
                        </FormControl>
                        <FormDescription>
                          Maximum number of devices this user can register.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                  <FormField name="allowed_number_of_simultaneous_sessions" render={({
              field
            }) => <FormItem className="mt-2">
                        <FormLabel>Number of Simultaneous Sessions</FormLabel>
                        <FormControl>
                          <Input type="number" disabled={disabled} placeholder="1" {...field} />
                        </FormControl>
                        <FormDescription>
                          Number of devices that can be logged in concurrently.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                </FormCardSection>
              </FormCard>
              <FormCard title="Known IP Addresses">
                <FormCardSection>
                  <FormDataTable data={object.known_ip_addresses} emptyMessage="No IP addresses recorded yet" pageSize={5} columns={[{
              header: "IP Address",
              render: knownIp => <div className="flex flex-col">
                            <div className="flex items-center gap-2">
                              <span className="font-mono">{knownIp.ip_address}</span>
                              <CopyToClipboardButton text={knownIp.ip_address} disabled={disabled} />
                            </div>
                            <span className="text-xs text-gray-500 dark:text-gray-400">
                              Last seen{" "}
                              {format(new Date(knownIp.last_seen_at), `${settings.dateFormat} ${settings.timeFormat}`)}
                            </span>
                          </div>
            }]} />
                </FormCardSection>
              </FormCard>
              <FormCard title="Ban Status">
                <FormCardSection>
                  <div>
                    {object.ban_status.status === "never_banned" ? <>
                        <p className="font-bold text-zinc-400">Never Banned</p>
                        <p className="text-sm text-zinc-600 dark:text-zinc-400">
                          No ban decisions recorded
                        </p>
                      </> : object.ban_status.status === "banned" ? <>
                        <p className="font-bold text-rose-400">Banned</p>
                        <p className="text-sm text-zinc-600 dark:text-zinc-400">
                          Decided at{" "}
                          {format(new Date(object.ban_status.decided_at!), `${settings.dateFormat} ${settings.timeFormat}`)}
                        </p>
                      </> : <>
                        <p className="font-bold text-green-400">Unbanned</p>
                        <p className="text-sm text-zinc-600 dark:text-zinc-400">
                          Decided at{" "}
                          {format(new Date(object.ban_status.decided_at!), `${settings.dateFormat} ${settings.timeFormat}`)}
                        </p>
                      </>}
                  </div>
                </FormCardSection>
              </FormCard>
            </>} actions={<>
              <DeleteDataButton url={`/applications/${object.application_id}/users/${object.id}`} redirectUrl="/app/admin/users" successToastMessage="User deleted" dialog={{
          title: "Delete user",
          description: "Are you sure you want to delete this user?",
          deleteButtonText: "Delete user"
        }} disabled={disabled} />
              <FormSaveButton form={form} additionalDirtyCheck={devicesToUnregister.length > 0 || variablesChanged} />
            </>}></FormLayout>
      </form>
    </Form>;
};