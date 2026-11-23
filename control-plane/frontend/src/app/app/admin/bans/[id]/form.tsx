"use client";

import { format } from "date-fns";
import Link from "next/link";
import { HiKey, HiUser } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { Label } from "@/components/ui/label";
import { client } from "@/lib/api";
import { DeleteDataButton } from "../../components/delete-data-button";
import { FormCard, FormCardSection, FormDataTable, FormLayout, UpdateFormProps } from "../../components/form-layout";
import type { Ban } from "../types";
export const UpdateBanForm: React.FC<UpdateFormProps<Ban>> = ({
  object: ban
}) => {
  const application = useApplication();
  const settings = useAdminSettings();
  function handleDelete() {
    return client.DELETE("/applications/{application_id}/bans/{id}", {
      params: {
        path: {
          application_id: application.id,
          id: ban.id
        }
      }
    });
  }
  const typeLabels: Record<string, string> = {
    user: "User",
    ip_address: "IP Address",
    hardware_id: "Hardware ID",
    license: "License"
  };
  const decidedByLabels: Record<string, string> = {
    admin: "Admin",
    system: "System"
  };
  return <FormLayout primaryCards={<>
          <FormCard>
            <FormCardSection>
              <div className="space-y-4">
                <div>
                  <Label>Type</Label>
                  <div className="mt-1.5">
                    <p className="text-sm text-zinc-900 dark:text-zinc-100">
                      {typeLabels[ban.type] || ban.type}
                    </p>
                  </div>
                </div>
                <div>
                  <Label>Identifier</Label>
                  <div className="mt-1.5">
                    <p className="break-all font-mono text-sm text-zinc-900 dark:text-zinc-100">
                      {ban.type === "user" && ban.username ? ban.username : ban.type === "license" && ban.license_code ? ban.license_code : ban.identifier}
                    </p>
                  </div>
                </div>
                {ban.type === "user" && <div>
                    <Label>User</Label>
                    <div>
                      <Link href={`/app/admin/users/${ban.identifier}`} className="mt-2 inline-flex items-center gap-2 text-sm text-primary-color hover:underline">
                        <HiUser className="h-6 w-6 shrink-0" />
                        Go to user
                      </Link>
                    </div>
                  </div>}
                {ban.type === "license" && <div>
                    <Label>License</Label>
                    <div>
                      <Link href={`/app/admin/licenses/${ban.identifier}`} className="mt-2 inline-flex items-center gap-2 text-sm text-primary-color hover:underline">
                        <HiKey className="h-6 w-6 shrink-0" />
                        Go to license
                      </Link>
                    </div>
                  </div>}
              </div>
            </FormCardSection>
          </FormCard>

          <FormCard title="Decision History">
            <FormCardSection>
              <FormDataTable data={[...ban.decisions].sort((a, b) => b.sequence - a.sequence)} emptyMessage="No decisions recorded" pageSize={10} columns={[{
          header: "#",
          width: "w-[8%]",
          render: decision => <span className="font-medium">{decision.sequence}</span>
        }, {
          header: "Status",
          width: "w-[15%]",
          render: decision => <span className={decision.status === "banned" ? "text-red-600 dark:text-red-400" : "text-emerald-600 dark:text-emerald-400"}>
                        {decision.status === "banned" ? "Banned" : "Unbanned"}
                      </span>
        }, {
          header: "Reason",
          width: "w-[35%]",
          render: decision => <span className="text-sm text-zinc-600 dark:text-zinc-400">
                        {decision.reason || "—"}
                      </span>
        }, {
          header: "Decided By",
          width: "w-[15%]",
          render: decision => <span className="text-sm">
                        {decidedByLabels[decision.decided_by] || decision.decided_by}
                      </span>
        }, {
          header: "Decided At",
          width: "w-[27%]",
          render: decision => <span className="text-sm text-zinc-600 dark:text-zinc-400">
                        {format(new Date(decision.decided_at), `${settings.dateFormat} ${settings.timeFormat}`)}
                      </span>
        }]} />
            </FormCardSection>
          </FormCard>
        </>} secondaryCards={<FormCard title="Status">
          <FormCardSection>
            <div>
              {ban.is_active ? <>
                  <p className="font-bold text-rose-400">Banned</p>
                  <p className="text-sm text-zinc-600 dark:text-zinc-400">
                    Blocked from accessing your application
                  </p>
                </> : <>
                  <p className="font-bold text-green-400">Unbanned</p>
                  <p className="text-sm text-zinc-600 dark:text-zinc-400">
                    Allowed to access your application
                  </p>
                </>}
            </div>
          </FormCardSection>
        </FormCard>} actions={<DeleteDataButton redirectUrl="/app/admin/bans" successToastMessage="Ban deleted" dialog={{
    title: "Delete ban",
    description: "Are you sure you want to delete this ban? The identifier will be able to access your application again and the ban history will be lost.",
    deleteButtonText: "Delete ban"
  }} onConfirm={handleDelete} />} />;
};