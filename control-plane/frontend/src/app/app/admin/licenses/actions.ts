"use server";

import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
type BulkDeleteLicensesRequest = components["schemas"]["BulkDeleteLicensesRequest"];
export async function bulkDeleteLicenses(application_id: string, data: BulkDeleteLicensesRequest) {
  const res = await client.POST("/applications/{application_id}/licenses/tasks/bulk_delete_licenses", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      license_ids: data.license_ids,
      revoke_granted_time: data.revoke_granted_time
    }
  });
  return {
    data: res.data,
    error: res.error,
    response: {
      ok: res.response?.ok,
      status: res.response?.status,
      statusText: res.response?.statusText
    }
  };
}