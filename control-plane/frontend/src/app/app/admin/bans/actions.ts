"use server";

import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
type BulkDeleteBansRequest = components["schemas"]["BulkDeleteBansRequest"];
export async function bulkDeleteBans(application_id: string, data: BulkDeleteBansRequest) {
  const res = await client.POST("/applications/{application_id}/bans/tasks/bulk_delete_bans", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      ban_ids: data.ban_ids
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