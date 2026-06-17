"use server";

import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
type BulkAdjustMembershipsRequest = components["schemas"]["BulkAdjustMembershipsRequest"];
type BulkDeleteUsersRequest = components["schemas"]["BulkDeleteUsersRequest"];
type BulkSetUserVariableRequest = components["schemas"]["BulkSetUserVariableRequest"];
type BulkDeleteUserVariableRequest = components["schemas"]["BulkDeleteUserVariableRequest"];
export async function bulkAdjustMemberships(application_id: string, data: BulkAdjustMembershipsRequest) {
  const res = await client.POST("/applications/{application_id}/users/tasks/bulk_adjust_memberships", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      user_ids: data.user_ids,
      adjustment_delta_minutes: data.adjustment_delta_minutes,
      set_lifetime: data.set_lifetime,
      remove_lifetime: data.remove_lifetime,
      reason: data.reason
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
export async function bulkDeleteUsers(application_id: string, data: BulkDeleteUsersRequest) {
  const res = await client.POST("/applications/{application_id}/users/tasks/bulk_delete_users", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      user_ids: data.user_ids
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
export async function bulkSetUserVariable(application_id: string, data: BulkSetUserVariableRequest) {
  const res = await client.POST("/applications/{application_id}/users/tasks/bulk_set_user_variable", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      user_ids: data.user_ids,
      name: data.name,
      value: data.value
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
export async function bulkDeleteUserVariable(application_id: string, data: BulkDeleteUserVariableRequest) {
  const res = await client.POST("/applications/{application_id}/users/tasks/bulk_delete_user_variable", {
    params: {
      path: {
        application_id: application_id
      }
    },
    body: {
      user_ids: data.user_ids,
      name: data.name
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