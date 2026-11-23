"use server";

import { client } from "@/lib/api";
export async function fetchTasks(application_id: string, task_types: string[]) {
  const res = await client.GET("/tasks/", {
    params: {
      query: {
        application_id: application_id,
        task_types
      }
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
export async function dismissTask(task_id: string) {
  const res = await client.POST("/tasks/{task_id}/dismiss", {
    params: {
      path: {
        task_id: task_id
      }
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