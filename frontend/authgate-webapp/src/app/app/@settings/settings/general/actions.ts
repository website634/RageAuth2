"use server";

import { client } from "@/lib/api";
import { AdminSettings, AdminSettingsOptions, UpdateAdminSettingsRequest } from "./types";
export async function getAdminSettingsOptions(): Promise<AdminSettingsOptions | null> {
  const res = await client.GET("/admin_settings/options");
  return res.data || null;
}
export async function updateAdminSettings(data: UpdateAdminSettingsRequest): Promise<AdminSettings | null> {
  const res = await client.PUT("/admin_settings/", {
    body: data
  });
  return res.data || null;
}