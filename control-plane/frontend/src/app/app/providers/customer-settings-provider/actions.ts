"use server";

import { client } from "@/lib/api";
import { AdminSettings } from "./types";
export async function getAdminSettings(): Promise<AdminSettings | null> {
  const res = await client.GET("/admin_settings/");
  return res.data || null;
}