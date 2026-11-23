"use server";

import { client } from "@/lib/api";
import { AdminSettings, Onboarding, OnboardingRequest } from "./types";
export async function getOnboarding(): Promise<Onboarding | null> {
  const res = await client.GET("/onboarding/");
  return res.data || null;
}
export async function onboardCustomer(data: OnboardingRequest): Promise<Onboarding | null> {
  const res = await client.POST("/onboarding/", {
    body: data
  });
  return res.data || null;
}
export async function getAdminSettings(): Promise<AdminSettings | null> {
  const res = await client.GET("/admin_settings/");
  return res.data || null;
}