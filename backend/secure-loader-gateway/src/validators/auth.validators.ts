import { z } from "zod";

const tokenLike = z.string().min(3).max(256);
const hardwareId = z.string().min(8).max(255);
const gpuHardwareId = z.string().min(8).max(255);
const loaderVersion = z.string().regex(/^[0-9A-Za-z._-]{1,32}$/);

export const loginSchema = z.object({
  license: tokenLike,
  hardware_id: hardwareId,
  gpu_hardware_id: gpuHardwareId,
  loader_version: loaderVersion
});

export const protectedActionSchema = z.object({
  hardware_id: hardwareId,
  gpu_hardware_id: gpuHardwareId,
  loader_version: loaderVersion
});

export const loaderStatusUpdateSchema = z.object({
  status: z.enum(["online", "update"]),
  title: z
    .string()
    .trim()
    .min(1)
    .max(120)
    .optional(),
  message: z
    .string()
    .trim()
    .max(2000)
    .optional()
});

export type LoginInput = z.infer<typeof loginSchema>;
export type ProtectedActionInput = z.infer<typeof protectedActionSchema>;
export type LoaderStatusUpdateInput = z.infer<typeof loaderStatusUpdateSchema>;
