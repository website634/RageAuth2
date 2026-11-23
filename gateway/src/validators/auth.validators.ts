import { z } from "zod";
import {
  isSafeDisplayText,
  isSafeUserVariableName
} from "../utils/displayText.js";

const tokenLike = z
  .string()
  .trim()
  .min(3)
  .max(256)
  .regex(/^[A-Za-z0-9._~-]+$/);
const hardwareId = z.string().min(8).max(255);
const gpuHardwareId = z.string().min(8).max(255);
const loaderVersion = z.string().regex(/^[0-9A-Za-z._-]{1,32}$/);
const digestV2 = z.string().regex(/^(?:hw2|gpu2|dev2)_[0-9a-f]{64}$/);
const legacyHardwareId = z.string().regex(/^hw_[0-9a-f]{64}$/);
const legacyGpuHardwareId = z.string().regex(/^gpu_[0-9a-f]{64}$/);
const base64Url32 = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const base64Url64 = z.string().regex(/^[A-Za-z0-9_-]{86}$/);
const boundedBase64Url = (minimum: number, maximum: number) =>
  z
    .string()
    .min(minimum)
    .max(maximum)
    .regex(/^[A-Za-z0-9_-]+$/)
    .refine(isCanonicalBase64Url, "value must use canonical base64url");
const deviceAttestationSchema = z
  .object({
    format: z.enum([
      "windows-tpm-key-attestation-v1",
      "windows-vbs-key-attestation-v1"
    ]),
    statement: boundedBase64Url(64, 24 * 1024),
    certificate_chain: z
      .array(
        boundedBase64Url(64, 8 * 1024)
      )
      .max(3)
      .default([])
  })
  .strict();
const deviceKeyPublicSchema = z
  .object({
    algorithm: z.literal("ecdsa-p256-sha256"),
    key_id: z.string().regex(/^[0-9a-f]{64}$/),
    x: base64Url32,
    y: base64Url32,
    storage: z.enum(["hardware", "platform", "software"])
  })
  .strict();
const fingerprintComponentsSchema = z
  .array(
    z
      .object({
        kind: z.string().regex(/^[a-z0-9_]{1,48}$/),
        digest: z.string().regex(/^[0-9a-f]{64}$/),
        stability: z.number().int().min(0).max(100)
      })
      .strict()
  )
  .min(2)
  .max(32);
const hardwareInventoryCategory = z.enum([
  "application",
  "baseboard",
  "bios",
  "chassis",
  "display",
  "gpu",
  "memory",
  "network",
  "operating_system",
  "processor",
  "security",
  "storage",
  "system",
  "time_sync"
]);
const hardwareInventorySource = z.enum([
  "code_integrity_api",
  "device_guard",
  "display_api",
  "ip_helper",
  "registry",
  "security_api",
  "service_control",
  "setupapi",
  "smbios",
  "storage_api",
  "system_api",
  "tbs",
  "uninstall_registry",
  "vendor_api"
]);
const hardwareInventoryItemSchema = z
  .object({
    category: hardwareInventoryCategory,
    instance: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/),
    name: z.string().regex(/^[a-z0-9][a-z0-9_]{0,47}$/),
    value: z
      .string()
      .refine(
        (value) => isSafeDisplayText(value, 1, 512, false),
        "inventory value contains unsafe display characters"
      ),
    identifier: z.boolean(),
    source: hardwareInventorySource
  })
  .strict();
export const hardwareInventorySchema = z
  .object({
    schema_version: z.literal(1),
    consent_version: z
      .string()
      .regex(/^[0-9A-Za-z][0-9A-Za-z._-]{2,63}$/),
    items: z.array(hardwareInventoryItemSchema).min(1).max(896)
  })
  .strict()
  .superRefine((inventory, context) => {
    const seen = new Set<string>();
    let previous = "";
    let valueBytes = 0;
    for (let index = 0; index < inventory.items.length; index += 1) {
      const item = inventory.items[index]!;
      const identity = [
        item.category,
        item.instance,
        item.name
      ].join("\u0000");
      if (seen.has(identity)) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["items", index],
          message: "hardware inventory contains a duplicate field"
        });
      }
      seen.add(identity);
      if (previous && identity <= previous) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["items", index],
          message: "hardware inventory fields must use canonical order"
        });
      }
      previous = identity;
      valueBytes += Buffer.byteLength(item.value, "utf8");
    }
    if (valueBytes > 256 * 1024) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["items"],
        message: "hardware inventory exceeds its value-size limit"
      });
    }
  });

export const loginSchema = z
  .object({
    license: tokenLike,
    hardware_id: hardwareId,
    gpu_hardware_id: gpuHardwareId,
    loader_version: loaderVersion
  })
  .strict();

export const protectedActionSchema = z
  .object({
    hardware_id: hardwareId,
    gpu_hardware_id: gpuHardwareId,
    loader_version: loaderVersion
  })
  .strict();

const userVariableName = z.string().refine(
  isSafeUserVariableName,
  "user variable name contains unsafe characters"
);
const userVariableValue = z.string().superRefine((value, context) => {
  if (
    Buffer.byteLength(value, "utf8") > 4_096 ||
    (value.length > 0 && !isSafeDisplayText(value, 1, 4_096, true))
  ) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "user variable value is invalid"
    });
  }
});

export const userVariableListSchema = protectedActionSchema;

export const contextFileDownloadSchema = protectedActionSchema
  .extend({
    file_id: z
      .string()
      .regex(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
      )
  })
  .strict();

export const userVariableSetSchema = protectedActionSchema
  .extend({
    name: userVariableName,
    value: userVariableValue
  })
  .strict();

export const v2LoginSchema = z
  .object({
    license: tokenLike,
    application_id: z.string().uuid(),
    loader_version: loaderVersion,
    hardware_id: digestV2.refine((value) => value.startsWith("hw2_")),
    gpu_hardware_id: digestV2.refine((value) => value.startsWith("gpu2_")),
    legacy_hardware_id: legacyHardwareId.optional(),
    legacy_gpu_hardware_id: legacyGpuHardwareId.optional(),
    device_snapshot_digest: digestV2.refine((value) => value.startsWith("dev2_")),
    client_nonce: base64Url32,
    client_public_key: base64Url32,
    components: fingerprintComponentsSchema,
    hardware_inventory: hardwareInventorySchema.optional(),
    challenge: z.string().min(100).max(16 * 1024).startsWith("rageauth-v2."),
    device_attestation: deviceAttestationSchema.optional(),
    device_key: deviceKeyPublicSchema.extend({
      signature: base64Url64
    })
  })
  .strict()
  .superRefine((value, context) => {
    if (
      Boolean(value.legacy_hardware_id) !==
      Boolean(value.legacy_gpu_hardware_id)
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["legacy_hardware_id"],
        message: "legacy hardware identities must be supplied together"
      });
    }
  });

export const v2ChallengeSchema = z
  .object({
    application_id: z.string().uuid(),
    loader_version: loaderVersion,
    client_nonce: base64Url32,
    client_public_key: base64Url32,
    device_key: deviceKeyPublicSchema
  })
  .strict();

const preAuthEnvelopeSchema = z
  .object({
    enc: z.literal("v2-preauth"),
    alg: z.literal("aes-256-gcm"),
    iv: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
    ciphertext: z.string().min(1).max(1_100_000).regex(/^[A-Za-z0-9_-]+$/),
    tag: z.string().regex(/^[A-Za-z0-9_-]{22}$/)
  })
  .strict();

export const v2PreAuthLoginSchema = z
  .object({
    challenge: z.string().min(100).max(16 * 1024).startsWith("rageauth-v2."),
    envelope: preAuthEnvelopeSchema
  })
  .strict();

export const artifactTicketSchema = z
  .object({
    ticket: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    hardware_id: digestV2.refine((value) => value.startsWith("hw2_")),
    gpu_hardware_id: digestV2.refine((value) => value.startsWith("gpu2_")),
    loader_version: loaderVersion
  })
  .strict();

export const artifactChunkSchema = z
  .object({
    download_token: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    offset: z.number().int().nonnegative().max(1024 * 1024 * 1024),
    hardware_id: digestV2.refine((value) => value.startsWith("hw2_")),
    gpu_hardware_id: digestV2.refine((value) => value.startsWith("gpu2_")),
    loader_version: loaderVersion
  })
  .strict();

export const v2RotateSchema = z
  .object({
    hardware_id: digestV2.refine((value) => value.startsWith("hw2_")),
    gpu_hardware_id: digestV2.refine((value) => value.startsWith("gpu2_")),
    device_snapshot_digest: digestV2.refine((value) => value.startsWith("dev2_")),
    components: fingerprintComponentsSchema,
    loader_version: loaderVersion,
    client_nonce: base64Url32,
    client_public_key: base64Url32
  })
  .strict();

export const loaderStatusUpdateSchema = z
  .object({
    status: z.enum(["online", "update"]),
    title: z
      .string()
      .trim()
      .refine(
        (value) => isSafeDisplayText(value, 1, 120, false),
        "title contains unsafe display characters"
      )
      .optional(),
    message: z
      .string()
      .trim()
      .refine(
        (value) => isSafeDisplayText(value, 0, 2_000, true),
        "message contains unsafe display characters"
      )
      .optional()
  })
  .strict();

export const maintenanceRestartCommandIdSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{32}$/);

export const maintenanceRestartCreateSchema = z
  .object({
    user_id: z.string().regex(/^[0-9A-Za-z._:-]{1,128}$/),
    title: z
      .string()
      .trim()
      .refine(
        (value) => isSafeDisplayText(value, 1, 120, false),
        "title contains unsafe display characters"
      ),
    message: z
      .string()
      .trim()
      .refine(
        (value) => isSafeDisplayText(value, 1, 2_000, true),
        "message contains unsafe display characters"
      ),
    countdown_seconds: z.number().int().min(30).max(300).default(60),
    expires_in_seconds: z.number().int().min(60).max(600).default(300)
  })
  .strict();

export const v2PresenceHeartbeatSchema = protectedActionSchema
  .extend({
    maintenance_restart_capability: z.boolean()
  })
  .strict();

export const maintenanceRestartDecisionSchema = protectedActionSchema
  .extend({
    command_id: maintenanceRestartCommandIdSchema,
    decision: z.enum(["accepted", "declined"])
  })
  .strict();

export const maintenanceRestartResultSchema = protectedActionSchema
  .extend({
    command_id: maintenanceRestartCommandIdSchema,
    result: z.enum(["scheduled", "failed"])
  })
  .strict();

export const deviceBindingUserIdSchema = z
  .string()
  .regex(/^[0-9A-Za-z._:-]{1,128}$/);

export type LoginInput = z.infer<typeof loginSchema>;
export type V2LoginInput = z.infer<typeof v2LoginSchema>;
export type V2RotateInput = z.infer<typeof v2RotateSchema>;
export type V2ChallengeInput = z.infer<typeof v2ChallengeSchema>;
export type V2PreAuthLoginInput = z.infer<typeof v2PreAuthLoginSchema>;
export type DeviceAttestationInput = z.infer<typeof deviceAttestationSchema>;
export type HardwareInventoryInput = z.infer<typeof hardwareInventorySchema>;
export type ProtectedActionInput = z.infer<typeof protectedActionSchema>;
export type LoaderStatusUpdateInput = z.infer<typeof loaderStatusUpdateSchema>;
export type MaintenanceRestartCreateInput = z.infer<
  typeof maintenanceRestartCreateSchema
>;

function isCanonicalBase64Url(value: string): boolean {
  const decoded = Buffer.from(value, "base64url");
  try {
    return decoded.length > 0 && decoded.toString("base64url") === value;
  } finally {
    decoded.fill(0);
  }
}
