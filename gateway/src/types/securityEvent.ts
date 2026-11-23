export type SecurityEventSeverity = "info" | "warning" | "critical";

export type SecurityEventType =
  | "rate_limited"
  | "login_succeeded"
  | "login_rejected"
  | "device_attestation"
  | "session_rejected"
  | "session_revoked"
  | "payload_rejected"
  | "file_download"
  | "admin_rejected"
  | "admin_action"
  | "trusted_client_rejected"
  | "loader_update_block"
  | "server_error"
  | "http_request_started"
  | "http_request_completed"
  | "http_request_failed"
  | "service_lifecycle"
  | "application_error";

export type SecurityEventRecord = {
  id: string;
  type: SecurityEventType;
  severity: SecurityEventSeverity;
  code: string;
  message: string;
  requestId?: string;
  ipAddress: string;
  method: string;
  path: string;
  statusCode?: number;
  durationMs?: number;
  cloudflareRay?: string;
  countryCode?: string;
  userAgent?: string;
  hardwareHash?: string;
  gpuHardwareHash?: string;
  monitorHardwareHash?: string;
  monitorGpuHardwareHash?: string;
  loaderVersion?: string;
  sessionHash?: string;
  licenseHash?: string;
  monitorLicenseHash?: string;
  applicationId?: string;
  userId?: string;
  metadata?: Record<string, string | number | boolean | null>;
  createdAt: Date;
};

export type SecurityEventPublicRecord = Omit<
  SecurityEventRecord,
  "createdAt" | "monitorHardwareHash" | "monitorGpuHardwareHash" | "monitorLicenseHash"
> & {
  created_at: string;
};
