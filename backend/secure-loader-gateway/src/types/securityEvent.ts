export type SecurityEventSeverity = "info" | "warning" | "critical";

export type SecurityEventType =
  | "rate_limited"
  | "login_rejected"
  | "session_rejected"
  | "payload_rejected"
  | "admin_rejected"
  | "trusted_client_rejected"
  | "loader_update_block";

export type SecurityEventRecord = {
  id: string;
  type: SecurityEventType;
  severity: SecurityEventSeverity;
  code: string;
  message: string;
  ipAddress: string;
  method: string;
  path: string;
  userAgent?: string;
  hardwareHash?: string;
  gpuHardwareHash?: string;
  loaderVersion?: string;
  sessionHash?: string;
  createdAt: Date;
};

export type SecurityEventPublicRecord = Omit<SecurityEventRecord, "createdAt"> & {
  created_at: string;
};
