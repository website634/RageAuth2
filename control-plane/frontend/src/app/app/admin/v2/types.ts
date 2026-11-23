export type V2Session = {
  session_id: string;
  application_id: string;
  user_id: string;
  online: boolean;
  last_seen_at: string | null;
  ip_address: string;
  loader_version: string;
  protocol_version: number | null;
  hardware_id_hash: string;
  gpu_hardware_id_hash: string;
  legacy_gpu_fingerprint: boolean;
  device_snapshot_digest: string | null;
  device_key_id: string | null;
  device_attestation: {
    assurance: "disabled" | "unverified" | "tpm2" | "vbs" | null;
    policy_id: string | null;
    policy_revision: number | null;
    verdict_id: string | null;
    verified_at: number | null;
  };
  created_at: string;
  expires_at: string;
};

export type DeviceBinding = {
  application_id: string;
  user_id: string;
  device_key_id: string;
  first_bound_at: string;
  storage_claim: "hardware" | "platform" | "software";
};

export type HardwareInventorySummary = {
  application_id: string;
  user_id: string;
  device_key_id: string;
  inventory_digest: string;
  schema_version: 1;
  consent_version: string;
  item_count: number;
  collection_profile: "hardware" | "extended";
  category_counts: Record<string, number>;
  attestation: {
    assurance: "disabled" | "unverified" | "tpm2" | "vbs";
    policy_id?: string;
    policy_revision?: number;
    verdict_id?: string;
    verified_at?: number;
    expires_at?: number;
  };
  first_collected_at: string;
  last_collected_at: string;
  retained_until: string;
};

export type HardwareInventoryItem = {
  category: string;
  instance: string;
  name: string;
  value: string;
  identifier: boolean;
  source: string;
};

export type HardwareInventory = HardwareInventorySummary & {
  items: HardwareInventoryItem[];
};

export type SecurityEvent = {
  id: string;
  type: string;
  severity: "info" | "warning" | "critical";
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
  loaderVersion?: string;
  sessionHash?: string;
  licenseHash?: string;
  applicationId?: string;
  userId?: string;
  created_at: string;
  metadata?: Record<string, string | number | boolean | null>;
};

export type SecurityResponse = {
  success: boolean;
  summary: {
    window_minutes: number;
    total: number;
    critical: number;
    warning: number;
    by_code: Record<string, number>;
  };
  events: SecurityEvent[];
};

export type SessionsResponse = {
  success: boolean;
  sessions: V2Session[];
};

export type DeviceBindingsResponse = {
  success: boolean;
  bindings: DeviceBinding[];
};

export type HardwareInventoriesResponse = {
  success: boolean;
  inventories: HardwareInventorySummary[];
};

export type HardwareInventoryResponse = {
  success: boolean;
  inventory: HardwareInventory;
};

export type SoftwareCategory = "antivirus" | "vpn" | "anti_cheat";

export type InstalledSoftware = {
  instance: string;
  name: string;
  version: string | null;
  publisher: string | null;
  scope: string;
  categories: SoftwareCategory[];
  matched_products: string[];
};

export type InstalledSoftwareResponse = {
  success: boolean;
  user_id: string;
  lookup_type: "license_code" | "license_id" | "user_id";
  license_id: string | null;
  inventory_digest: string;
  collection_profile: string;
  last_collected_at: string;
  retained_until: string;
  discovered_count: number | null;
  reported_count: number;
  truncated: boolean;
  software: InstalledSoftware[];
};

export type MaintenanceResponse = {
  success: boolean;
  commands: MaintenanceCommand[];
};

export type MaintenanceCommandResponse = {
  success: boolean;
  command: MaintenanceCommand;
};

export type MaintenanceCommand = {
  command_id: string;
  application_id: string;
  user_id: string;
  title: string;
  message: string;
  countdown_seconds: number;
  created_at: string;
  expires_at: string;
  state: "pending" | "delivered" | "accepted" | "declined" | "scheduled" | "failed" | "cancelled" | "expired";
  claimed_device_key_id?: string;
  delivered_at?: string;
  decided_at?: string;
  result_at?: string;
};

export type LoaderStatus = {
  success: boolean;
  status: "online" | "update";
  title: string;
  message: string;
  revision: string;
  updated_at: string;
};

export type ApprovalCredentials = {
  approver_username: string;
  approver_password: string;
};

export type OverviewResponse = {
  success: boolean;
  counts: {
    sessions: number;
    online_sessions: number;
    device_bindings: number;
    inventories: number;
    maintenance_commands: number;
  };
  loader: LoaderStatus;
  security: SecurityResponse;
  recent_sessions: V2Session[];
  recent_commands: MaintenanceCommand[];
};
