import { components } from "@/lib/api/openapi";
export type License = components["schemas"]["License"] & {
  license_type_id?: string | null;
  license_type_name?: string | null;
  reseller_id?: string | null;
  reseller_name?: string | null;
  note?: string | null;
  is_banned?: boolean;
  is_frozen?: boolean;
  is_lifetime?: boolean | null;
  active_until?: string | null;
  hardware_ids?: string[];
  gpu_hardware_ids?: string[];
};
export type CompactUser = components["schemas"]["CompactUser"];
export type User = components["schemas"]["User"];
