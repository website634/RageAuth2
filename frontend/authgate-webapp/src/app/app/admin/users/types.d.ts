import { components } from "@/lib/api/openapi";
export type User = components["schemas"]["User"];
export type CompactUser = components["schemas"]["CompactUser"];
export type MembershipAdjustment = components["schemas"]["MembershipLicenseAdjustment"] | components["schemas"]["MembershipAdminBulkAdjustment"] | components["schemas"]["MembershipLicenseDeletedAdjustment"] | components["schemas"]["MembershipAdminApiAdjustment"];