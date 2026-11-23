export type MaintenanceRestartState =
  | "pending"
  | "delivered"
  | "accepted"
  | "declined"
  | "scheduled"
  | "failed"
  | "cancelled"
  | "expired";

export type MaintenanceRestartCommandRecord = {
  version: 1;
  commandId: string;
  applicationId: string;
  rageAuthUserId: string;
  title: string;
  message: string;
  countdownSeconds: number;
  createdAt: string;
  expiresAt: string;
};

export type MaintenanceRestartCommandView = {
  command_id: string;
  application_id: string;
  user_id: string;
  title: string;
  message: string;
  countdown_seconds: number;
  state: MaintenanceRestartState;
  created_at: string;
  expires_at: string;
  delivered_at?: string;
  decided_at?: string;
  result_at?: string;
};
