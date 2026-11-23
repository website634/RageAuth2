import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { MaintenanceRestartService } from "../services/maintenanceRestart.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";
import { AppError } from "../utils/errors.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { v2PresenceHeartbeatSchema } from "../validators/auth.validators.js";

export function v2PresenceRoutes(deps: {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  maintenanceRestartService: MaintenanceRestartService;
  securityEventService: SecurityEventService;
  protocolService: V2ProtocolService;
}) {
  const router = Router();

  router.post(
    "/heartbeat",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: v2PresenceHeartbeatSchema
      }
    ),
    async (req, res, next) => {
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (!session || !rawToken) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "v2_session_required"
          );
        }
        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        const presence = await deps.rageAuthService.heartbeat(coreToken, session.rageAuthUserId);
        const recorded = await deps.sessionService.recordSuccessfulPresenceCheck(
          session,
          Math.min(300, env.PRESENCE_HEARTBEAT_SECONDS * 3)
        );
        if (!recorded) {
          throw new AppError(401, "Invalid license or session.", "session_revoked");
        }
        let maintenanceRestart: { manifest: string } | null = null;
        if (req.body.maintenance_restart_capability === true) {
          const delivery =
            await deps.maintenanceRestartService.deliverToSession(session);
          if (delivery) {
            const issuedAt = Math.floor(Date.now() / 1_000);
            const commandExpiresAt = Math.floor(
              new Date(delivery.command.expiresAt).getTime() / 1_000
            );
            if (commandExpiresAt > issuedAt) {
              maintenanceRestart = {
                manifest:
                  await deps.protocolService.signMaintenanceRestart({
                    application_id: session.applicationId!,
                    command_id: delivery.command.commandId,
                    user_id: session.rageAuthUserId,
                    session_binding: session.sessionBinding,
                    device_key_id: session.deviceKeyId!,
                    hardware_id: req.body.hardware_id,
                    gpu_hardware_id: req.body.gpu_hardware_id,
                    loader_version: req.body.loader_version,
                    action: "restart",
                    requires_user_confirmation: true,
                    force_apps_closed: false,
                    title: delivery.command.title,
                    message: delivery.command.message,
                    countdown_seconds:
                      delivery.command.countdownSeconds,
                    command_expires_at: commandExpiresAt,
                    issued_at: issuedAt,
                    expires_at: Math.min(issuedAt + 60, commandExpiresAt)
                  })
              };
              if (delivery.firstDelivery) {
                deps.securityEventService.recordFromRequest(req, {
                  type: "admin_action",
                  severity: "warning",
                  code: "maintenance_restart_delivered",
                  message:
                    "A user-confirmed maintenance restart command was delivered.",
                  userId: session.rageAuthUserId,
                  statusCode: 200,
                  metadata: {
                    command_id_hash:
                      delivery.command.commandId.slice(0, 12),
                    device_key_id:
                      session.deviceKeyId!.slice(0, 16)
                  }
                });
              }
            }
          }
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            presence_status: "online",
            server_time: presence.serverTime
              ? new Date(presence.serverTime).toISOString()
              : new Date().toISOString(),
            next_heartbeat_seconds: env.PRESENCE_HEARTBEAT_SECONDS,
            maintenance_restart: maintenanceRestart
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
