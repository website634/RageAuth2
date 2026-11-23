import { Router, type Request } from "express";
import { env, allowedLoaderVersions } from "../config/env.js";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { adminAuthentication } from "../middleware/adminAuth.js";
import { requireAdminDualControl } from "../middleware/adminDualControl.js";
import type { DeviceBindingService } from "../services/deviceBinding.service.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { HardwareInventoryService } from "../services/hardwareInventory.service.js";
import type { MaintenanceRestartService } from "../services/maintenanceRestart.service.js";
import { publicLoaderStatus } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import type { StoredSession } from "../types/session.js";
import {
  deviceBindingUserIdSchema,
  loaderStatusUpdateSchema,
  maintenanceRestartCommandIdSchema,
  maintenanceRestartCreateSchema
} from "../validators/auth.validators.js";

export function adminRoutes(deps: {
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
  sessionService: SessionService;
  deviceBindingService: DeviceBindingService | null;
  hardwareInventoryService: HardwareInventoryService | null;
  maintenanceRestartService: MaintenanceRestartService | null;
  rageAuthService: RageAuthService;
}) {
  const router = Router();

  router.use(adminAuthentication(deps.sessionService, deps.securityEventService));
  router.get("/v2/public-configuration", (_req, res) => {
    if (!env.V2_ENABLED) {
      res.status(404).json({ success: false, message: "Not found." });
      return;
    }
    const publicKey = env.V2_SIGNING_PROVIDER === "remote"
      ? env.V2_SIGNING_PUBLIC_KEY_B64URL
      : createPublicKey(createPrivateKey({ key: Buffer.from(env.V2_SIGNING_PRIVATE_KEY_B64, "base64"), format: "der", type: "pkcs8" })).export({ format: "jwk" }).x;
    res.setHeader("Cache-Control", "no-store");
    res.json({ success: true, application_id: env.V2_APPLICATION_ID,
      signing_key_id: env.V2_SIGNING_KEY_ID, server_public_key: publicKey,
      allowed_loader_versions: [...allowedLoaderVersions] });
  });
  const destructiveApproval = requireAdminDualControl(
    deps.sessionService,
    deps.securityEventService
  );
  const sensitiveReadApproval = requireAdminDualControl(
    deps.sessionService,
    deps.securityEventService,
    "hardware_inventory_read"
  );
  const maintenanceRestartApproval = requireAdminDualControl(
    deps.sessionService,
    deps.securityEventService,
    "maintenance_restart_command"
  );

  router.get("/loader-status", async (_req, res, next) => {
    try {
      const status = await deps.loaderStatusService.getStatus();
      res.json({
        success: true,
        ...publicLoaderStatus(status)
      });
    } catch (error) {
      next(error);
    }
  });

  router.put("/loader-status", destructiveApproval, async (req, res, next) => {
    try {
      const input = loaderStatusUpdateSchema.parse(req.body);
      const status = await deps.loaderStatusService.setStatus(input);
      deps.securityEventService.recordFromRequest(req, {
        type: "admin_action",
        severity: input.status === "update" ? "warning" : "info",
        code: "loader_status_updated",
        message: "An administrator changed the signed loader status.",
        statusCode: 200,
        metadata: {
          loader_status: status.status,
          revision: status.revision
        }
      });
      res.json({
        success: true,
        ...publicLoaderStatus(status)
      });
    } catch (error) {
      next(error);
    }
  });

  router.post(
    "/v2/maintenance-restarts",
    maintenanceRestartApproval,
    async (req, res, next) => {
      try {
        if (!deps.maintenanceRestartService || !env.V2_ENABLED) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "v2_not_enabled"
          });
          return;
        }
        const input = maintenanceRestartCreateSchema.parse(req.body);
        const command = await deps.maintenanceRestartService.create({
          applicationId: env.V2_APPLICATION_ID,
          rageAuthUserId: input.user_id,
          title: input.title,
          message: input.message,
          countdownSeconds: input.countdown_seconds,
          expiresInSeconds: input.expires_in_seconds
        });
        if (!command) {
          res.status(409).json({
            success: false,
            error:
              "That user already has an active maintenance restart command.",
            code: "maintenance_restart_already_pending"
          });
          return;
        }
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity: "warning",
          code: "maintenance_restart_created",
          message:
            "An independently approved administrator created a user-confirmed maintenance restart command.",
          userId: input.user_id,
          statusCode: 201,
          metadata: {
            command_id_hash: command.command_id.slice(0, 12),
            countdown_seconds: command.countdown_seconds,
            expires_at: command.expires_at
          }
        });
        res.setHeader("Cache-Control", "no-store");
        res.status(201).json({
          success: true,
          command
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    "/v2/maintenance-restarts/:commandId",
    async (req, res, next) => {
      try {
        if (!deps.maintenanceRestartService || !env.V2_ENABLED) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "v2_not_enabled"
          });
          return;
        }
        const commandId = maintenanceRestartCommandIdSchema.parse(
          req.params.commandId
        );
        const command = await deps.maintenanceRestartService.get(commandId);
        if (!command) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "maintenance_restart_not_found"
          });
          return;
        }
        res.setHeader("Cache-Control", "no-store");
        res.json({
          success: true,
          command
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.delete(
    "/v2/maintenance-restarts/:commandId",
    maintenanceRestartApproval,
    async (req, res, next) => {
      try {
        if (!deps.maintenanceRestartService || !env.V2_ENABLED) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "v2_not_enabled"
          });
          return;
        }
        const commandId = maintenanceRestartCommandIdSchema.parse(
          req.params.commandId
        );
        const command =
          await deps.maintenanceRestartService.cancel(commandId);
        if (!command) {
          res.status(409).json({
            success: false,
            error:
              "The maintenance restart command cannot be cancelled.",
            code: "maintenance_restart_not_cancellable"
          });
          return;
        }
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity: "warning",
          code: "maintenance_restart_cancelled",
          message:
            "An independently approved administrator cancelled a maintenance restart command.",
          userId: command.user_id,
          statusCode: 200,
          metadata: {
            command_id_hash: command.command_id.slice(0, 12)
          }
        });
        res.setHeader("Cache-Control", "no-store");
        res.json({
          success: true,
          command
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get("/security-events", async (req, res, next) => {
    try {
      const limit = Number(req.query.limit ?? 50);
      const minutes = Number(req.query.minutes ?? 60);
      const [events, summary] = await Promise.all([
        deps.securityEventService.list(Number.isFinite(limit) ? limit : 50),
        deps.securityEventService.summary(Number.isFinite(minutes) ? minutes : 60)
      ]);
      res.json({
        success: true,
        summary,
        events
      });
    } catch (error) {
      next(error);
    }
  });

  router.get("/v2/sessions", async (req, res, next) => {
    try {
      if (!env.V2_ENABLED) {
        res.status(404).json({
          success: false,
          error: "Not found.",
          code: "v2_not_enabled"
        });
        return;
      }
      const sessions = await deps.sessionService.listAdminSessions({
        applicationId: env.V2_APPLICATION_ID,
        limit: adminListLimit(req.query.limit)
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({ success: true, sessions });
    } catch (error) {
      next(error);
    }
  });

  router.delete(
    "/v2/sessions/:sessionId",
    destructiveApproval,
    async (req, res, next) => {
      try {
        const sessionId = req.params.sessionId;
        if (
          !env.V2_ENABLED ||
          typeof sessionId !== "string" ||
          !/^[0-9a-f]{64}$/.test(sessionId)
        ) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "v2_session_not_found"
          });
          return;
        }
        const session = await deps.sessionService.revokeByHashForAdmin({
          applicationId: env.V2_APPLICATION_ID,
          tokenHash: sessionId
        });
        if (!session) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "v2_session_not_found"
          });
          return;
        }
        await markResetSessionsOffline(
          deps,
          req,
          session.rageAuthUserId,
          [session]
        );
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity: "warning",
          code: "v2_session_revoked",
          message: "An administrator revoked a V2 loader session.",
          userId: session.rageAuthUserId,
          statusCode: 200,
          metadata: {
            session_hash: session.tokenHash.slice(0, 16)
          }
        });
        res.setHeader("Cache-Control", "no-store");
        res.json({ success: true, revoked: true });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get("/v2/device-bindings", async (req, res, next) => {
    try {
      if (!deps.deviceBindingService || !env.V2_ENABLED) {
        res.status(404).json({
          success: false,
          error: "Not found.",
          code: "v2_not_enabled"
        });
        return;
      }
      const bindings = await deps.deviceBindingService.listBindings({
        applicationId: env.V2_APPLICATION_ID,
        limit: adminListLimit(req.query.limit)
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({ success: true, bindings });
    } catch (error) {
      next(error);
    }
  });

  router.get("/v2/hardware-inventory", async (req, res, next) => {
    try {
      if (
        !deps.hardwareInventoryService ||
        !env.V2_ENABLED ||
        !deps.hardwareInventoryService.enabled
      ) {
        res.status(404).json({
          success: false,
          error: "Not found.",
          code: "hardware_inventory_not_enabled"
        });
        return;
      }
      const inventories = await deps.hardwareInventoryService.listSummaries({
        applicationId: env.V2_APPLICATION_ID,
        limit: adminListLimit(req.query.limit)
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({ success: true, inventories });
    } catch (error) {
      next(error);
    }
  });

  router.get("/v2/maintenance-restarts", async (req, res, next) => {
    try {
      if (!deps.maintenanceRestartService || !env.V2_ENABLED) {
        res.status(404).json({
          success: false,
          error: "Not found.",
          code: "v2_not_enabled"
        });
        return;
      }
      const commands = await deps.maintenanceRestartService.list({
        applicationId: env.V2_APPLICATION_ID,
        limit: adminListLimit(req.query.limit)
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({ success: true, commands });
    } catch (error) {
      next(error);
    }
  });

  router.get(
    "/v2/hardware-inventory/:userId",
    sensitiveReadApproval,
    async (req, res, next) => {
      try {
        if (
          !deps.hardwareInventoryService ||
          !env.V2_ENABLED ||
          !deps.hardwareInventoryService.enabled
        ) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "hardware_inventory_not_enabled"
          });
          return;
        }
        const userId = deviceBindingUserIdSchema.parse(req.params.userId);
        const inventory = await deps.hardwareInventoryService.get(
          env.V2_APPLICATION_ID,
          userId
        );
        if (!inventory) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "hardware_inventory_not_found"
          });
          return;
        }
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity: "warning",
          code: "v2_hardware_inventory_viewed",
          message:
            "An independently approved administrator viewed raw device inventory.",
          userId,
          statusCode: 200,
          metadata: {
            inventory_digest: inventory.inventory_digest.slice(0, 16),
            item_count: inventory.item_count,
            consent_version: inventory.consent_version
          }
        });
        res.setHeader("Cache-Control", "no-store");
        res.json({
          success: true,
          inventory
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.delete(
    "/v2/hardware-inventory/:userId",
    destructiveApproval,
    async (req, res, next) => {
      try {
        if (
          !deps.hardwareInventoryService ||
          !env.V2_ENABLED ||
          !deps.hardwareInventoryService.enabled
        ) {
          res.status(404).json({
            success: false,
            error: "Not found.",
            code: "hardware_inventory_not_enabled"
          });
          return;
        }
        const userId = deviceBindingUserIdSchema.parse(req.params.userId);
        const removed = await deps.hardwareInventoryService.remove(
          env.V2_APPLICATION_ID,
          userId
        );
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity: "warning",
          code: "v2_hardware_inventory_deleted",
          message:
            "An administrator deleted retained raw device inventory.",
          userId,
          statusCode: 200,
          metadata: { removed }
        });
        res.setHeader("Cache-Control", "no-store");
        res.json({ success: true, removed });
      } catch (error) {
        next(error);
      }
    }
  );

  router.delete(
    "/v2/device-bindings/:userId",
    destructiveApproval,
    async (req, res, next) => {
    let revokedSessions: StoredSession[] = [];
    try {
      if (!deps.deviceBindingService || !env.V2_ENABLED) {
        res.status(404).json({
          success: false,
          error: "Not found.",
          code: "v2_not_enabled"
        });
        return;
      }
      const userId = deviceBindingUserIdSchema.parse(req.params.userId);
      const reset = await deps.deviceBindingService.withUserLock(
        env.V2_APPLICATION_ID,
        userId,
        async (assertLock) => {
          await assertLock();
          revokedSessions =
            await deps.sessionService.revokeUserSessions({
              applicationId: env.V2_APPLICATION_ID,
              rageAuthUserId: userId
            });
          await assertLock();
          const removed = await deps.deviceBindingService?.resetBinding(
            env.V2_APPLICATION_ID,
            userId
          );
          const inventoryRemoved =
            await deps.hardwareInventoryService?.remove(
              env.V2_APPLICATION_ID,
              userId
            );
          return {
            removed: removed === true,
            inventoryRemoved: inventoryRemoved === true,
            revokedSessions
          };
        }
      );
      const {
        removed,
        inventoryRemoved,
        revokedSessions: resetRevokedSessions
      } = reset;
      await markResetSessionsOffline(
        deps,
        req,
        userId,
        resetRevokedSessions
      );
      revokedSessions = [];
      deps.securityEventService.recordFromRequest(req, {
        type: "admin_action",
        severity: "warning",
        code: "v2_device_binding_reset",
        message: "An administrator reset a v2 device-key binding.",
        userId,
        statusCode: 200,
        metadata: {
          removed,
          hardware_inventory_removed: inventoryRemoved,
          revoked_sessions: resetRevokedSessions.length
        }
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({
        success: true,
        removed,
        hardware_inventory_removed: inventoryRemoved,
        revoked_sessions: resetRevokedSessions.length
      });
    } catch (error) {
      await markResetSessionsOffline(
        deps,
        req,
        req.params.userId ?? "unknown",
        revokedSessions
      );
      next(error);
    }
    }
  );

  return router;
}

async function markResetSessionsOffline(
  deps: {
    rageAuthService: RageAuthService;
    securityEventService: SecurityEventService;
    sessionService: SessionService;
  },
  req: Request,
  userId: string,
  sessions: StoredSession[]
): Promise<void> {
  await Promise.all(
    sessions.map(async (session) => {
      try {
        const coreToken =
          deps.sessionService.getRageAuthSessionToken(session);
        await deps.rageAuthService.markOffline(coreToken);
      } catch {
        deps.securityEventService.recordFromRequest(req, {
          type: "application_error",
          severity: "warning",
          code: "device_reset_core_cleanup_failed",
          message:
            "A revoked gateway session could not be marked offline during device reset.",
          userId,
          metadata: {
            revoked_session_hash: session.tokenHash.slice(0, 16)
          }
        });
      }
    })
  );
}

function adminListLimit(value: unknown): number {
  const parsed = typeof value === "string" ? Number(value) : 100;
  return Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 500
    ? parsed
    : 100;
}
