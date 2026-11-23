import { Router, type Request, type Response } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { MaintenanceRestartService } from "../services/maintenanceRestart.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { AppError } from "../utils/errors.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import {
  maintenanceRestartDecisionSchema,
  maintenanceRestartResultSchema
} from "../validators/auth.validators.js";

export function v2MaintenanceRoutes(deps: {
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  maintenanceRestartService: MaintenanceRestartService;
  securityEventService: SecurityEventService;
}) {
  const router = Router();

  router.post(
    "/restart/decision",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        allowDuringUpdate: true,
        bodySchema: maintenanceRestartDecisionSchema
      }
    ),
    async (req, res, next) => {
      try {
        const { session, rawToken } = requireSession(req);
        const transition = await deps.maintenanceRestartService.decide({
          session,
          commandId: req.body.command_id,
          decision: req.body.decision
        });
        if (!transition.ok || !transition.state) {
          sendUnavailable(req, res, deps);
          return;
        }
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity:
            transition.state === "accepted" ? "warning" : "info",
          code: `maintenance_restart_${transition.state}`,
          message:
            transition.state === "accepted"
              ? "The user accepted a maintenance restart command."
              : "The user declined a maintenance restart command.",
          userId: session.rageAuthUserId,
          statusCode: 200,
          metadata: {
            command_id_hash: req.body.command_id.slice(0, 12)
          }
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            command_id: req.body.command_id,
            state: transition.state
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/restart/result",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        allowDuringUpdate: true,
        bodySchema: maintenanceRestartResultSchema
      }
    ),
    async (req, res, next) => {
      try {
        const { session, rawToken } = requireSession(req);
        const transition =
          await deps.maintenanceRestartService.reportResult({
            session,
            commandId: req.body.command_id,
            result: req.body.result
          });
        if (!transition.ok || !transition.state) {
          sendUnavailable(req, res, deps);
          return;
        }
        deps.securityEventService.recordFromRequest(req, {
          type: "admin_action",
          severity:
            transition.state === "scheduled" ? "warning" : "critical",
          code: `maintenance_restart_${transition.state}`,
          message:
            transition.state === "scheduled"
              ? "Windows accepted a non-forced maintenance restart schedule."
              : "Windows rejected a maintenance restart schedule.",
          userId: session.rageAuthUserId,
          statusCode: 200,
          metadata: {
            command_id_hash: req.body.command_id.slice(0, 12)
          }
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            command_id: req.body.command_id,
            state: transition.state
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}

function requireSession(req: Request) {
  const session = req.backendSession;
  const rawToken = req.backendSessionToken;
  if (!session || !rawToken) {
    throw new AppError(
      401,
      "Invalid license or session.",
      "v2_session_required"
    );
  }
  return { session, rawToken };
}

function sendUnavailable(
  req: Request,
  res: Response,
  deps: {
    sessionService: SessionService;
    securityEventService: SecurityEventService;
  }
): void {
  const { session, rawToken } = requireSession(req);
  deps.securityEventService.recordFromRequest(req, {
    type: "session_rejected",
    severity: "warning",
    code: "maintenance_restart_unavailable",
    message:
      "A maintenance restart transition was rejected as unavailable.",
    userId: session.rageAuthUserId,
    statusCode: 409,
    metadata: {
      command_id_hash:
        typeof req.body?.command_id === "string"
          ? req.body.command_id.slice(0, 12)
          : "invalid"
    }
  });
  sendEncryptedSessionJson({
    req,
    res,
    sessionService: deps.sessionService,
    session,
    rawToken,
    statusCode: 409,
    body: {
      success: false,
      error: "Maintenance restart command is unavailable.",
      code: "maintenance_restart_unavailable"
    }
  });
}
