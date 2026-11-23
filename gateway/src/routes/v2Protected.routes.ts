import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { ArtifactTicketService } from "../services/artifactTicket.service.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import {
  contextFileDownloadSchema,
  userVariableListSchema,
  userVariableSetSchema
} from "../validators/auth.validators.js";

export function v2ProtectedRoutes(deps: {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
  ticketService: ArtifactTicketService;
  protocolService: V2ProtocolService;
}) {
  const router = Router();
  let contextFileDownloadsInFlight = 0;

  router.post(
    "/context",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID
      }
    ),
    async (req, res, next) => {
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (
          !session ||
          !rawToken ||
          session.protocolVersion !== 2 ||
          session.applicationId !== env.V2_APPLICATION_ID
        ) {
          res.status(401).json({
            success: false,
            error: "Invalid license or session.",
            code: "v2_session_required"
          });
          return;
        }

        const context = await deps.rageAuthService.getClientContext(
          deps.sessionService.getRageAuthSessionToken(session),
          { applicationId: env.V2_APPLICATION_ID, userId: session.rageAuthUserId }
        );
        if (!(await deps.sessionService.isSessionSnapshotCurrent(session))) {
          throw new AppError(401, "Invalid license or session.", "session_revoked");
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            application: {
              id: context.application.id,
              name: context.application.name,
              variables: context.application.variables,
              files: context.application.files.map((file) => ({
                id: file.id,
                name: file.name,
                mime_type: file.mimeType,
                is_encrypted: file.isEncrypted
              }))
            },
            user: {
              id: context.user.id,
              username: context.user.username,
              membership: {
                is_active: context.user.membership.isActive,
                is_lifetime: context.user.membership.isLifetime,
                active_until: context.user.membership.activeUntil,
                remaining_seconds: context.user.membership.remainingSeconds
              }
            },
            server_time: context.serverTime
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/files/download",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: contextFileDownloadSchema
      }
    ),
    async (req, res, next) => {
      let downloaded: Awaited<
        ReturnType<RageAuthService["getContextFile"]>
      > | null = null;
      let concurrencyReserved = false;
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (
          !session ||
          !rawToken ||
          session.protocolVersion !== 2 ||
          session.applicationId !== env.V2_APPLICATION_ID
        ) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "v2_session_required"
          );
        }
        if (
          contextFileDownloadsInFlight >=
          env.V2_CONTEXT_FILE_MAX_CONCURRENT
        ) {
          throw new AppError(
            503,
            "File downloads are temporarily busy.",
            "context_file_busy"
          );
        }
        contextFileDownloadsInFlight += 1;
        concurrencyReserved = true;

        const fileId = req.body.file_id as string;
        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        const binding = { applicationId: env.V2_APPLICATION_ID, userId: session.rageAuthUserId };
        const context = await deps.rageAuthService.getClientContext(coreToken, binding);
        const listedFile = context.application.files.find(
          (file) => file.id === fileId
        );
        if (!listedFile) {
          throw new AppError(
            404,
            "The requested application file does not exist.",
            "context_file_not_found"
          );
        }

        downloaded = await deps.rageAuthService.getContextFile(
          coreToken,
          fileId
        );
        if (
          downloaded.name !== listedFile.name ||
          downloaded.mimeType !== listedFile.mimeType
        ) {
          throw new AppError(
            502,
            "The application file failed integrity validation.",
            "context_file_metadata_mismatch"
          );
        }
        await deps.rageAuthService.assertSessionAllowed(coreToken, binding);

        const issuedAt = Math.floor(Date.now() / 1000);
        const manifest = await deps.protocolService.signContextFileManifest({
          application_id: session.applicationId,
          file_id: downloaded.id,
          file_name: downloaded.name,
          mime_type: downloaded.mimeType,
          file_size: downloaded.sizeBytes,
          file_sha256: downloaded.sha256,
          session_binding: session.sessionBinding,
          issued_at: issuedAt,
          expires_at: issuedAt + 120
        });

        if (!(await deps.sessionService.isSessionSnapshotCurrent(session))) {
          throw new AppError(401, "Invalid license or session.", "session_revoked");
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            file_id: downloaded.id,
            name: downloaded.name,
            mime_type: downloaded.mimeType,
            size_bytes: downloaded.sizeBytes,
            sha256: downloaded.sha256,
            data: downloaded.data.toString("base64url"),
            manifest
          }
        });
        deps.securityEventService.recordFromRequest(req, {
          type: "file_download",
          severity: "info",
          code: "v2_context_file_downloaded",
          message: "An authenticated V2 session downloaded an application file.",
          applicationId: session.applicationId,
          userId: session.rageAuthUserId,
          sessionToken: rawToken,
          metadata: {
            file_id: downloaded.id,
            size_bytes: downloaded.sizeBytes
          }
        });
      } catch (error) {
        next(error);
      } finally {
        downloaded?.data.fill(0);
        if (concurrencyReserved) {
          contextFileDownloadsInFlight -= 1;
        }
      }
    }
  );

  router.post(
    "/action",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID
      }
    ),
    async (req, res, next) => {
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (
          !session ||
          !rawToken ||
          session.protocolVersion !== 2 ||
          session.applicationId !== env.V2_APPLICATION_ID
        ) {
          res.status(401).json({
            success: false,
            error: "Invalid license or session.",
            code: "v2_session_required"
          });
          return;
        }

        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        await deps.rageAuthService.assertSessionAllowed(coreToken, {
          applicationId: env.V2_APPLICATION_ID,
          userId: session.rageAuthUserId
        });
        const issued = await deps.ticketService.issue({
          session,
          ipAddress: getClientIp(req)
        });

        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            artifact_ticket: issued.ticket,
            expires_in: issued.expiresIn,
            artifact_id: issued.record.artifactId,
            artifact_sha256: issued.record.artifactSha256
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/user-variables/list",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: userVariableListSchema
      }
    ),
    async (req, res, next) => {
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (!session || !rawToken || session.protocolVersion !== 2) {
          res.status(401).json({
            success: false,
            error: "Invalid license or session.",
            code: "v2_session_required"
          });
          return;
        }
        const variables = await deps.rageAuthService.listUserVariables(
          deps.sessionService.getRageAuthSessionToken(session)
        );
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: { success: true, variables }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/user-variables/set",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: userVariableSetSchema
      }
    ),
    async (req, res, next) => {
      try {
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (!session || !rawToken || session.protocolVersion !== 2) {
          res.status(401).json({
            success: false,
            error: "Invalid license or session.",
            code: "v2_session_required"
          });
          return;
        }
        const variable = await deps.rageAuthService.setUserVariable(
          deps.sessionService.getRageAuthSessionToken(session),
          req.body.name,
          req.body.value
        );
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: { success: true, variable }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
