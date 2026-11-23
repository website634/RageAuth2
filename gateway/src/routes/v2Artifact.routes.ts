import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { ArtifactFileService } from "../services/artifactFile.service.js";
import type { ArtifactTicketService } from "../services/artifactTicket.service.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";
import {
  sha256Hex,
  timingSafeEqualHex
} from "../utils/crypto.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import {
  artifactChunkSchema,
  artifactTicketSchema
} from "../validators/auth.validators.js";

export function v2ArtifactRoutes(deps: {
  ticketService: ArtifactTicketService;
  sessionService: SessionService;
  rageAuthService: RageAuthService;
  protocolService: V2ProtocolService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
  artifactFileService: ArtifactFileService;
}) {
  const router = Router();

  router.post(
    "/redeem",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: artifactTicketSchema
      }
    ),
    async (req, res, next) => {
      try {
        const input = artifactTicketSchema.parse(req.body);
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (!session || !rawToken) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_session_invalid"
          );
        }
        const record = await deps.ticketService.inspect({
          ticket: input.ticket,
          session,
          ipAddress: getClientIp(req)
        });
        if (!record) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_ticket_invalid"
          );
        }

        if (
          !timingSafeEqualHex(
            session.tokenHash,
            record.sessionHash
          ) ||
          session.rageAuthUserId !== record.rageAuthUserId ||
          session.applicationId !== record.applicationId ||
          !timingSafeEqualHex(
            session.hwidHash,
            record.hwidHash
          ) ||
          !timingSafeEqualHex(
            session.gpuHwidHash,
            record.gpuHwidHash
          ) ||
          !session.deviceKeyId ||
          !timingSafeEqualHex(
            session.deviceKeyId,
            record.deviceKeyId
          ) ||
          session.loaderVersion !== record.loaderVersion
        ) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_session_invalid"
          );
        }

        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        await deps.rageAuthService.assertSessionAllowed(coreToken, {
          applicationId: env.V2_APPLICATION_ID,
          userId: session.rageAuthUserId
        });
        const artifact = deps.artifactFileService.metadata();
        if (
          artifact.id !== record.artifactId ||
          artifact.sha256 !== record.artifactSha256
        ) {
          throw new AppError(
            503,
            "The protected artifact is unavailable.",
            "artifact_unavailable"
          );
        }
        const download = await deps.ticketService.redeemForDownload({
          ticket: input.ticket,
          session,
          ipAddress: getClientIp(req),
          artifactSize: artifact.size,
          chunkSize: artifact.chunkSize
        });
        if (
          !download ||
          download.record.artifactId !== artifact.id ||
          download.record.artifactSha256 !== artifact.sha256 ||
          download.record.artifactSize !== artifact.size ||
          download.record.chunkSize !== artifact.chunkSize
        ) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_ticket_invalid"
          );
        }
        const issuedAt = Math.floor(
          Date.parse(download.record.issuedAt) / 1000
        );
        const expiresAt = Math.floor(
          Date.parse(download.record.expiresAt) / 1000
        );
        const manifest = await deps.protocolService.signArtifactManifest({
          application_id: record.applicationId,
          artifact_id: record.artifactId,
          artifact_sha256: record.artifactSha256,
          artifact_size: artifact.size,
          chunk_size: artifact.chunkSize,
          download_token_hash: sha256Hex(download.downloadToken),
          session_binding: session.sessionBinding,
          issued_at: issuedAt,
          expires_at: expiresAt
        });

        if (!(await deps.sessionService.isSessionSnapshotCurrent(session))) {
          throw new AppError(401, "Invalid or expired artifact authorization.", "session_revoked");
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            authorization_consumed: true,
            artifact_id: record.artifactId,
            artifact_sha256: record.artifactSha256,
            artifact_size: artifact.size,
            chunk_size: artifact.chunkSize,
            download_token: download.downloadToken,
            expires_in: download.expiresIn,
            manifest
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/chunk",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        bodySchema: artifactChunkSchema
      }
    ),
    async (req, res, next) => {
      let chunk: Buffer | null = null;
      try {
        const input = artifactChunkSchema.parse(req.body);
        const session = req.backendSession;
        const rawToken = req.backendSessionToken;
        if (!session || !rawToken) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_session_invalid"
          );
        }
        const ipAddress = getClientIp(req);
        const authorization =
          await deps.ticketService.inspectDownloadChunk({
            downloadToken: input.download_token,
            session,
            ipAddress,
            offset: input.offset
          });
        if (!authorization) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_download_invalid"
          );
        }
        const artifact = deps.artifactFileService.metadata();
        if (
          authorization.artifactSize !== artifact.size ||
          authorization.chunkSize !== artifact.chunkSize ||
          authorization.artifactId !== artifact.id ||
          authorization.artifactSha256 !== artifact.sha256 ||
          input.offset >= artifact.size ||
          input.offset % artifact.chunkSize !== 0
        ) {
          throw new AppError(
            400,
            "Invalid artifact chunk request.",
            "artifact_chunk_invalid"
          );
        }

        // Presence is not proof that the license is still eligible for a download.
        await deps.rageAuthService.assertSessionAllowed(
          deps.sessionService.getRageAuthSessionToken(session),
          { applicationId: env.V2_APPLICATION_ID, userId: session.rageAuthUserId }
        );

        chunk = await deps.artifactFileService.readChunk(input.offset);
        const committed = await deps.ticketService.commitDownloadChunk({
          downloadToken: input.download_token,
          session,
          ipAddress,
          inspectedIpAddress: authorization.ipAddress,
          offset: input.offset
        });
        if (!committed) {
          throw new AppError(
            401,
            "Invalid or expired artifact authorization.",
            "artifact_download_invalid"
          );
        }
        if (!(await deps.sessionService.isSessionSnapshotCurrent(session))) {
          throw new AppError(401, "Invalid or expired artifact authorization.", "session_revoked");
        }
        const final = input.offset + chunk.length === artifact.size;
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            artifact_id: artifact.id,
            artifact_sha256: artifact.sha256,
            offset: input.offset,
            length: chunk.length,
            final,
            chunk_sha256: sha256Hex(chunk),
            data: chunk.toString("base64url")
          }
        });
      } catch (error) {
        next(error);
      } finally {
        chunk?.fill(0);
      }
    }
  );

  return router;
}
