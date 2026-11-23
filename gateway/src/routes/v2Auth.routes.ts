import { Router } from "express";
import { env, allowedLoaderVersions } from "../config/env.js";
import {
  enforceLoginHwidRateLimit,
  loginChallengeRateLimit,
  loginIpRateLimit
} from "../middleware/rateLimit.js";
import { authSession } from "../middleware/authSession.js";
import type {
  DeviceBindingService,
  LoginChallengeRecord
} from "../services/deviceBinding.service.js";
import type {
  DeviceAttestationResult,
  DeviceAttestationService
} from "../services/deviceAttestation.service.js";
import type { HardwareInventoryService } from "../services/hardwareInventory.service.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type {
  RotationLease,
  SessionService
} from "../services/session.service.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";
import { assertAuthenticationDependenciesAvailable } from "../services/authenticationDependencies.service.js";
import type { StoredSession } from "../types/session.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { randomToken, sha256Hex } from "../utils/crypto.js";
import {
  deviceKeyAnchorDigest,
  deriveCpuSmbiosCoreHardwareId,
  deriveDeviceFingerprint
} from "../utils/deviceFingerprint.js";
import {
  v2ChallengeSchema,
  v2LoginSchema,
  v2PreAuthLoginSchema,
  v2RotateSchema,
  type V2ChallengeInput,
  type V2LoginInput,
  type V2RotateInput
} from "../validators/auth.validators.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import {
  decryptPreAuthJson,
  encryptPreAuthJson
} from "../utils/preAuthEnvelope.js";

const FIRMWARE_ANCHORS = new Set([
  "smbios_system_uuid",
  "baseboard_serial",
  "system_serial"
]);
const PHYSICAL_GPU_ANCHORS = new Set([
  "gpu_vendor_uuid",
  "gpu_container_id",
  "gpu_instance",
  "gpu_hardware"
]);

type V2AuthRouteDependencies = {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
  protocolService: V2ProtocolService;
  deviceBindingService: DeviceBindingService;
  deviceAttestationService: DeviceAttestationService;
  hardwareInventoryService: HardwareInventoryService;
};

export function v2AuthRoutes(deps: V2AuthRouteDependencies) {
  const router = Router();

  router.post(
    "/challenge",
    loginChallengeRateLimit(deps.sessionService, deps.securityEventService),
    async (req, res, next) => {
      try {
        const input = v2ChallengeSchema.parse(req.body);
        assertBootstrapContext(input);
        await assertAuthenticationDependenciesAvailable(
          deps.rageAuthService,
          deps.securityEventService
        );
        if (!deps.deviceBindingService.validatePublicIdentity(input.device_key)) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "device_key_invalid"
          );
        }
        if (!deps.protocolService.isValidClientPublicKey(input.client_public_key)) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "client_key_invalid"
          );
        }

        const loaderStatus = await deps.loaderStatusService.getStatus();
        if (isLoaderInUpdateMode(loaderStatus)) {
          res.status(423).json(loaderUpdatePayload(loaderStatus));
          return;
        }

        const issuedAt = Math.floor(Date.now() / 1000);
        const expiresAt = issuedAt + env.V2_LOGIN_CHALLENGE_TTL_SECONDS;
        const challengeId = randomToken(24);
        const preAuth = deps.protocolService.derivePreAuthMaterial({
          clientPublicKey: input.client_public_key,
          clientNonce: input.client_nonce,
          applicationId: input.application_id,
          challengeId,
          deviceKeyId: input.device_key.key_id,
          loaderVersion: input.loader_version
        });
        let challenge = "";
        try {
          challenge = await deps.protocolService.signLoginChallenge({
            challenge_id: challengeId,
            application_id: input.application_id,
            client_nonce: input.client_nonce,
            client_public_key: input.client_public_key,
            preauth_server_public_key: preAuth.serverPublicKey,
            device_key_id: input.device_key.key_id,
            loader_version: input.loader_version,
            issued_at: issuedAt,
            expires_at: expiresAt
          });
          await deps.deviceBindingService.storeChallenge(challenge, {
            challengeId,
            applicationId: input.application_id,
            loaderVersion: input.loader_version,
            clientNonce: input.client_nonce,
            clientPublicKey: input.client_public_key,
            preAuthServerPublicKey: preAuth.serverPublicKey,
            preAuthKey: preAuth.encryptionKey,
            deviceKey: input.device_key,
            issuedAt,
            expiresAt
          });
        } finally {
          preAuth.encryptionKey.fill(0);
        }

        res.setHeader("Cache-Control", "no-store");
        res.json({
          success: true,
          challenge,
          expires_at: expiresAt
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/login",
    loginIpRateLimit(deps.sessionService, deps.securityEventService),
    async (req, res, next) => {
      let coreToken: string | null = null;
      let gatewayToken: string | null = null;
      let preAuthKey: Buffer | null = null;
      let sessionProofKey: Buffer | null = null;
      let deviceAttestation: DeviceAttestationResult = {
        assurance: "disabled",
        evidencePresent: false
      };
      try {
        const wireInput = v2PreAuthLoginSchema.parse(req.body);
        await assertAuthenticationDependenciesAvailable(
          deps.rageAuthService,
          deps.securityEventService
        );
        const challenge = await deps.deviceBindingService.consumeChallenge(
          wireInput.challenge
        );
        if (!challenge) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "login_challenge_invalid"
          );
        }
        preAuthKey = challenge.preAuthKey;
        const decrypted = decryptPreAuthJson({
          envelope: wireInput.envelope,
          key: preAuthKey,
          challenge: wireInput.challenge,
          challengeId: challenge.challengeId,
          direction: "request"
        });
        const input = v2LoginSchema.parse(decrypted);
        req.body = input;
        assertClientContext(input);
        if (
          input.hardware_inventory &&
          !deps.hardwareInventoryService.enabled
        ) {
          throw new AppError(
            400,
            "Detailed hardware inventory is not enabled.",
            "hardware_inventory_disabled"
          );
        }
        if (
          input.challenge !== wireInput.challenge ||
          !challengeMatchesInput(challenge, input)
        ) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "login_challenge_invalid"
          );
        }
        if (
          !deps.deviceBindingService.verifyChallengeProof({
            challenge: input.challenge,
            identity: {
              algorithm: input.device_key.algorithm,
              key_id: input.device_key.key_id,
              storage: input.device_key.storage,
              x: input.device_key.x,
              y: input.device_key.y
            },
            signature: input.device_key.signature
          })
        ) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "device_proof_invalid"
          );
        }
        await enforceLoginHwidRateLimit({
          sessionService: deps.sessionService,
          securityEvents: deps.securityEventService,
          req,
          res,
          hardwareId: input.hardware_id,
          gpuHardwareId: input.gpu_hardware_id,
          loaderVersion: input.loader_version,
          licenseCode: input.license
        });

        const loaderStatus = await deps.loaderStatusService.getStatus();
        if (isLoaderInUpdateMode(loaderStatus)) {
          res.status(423).json(loaderUpdatePayload(loaderStatus));
          return;
        }

        deviceAttestation = await deps.deviceAttestationService.verify({
          applicationId: input.application_id,
          challengeId: challenge.challengeId,
          loaderVersion: input.loader_version,
          deviceKey: {
            algorithm: input.device_key.algorithm,
            key_id: input.device_key.key_id,
            storage: input.device_key.storage,
            x: input.device_key.x,
            y: input.device_key.y
          },
          evidence: input.device_attestation
        });
        deps.securityEventService.recordFromRequest(req, {
          type: "device_attestation",
          severity:
            deviceAttestation.assurance === "unverified"
              ? "warning"
              : "info",
          code:
            deviceAttestation.assurance === "unverified"
              ? "device_attestation_not_present"
              : `device_attestation_${deviceAttestation.assurance}`,
          message:
            deviceAttestation.assurance === "unverified"
              ? "Device attestation was not supplied in optional mode."
              : "Device trust policy was evaluated before license authentication.",
          applicationId: input.application_id,
          licenseCode: input.license,
          hardwareId: input.hardware_id,
          gpuHardwareId: input.gpu_hardware_id,
          loaderVersion: input.loader_version,
          metadata: {
            assurance: deviceAttestation.assurance,
            evidence_present: deviceAttestation.evidencePresent,
            device_key_storage_claim: input.device_key.storage
          }
        });

        const candidateCoreHardwareId =
          deriveCpuSmbiosCoreHardwareId(input.components) ?? input.hardware_id;
        const machineContinuity =
          await deps.deviceBindingService.resolveCoreHardwareIdentity({
            applicationId: input.application_id,
            licenseCode: input.license,
            deviceKeyId: input.device_key.key_id,
            candidateCoreHardwareId,
            gpuHardwareId: input.gpu_hardware_id,
            components: input.components
          });
        if (machineContinuity.status === "rejected") {
          const blockedBeforeCoreAuthentication =
            machineContinuity.reason === "device_key_mismatch";
          deps.securityEventService.recordFromRequest(req, {
            type: "device_attestation",
            severity: "warning",
            code: blockedBeforeCoreAuthentication
              ? "v2_device_key_preflight_rejected"
              : "v2_machine_continuity_rejected",
            message:
              blockedBeforeCoreAuthentication
                ? "A license login used a different protected device key and was blocked before core authentication."
                : "A changed machine identity was not accepted for automatic continuity; normal core authentication remains authoritative.",
            applicationId: input.application_id,
            licenseCode: input.license,
            hardwareId: input.hardware_id,
            gpuHardwareId: input.gpu_hardware_id,
            loaderVersion: input.loader_version,
            metadata: {
              reason: machineContinuity.reason,
              blocked_before_core_authentication:
                blockedBeforeCoreAuthentication,
              device_key_fingerprint: deviceKeyEventFingerprint(
                input.device_key.key_id
              ),
              matched_anchor_kinds:
                machineContinuity.matchedAnchorKinds.join(",") || "none",
              changed_anchor_kinds:
                machineContinuity.changedAnchorKinds.join(",") || "none",
              observed_unique_anchor_kinds:
                machineContinuity.uniqueMatchedAnchorKinds?.join(",") ||
                "none",
              observed_gpu_hardware_id_unique:
                machineContinuity.gpuHardwareIdUnique ?? false,
              observed_binding_population:
                machineContinuity.observedBindingPopulation ?? 0
            }
          });
          if (blockedBeforeCoreAuthentication) {
            throw new AppError(
              403,
              "Invalid license or session.",
              "device_key_mismatch"
            );
          }
        }
        requireAuthorizedDeviceBinding(machineContinuity.status);
        const coreHardwareId = machineContinuity.status === "matched"
          ? machineContinuity.coreHardwareId
          : candidateCoreHardwareId;
        const continuityAdapted =
          machineContinuity.status === "matched" &&
          coreHardwareId !== candidateCoreHardwareId;

        const coreSession = await deps.rageAuthService.loginWithLicense({
          license: input.license,
          hardwareId: input.hardware_id,
          canonicalHardwareId: coreHardwareId,
          gpuHardwareId: input.gpu_hardware_id,
          legacyHardwareId: input.legacy_hardware_id,
          legacyGpuHardwareId: input.legacy_gpu_hardware_id,
          expectedApplicationId: env.V2_APPLICATION_ID
        });
        coreToken = coreSession.sessionToken;
        const derived = deps.protocolService.deriveSessionMaterial({
          clientPublicKey: input.client_public_key,
          clientNonce: input.client_nonce,
          applicationId: input.application_id,
          deviceSnapshotDigest: input.device_snapshot_digest
        });
        sessionProofKey = derived.proofKey;
        const enrollment = await deps.deviceBindingService.withUserLock(
          input.application_id,
          coreSession.userId,
          async () => {
            const deviceBinding = await deps.deviceBindingService.bindOrVerify({
              applicationId: input.application_id,
              rageAuthUserId: coreSession.userId,
              identity: input.device_key
            });
            requireAuthorizedDeviceBinding(deviceBinding);
            await deps.deviceBindingService.rememberMachineIdentity({
              applicationId: input.application_id,
              rageAuthUserId: coreSession.userId,
              licenseCode: input.license,
              deviceKeyId: input.device_key.key_id,
              coreHardwareId,
              gpuHardwareId: input.gpu_hardware_id,
              components: input.components,
              augmentEnrollmentAnchors: deviceBinding === "verified"
            });
            const gatewaySession =
              await deps.sessionService.createSession({
                rageAuthUserId: coreSession.userId,
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                rageAuthSessionToken: coreSession.sessionToken,
                loaderVersion: input.loader_version,
                ipAddress: getClientIp(req),
                proofKey: derived.proofKey,
                protocolVersion: 2,
                applicationId: input.application_id,
                deviceSnapshotDigest: input.device_snapshot_digest,
                deviceKeyId: input.device_key.key_id,
                deviceAttestationAssurance:
                  deviceAttestation.assurance,
                deviceAttestationPolicyId:
                  deviceAttestation.policyId,
                deviceAttestationPolicyRevision:
                  deviceAttestation.policyRevision,
                deviceAttestationVerdictId:
                  deviceAttestation.verdictId,
                deviceAttestationVerifiedAt:
                  deviceAttestation.verifiedAt
              });
            const hardwareInventory = input.hardware_inventory
              ? await deps.hardwareInventoryService.store({
                  applicationId: input.application_id,
                  rageAuthUserId: coreSession.userId,
                  deviceKeyId: input.device_key.key_id,
                  inventory: input.hardware_inventory,
                  attestation: deviceAttestation
                })
              : null;
            gatewayToken = gatewaySession.rawToken;
            return {
              deviceBinding,
              gatewaySession,
              hardwareInventory
            };
          }
        );
        const {
          deviceBinding,
          gatewaySession,
          hardwareInventory
        } = enrollment;
        await markEvictedSessionsOffline(deps, gatewaySession.evictedSessions);

        if (continuityAdapted && machineContinuity.status === "matched") {
          deps.securityEventService.recordFromRequest(req, {
            type: "login_succeeded",
            severity: "info",
            code: "v2_machine_identity_continuity_applied",
            message:
              "A protected machine identity was retained after a verified component change.",
            applicationId: input.application_id,
            licenseCode: input.license,
            hardwareId: input.hardware_id,
            gpuHardwareId: input.gpu_hardware_id,
            loaderVersion: input.loader_version,
            userId: coreSession.userId,
            statusCode: 200,
            metadata: {
              matched_anchor_kinds:
                machineContinuity.matchedAnchorKinds.join(","),
              changed_anchor_kinds:
                machineContinuity.changedAnchorKinds.join(",") || "none",
              continuity_evidence_mode: machineContinuity.evidenceMode,
              observed_unique_anchor_kinds:
                machineContinuity.uniqueMatchedAnchorKinds.join(",") ||
                "none",
              observed_gpu_hardware_id_unique:
                machineContinuity.gpuHardwareIdUnique,
              observed_binding_population:
                machineContinuity.observedBindingPopulation
            }
          });
        }

        const issuedAt = Math.floor(Date.now() / 1000);
        const grant = await deps.protocolService.signLoginGrant({
          application_id: input.application_id,
          session: gatewaySession.rawToken,
          session_binding: gatewaySession.session.sessionBinding,
          client_nonce: input.client_nonce,
          client_public_key: input.client_public_key,
          server_public_key: derived.serverPublicKey,
          hardware_id: input.hardware_id,
          gpu_hardware_id: input.gpu_hardware_id,
          device_snapshot_digest: input.device_snapshot_digest,
          device_key_id: input.device_key.key_id,
          challenge_id: challenge.challengeId,
          loader_version: input.loader_version,
          issued_at: issuedAt,
          expires_at: Math.floor(gatewaySession.session.expiresAt.getTime() / 1000)
        });

        deps.securityEventService.recordFromRequest(req, {
          type: "login_succeeded",
          severity: "info",
          code: "v2_license_login_succeeded",
          message: "A signed v2 gateway session was issued.",
          licenseCode: input.license,
          hardwareId: input.hardware_id,
          gpuHardwareId: input.gpu_hardware_id,
          loaderVersion: input.loader_version,
          sessionToken: gatewaySession.rawToken,
          userId: coreSession.userId,
          statusCode: 200,
          metadata: {
            protocol_version: 2,
            component_count: input.components.length,
            machine_continuity: continuityAdapted
              ? "adapted"
              : machineContinuity.status,
            device_key_binding: deviceBinding,
            device_key_fingerprint: deviceKeyEventFingerprint(
              input.device_key.key_id
            ),
            device_key_storage_claim: input.device_key.storage,
            device_attestation_assurance: deviceAttestation.assurance,
            device_attestation_evidence:
              deviceAttestation.evidencePresent,
            hardware_inventory_present: hardwareInventory !== null,
            hardware_inventory_item_count:
              hardwareInventory?.item_count ?? 0,
            hardware_inventory_digest:
              hardwareInventory?.inventory_digest.slice(0, 16) ?? "none"
          }
        });

        res.setHeader("Cache-Control", "no-store");
        res.setHeader("x-preauth-payload", "encrypted-v2");
        res.json(encryptPreAuthJson({
          payload: {
            success: true,
            grant,
            membership: {
              is_active: coreSession.membership.isActive,
              is_lifetime: coreSession.membership.isLifetime,
              active_until: coreSession.membership.activeUntil,
              remaining_seconds: coreSession.membership.remainingSeconds
            }
          },
          key: preAuthKey,
          challenge: wireInput.challenge,
          challengeId: challenge.challengeId,
          direction: "response",
          statusCode: res.statusCode
        }));
      } catch (error) {
        if (gatewayToken) {
          await deps.sessionService.revoke(gatewayToken).catch(() => undefined);
        }
        if (coreToken) {
          await deps.rageAuthService.markOffline(coreToken).catch(() => undefined);
        }
        next(error);
      } finally {
        sessionProofKey?.fill(0);
        preAuthKey?.fill(0);
      }
    }
  );

  router.post(
    "/rotate",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        allowRotationRecovery: true,
        bodySchema: v2RotateSchema
      }
    ),
    async (req, res, next) => {
      const oldSession = req.backendSession;
      const oldGatewayToken = req.backendSessionToken;
      let rotatedCoreToken: string | null = null;
      let rotatedGatewayToken: string | null = null;
      let rotationLease: RotationLease | null = null;
      let gatewaySwapCommitted = false;
      try {
        if (
          !oldSession ||
          !oldGatewayToken ||
          oldSession.protocolVersion !== 2 ||
          oldSession.applicationId !== env.V2_APPLICATION_ID ||
          !oldSession.deviceKeyId
        ) {
          throw new AppError(401, "Invalid license or session.", "v2_session_required");
        }
        const deviceKeyId = oldSession.deviceKeyId;
        const input = v2RotateSchema.parse(req.body);
        assertDeviceFingerprint(input);
        assertDeviceKeyAnchor(input.components, deviceKeyId);
        const requestDigest = rotationRequestDigest(input);
        const rotation = await deps.deviceBindingService.withUserLock(
          env.V2_APPLICATION_ID,
          oldSession.rageAuthUserId,
          async (assertLock) => {
            await assertLock();
            const currentSession =
              await deps.sessionService.validateSessionHashDetailed(
                oldSession.tokenHash,
                { allowRotationRecovery: true }
              );
            if (
              !currentSession.session ||
              currentSession.session.protocolVersion !== 2 ||
              currentSession.session.applicationId !== env.V2_APPLICATION_ID ||
              currentSession.session.rageAuthUserId !== oldSession.rageAuthUserId ||
              currentSession.session.deviceKeyId !== deviceKeyId
            ) {
              throw new AppError(
                401,
                "Invalid license or session.",
                "session_revoked"
              );
            }
            const activeSession = currentSession.session;
            const coreBinding = {
              applicationId: env.V2_APPLICATION_ID,
              userId: activeSession.rageAuthUserId
            };
            const bindingMatches =
              await deps.deviceBindingService.verifyExistingBinding({
                applicationId: env.V2_APPLICATION_ID,
                rageAuthUserId: activeSession.rageAuthUserId,
                deviceKeyId
              });
            if (!bindingMatches) {
              throw new AppError(
                401,
                "Invalid license or session.",
                "device_key_binding_missing"
              );
            }

            const recovered =
              await deps.sessionService.getRotationResult({
                oldSession: activeSession,
                rotationId: input.client_nonce,
                requestDigest
              });
            if (recovered) {
              await deps.rageAuthService.assertSessionAllowed(
                deps.sessionService.getRageAuthSessionToken(recovered.newSession),
                coreBinding
              );
              return {
                grant: recovered.grant,
                oldCoreToken: null,
                rotated: null
              };
            }
            if (activeSession.rotationRecoveryOnly === true) {
              throw new AppError(
                401,
                "Invalid license or session.",
                "session_rotation_recovery_invalid"
              );
            }

            const oldCoreToken =
              deps.sessionService.getRageAuthSessionToken(activeSession);
            rotationLease = await deps.sessionService.beginRotation(
              activeSession
            );
            if (!rotationLease) {
              throw new AppError(
                409,
                "Session rotation is already in progress.",
                "session_rotation_replayed"
              );
            }

            const absoluteExpiresAt = deps.sessionService.rotationDeadline(activeSession);
            if (absoluteExpiresAt.getTime() < Date.now() + 2000) {
              throw new AppError(401, "Invalid license or session.", "session_expired");
            }
            rotatedCoreToken =
              await deps.rageAuthService.rotateSession(oldCoreToken, coreBinding);
            let sessionProofKey: Buffer | null = null;
            try {
              await assertLock();
              const derived = deps.protocolService.deriveSessionMaterial({
                clientPublicKey: input.client_public_key,
                clientNonce: input.client_nonce,
                applicationId: env.V2_APPLICATION_ID,
                deviceSnapshotDigest: input.device_snapshot_digest
              });
              sessionProofKey = derived.proofKey;
              const prepared = deps.sessionService.prepareSession({
                rageAuthUserId: activeSession.rageAuthUserId,
                absoluteExpiresAt,
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                rageAuthSessionToken: rotatedCoreToken,
                loaderVersion: input.loader_version,
                ipAddress: getClientIp(req),
                proofKey: derived.proofKey,
                protocolVersion: 2,
                applicationId: env.V2_APPLICATION_ID,
                deviceSnapshotDigest: input.device_snapshot_digest,
                deviceKeyId,
                deviceAttestationAssurance:
                  activeSession.deviceAttestationAssurance,
                deviceAttestationPolicyId:
                  activeSession.deviceAttestationPolicyId,
                deviceAttestationPolicyRevision:
                  activeSession.deviceAttestationPolicyRevision,
                deviceAttestationVerdictId:
                  activeSession.deviceAttestationVerdictId,
                deviceAttestationVerifiedAt:
                  activeSession.deviceAttestationVerifiedAt
              });
              const issuedAt = Math.floor(Date.now() / 1000);
              const grant = await deps.protocolService.signLoginGrant({
                application_id: env.V2_APPLICATION_ID,
                session: prepared.rawToken,
                session_binding: prepared.session.sessionBinding,
                client_nonce: input.client_nonce,
                client_public_key: input.client_public_key,
                server_public_key: derived.serverPublicKey,
                hardware_id: input.hardware_id,
                gpu_hardware_id: input.gpu_hardware_id,
                device_snapshot_digest: input.device_snapshot_digest,
                device_key_id: deviceKeyId,
                challenge_id: "rotation",
                loader_version: input.loader_version,
                issued_at: issuedAt,
                expires_at: Math.floor(
                  prepared.session.expiresAt.getTime() / 1000
                )
              });
              await assertLock();
              const rotated = await deps.sessionService.replaceSession(
                activeSession,
                prepared,
                {
                  rotationId: input.client_nonce,
                  requestDigest,
                  grant
                }
              );
              rotatedGatewayToken = rotated.rawToken;
              gatewaySwapCommitted = true;
              return { grant, oldCoreToken, rotated };
            } catch (error) {
              const rebound = await deps.sessionService
                .rebindCoreSessionToken(activeSession, rotatedCoreToken)
                .catch(() => false);
              if (rebound) {
                rotatedCoreToken = null;
              } else {
                deps.securityEventService.recordFromRequest(req, {
                  type: "application_error",
                  severity: "critical",
                  code: "session_rotation_recovery_failed",
                  message:
                    "The gateway could not recover a core token after a failed session swap.",
                  sessionToken: oldGatewayToken,
                  userId: oldSession.rageAuthUserId,
                  statusCode: 503
                });
              }
              throw error;
            } finally {
              sessionProofKey?.fill(0);
            }
          }
        );

        if (rotation.rotated) {
          await markEvictedSessionsOffline(
            deps,
            rotation.rotated.evictedSessions
          );
        }
        if (rotation.oldCoreToken) {
          try {
            await deps.rageAuthService.markOffline(rotation.oldCoreToken);
          } catch {
            // The replacement core session remains authoritative.
          }
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session: oldSession,
          rawToken: oldGatewayToken,
          body: {
            success: true,
            grant: rotation.grant
          }
        });
      } catch (error) {
        if (rotatedGatewayToken && !gatewaySwapCommitted) {
          await deps.sessionService.revoke(rotatedGatewayToken).catch(() => undefined);
        }
        if (rotatedCoreToken && !gatewaySwapCommitted) {
          await deps.rageAuthService.markOffline(rotatedCoreToken).catch(() => undefined);
        }
        if (rotationLease && oldSession && !gatewaySwapCommitted) {
          await deps.sessionService
            .releaseRotation(oldSession, rotationLease)
            .catch(() => undefined);
        }
        next(error);
      }
    }
  );

  router.post(
    "/session",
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
        if (!session || !rawToken) {
          throw new AppError(
            401,
            "Invalid license or session.",
            "v2_session_required"
          );
        }
        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        const membership = await deps.rageAuthService.getMembershipInfo(coreToken, {
          applicationId: env.V2_APPLICATION_ID,
          userId: session.rageAuthUserId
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
            user_id: session.rageAuthUserId,
            expires_at: session.expiresAt.toISOString(),
            membership: {
              is_active: membership.isActive,
              is_lifetime: membership.isLifetime,
              active_until: membership.activeUntil
                ? new Date(membership.activeUntil).toISOString()
                : null,
              remaining_seconds: membership.remainingSeconds
            }
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    "/logout",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService,
      {
        protocolVersion: 2,
        applicationId: env.V2_APPLICATION_ID,
        allowDuringUpdate: true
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
        const revokedSessions =
          await deps.deviceBindingService.withUserLock(
            env.V2_APPLICATION_ID,
            session.rageAuthUserId,
            async (assertLock) => {
              await assertLock();
              const revoked =
                await deps.sessionService.revokeUserSessions({
                  applicationId: env.V2_APPLICATION_ID,
                  rageAuthUserId: session.rageAuthUserId
                });
              await deps.sessionService.revoke(rawToken);
              if (
                !revoked.some(
                  (candidate) =>
                    candidate.tokenHash === session.tokenHash
                )
              ) {
                revoked.push(session);
              }
              return revoked;
            }
          );
        await markLoggedOutSessionsOffline(
          deps,
          req,
          rawToken,
          session.rageAuthUserId,
          revokedSessions
        );
        deps.securityEventService.recordFromRequest(req, {
          type: "session_revoked",
          severity: "info",
          code: "v2_session_logout",
          message:
            "A v2 logout revoked every gateway session for the licensed identity.",
          sessionToken: rawToken,
          userId: session.rageAuthUserId,
          statusCode: 200,
          metadata: {
            revoked_sessions: revokedSessions.length
          }
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: { success: true }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}

async function markLoggedOutSessionsOffline(
  deps: V2AuthRouteDependencies,
  req: Parameters<SecurityEventService["recordFromRequest"]>[0],
  rawToken: string,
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
          type: "session_rejected",
          severity: "warning",
          code: "core_logout_failed",
          message:
            "A gateway session was revoked after its core logout failed.",
          sessionToken: rawToken,
          userId,
          metadata: {
            revoked_session_hash: session.tokenHash.slice(0, 16)
          }
        });
      }
    })
  );
}

function deviceKeyEventFingerprint(deviceKeyId: string): string {
  return sha256Hex(
    `rageauth-v2/device-key-event/v1\n${deviceKeyId}`
  ).slice(0, 16);
}

async function markEvictedSessionsOffline(
  deps: V2AuthRouteDependencies,
  sessions: StoredSession[]
): Promise<void> {
  await Promise.all(
    sessions.map(async (session) => {
      try {
        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        await deps.rageAuthService.markOffline(coreToken);
      } catch {
        deps.securityEventService.recordOperational({
          type: "application_error",
          severity: "warning",
          code: "evicted_core_session_cleanup_failed",
          message:
            "An evicted core session could not be marked offline after a committed gateway session.",
          path: "v2-session-eviction",
          metadata: {
            protocol_version: 2,
            session_hash: session.tokenHash.slice(0, 16)
          }
        });
      }
    })
  );
}

export function requireAuthorizedDeviceBinding(
  status: "none" | "current" | "matched" | "rejected" | "device_key_recovery" |
    "bound" | "verified" | "mismatch" | "recovered"
): void {
  if (status === "device_key_recovery" || status === "mismatch" || status === "recovered") {
    throw new AppError(403, "Invalid license or session.", "device_key_mismatch");
  }
}

function assertBootstrapContext(input: V2ChallengeInput): void {
  if (input.application_id !== env.V2_APPLICATION_ID) {
    throw new AppError(401, "Invalid license or session.", "application_mismatch");
  }
  if (!allowedLoaderVersions.has(input.loader_version)) {
    throw new AppError(403, "Loader version is not allowed.", "loader_version_not_allowed");
  }
}

function assertClientContext(input: V2LoginInput): void {
  assertBootstrapContext(input);
  assertDeviceFingerprint(input);
  assertDeviceKeyAnchor(input.components, input.device_key.key_id);
}

function assertDeviceKeyAnchor(
  components: V2LoginInput["components"],
  deviceKeyId: string
): void {
  const expected = deviceKeyAnchorDigest(deviceKeyId);
  const anchors = components.filter(
    (component) => component.kind === "device_key_anchor"
  );
  if (
    !expected ||
    anchors.length !== 1 ||
    anchors[0]!.stability !== 100 ||
    anchors[0]!.digest !== expected
  ) {
    throw new AppError(
      401,
      "Invalid license or session.",
      "device_key_anchor_invalid"
    );
  }
}

function assertDeviceFingerprint(
  input: Pick<
    V2LoginInput | V2RotateInput,
    | "components"
    | "hardware_id"
    | "gpu_hardware_id"
    | "device_snapshot_digest"
  >
): void {
  const kinds = new Set(input.components.map((component) => component.kind));
  if (
    env.V2_REQUIRE_FIRMWARE_ANCHOR &&
    !Array.from(FIRMWARE_ANCHORS).some((kind) => kinds.has(kind))
  ) {
    throw new AppError(
      403,
      "A stable firmware device identity is required.",
      "firmware_anchor_required"
    );
  }
  if (!Array.from(PHYSICAL_GPU_ANCHORS).some((kind) => kinds.has(kind))) {
    throw new AppError(
      403,
      "A physical GPU identity is required.",
      "physical_gpu_anchor_required"
    );
  }
  const derived = deriveDeviceFingerprint(input.components);
  if (
    !derived ||
    derived.hardwareId !== input.hardware_id ||
    derived.gpuHardwareId !== input.gpu_hardware_id ||
    derived.snapshotDigest !== input.device_snapshot_digest
  ) {
    throw new AppError(
      401,
      "Invalid license or session.",
      "device_fingerprint_invalid"
    );
  }
}

function rotationRequestDigest(input: V2RotateInput): string {
  const components = input.components
    .map((component) => ({
      kind: component.kind,
      digest: component.digest,
      stability: component.stability
    }))
    .sort((left, right) => (
      left.kind.localeCompare(right.kind) ||
      left.digest.localeCompare(right.digest) ||
      left.stability - right.stability
    ));
  return sha256Hex(JSON.stringify({
    hardware_id: input.hardware_id,
    gpu_hardware_id: input.gpu_hardware_id,
    device_snapshot_digest: input.device_snapshot_digest,
    components,
    loader_version: input.loader_version,
    client_nonce: input.client_nonce,
    client_public_key: input.client_public_key
  }));
}

function challengeMatchesInput(
  challenge: LoginChallengeRecord,
  input: V2LoginInput
): boolean {
  return (
    challenge.applicationId === input.application_id &&
    challenge.loaderVersion === input.loader_version &&
    challenge.clientNonce === input.client_nonce &&
    challenge.clientPublicKey === input.client_public_key &&
    challenge.deviceKey.algorithm === input.device_key.algorithm &&
    challenge.deviceKey.key_id === input.device_key.key_id &&
    challenge.deviceKey.x === input.device_key.x &&
    challenge.deviceKey.y === input.device_key.y &&
    challenge.deviceKey.storage === input.device_key.storage
  );
}
