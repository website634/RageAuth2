export type StoredSession = {
  tokenHash: string;
  sessionBinding: string;
  rageAuthUserId: string;
  hwidHash: string;
  gpuHwidHash: string;
  legacyGpuFingerprint: boolean;
  encryptedRageAuthSessionToken: string;
  encryptedSessionProofKey: string;
  loaderVersion: string;
  ipAddress: string;
  createdAt: Date;
  expiresAt: Date;
  absoluteExpiresAt?: Date;
  revoked: boolean;
  rotationRecoveryOnly?: boolean;
  protocolVersion?: number;
  applicationId?: string;
  deviceSnapshotDigest?: string;
  deviceKeyId?: string;
  deviceAttestationAssurance?:
    | "disabled"
    | "unverified"
    | "tpm2"
    | "vbs";
  deviceAttestationPolicyId?: string;
  deviceAttestationPolicyRevision?: number;
  deviceAttestationVerdictId?: string;
  deviceAttestationVerifiedAt?: number;
};

declare global {
  namespace Express {
    interface Request {
      backendSession?: StoredSession;
      backendSessionToken?: string;
      rawBody?: Buffer;
      bodySha256?: string;
      adminBodySha256?: string;
      adminAuthenticationTimestamp?: string;
      adminAuthenticationNonce?: string;
    }
  }
}
