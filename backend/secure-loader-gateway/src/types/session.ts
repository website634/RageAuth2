export type StoredSession = {
  tokenHash: string;
  rageAuthUserId: string;
  hwidHash: string;
  gpuHwidHash?: string;
  encryptedRageAuthSessionToken: string;
  encryptedSessionProofKey: string;
  loaderVersion: string;
  ipAddress: string;
  createdAt: Date;
  expiresAt: Date;
  revoked: boolean;
};

declare global {
  namespace Express {
    interface Request {
      backendSession?: StoredSession;
      backendSessionToken?: string;
      rawBody?: Buffer;
    }
  }
}
