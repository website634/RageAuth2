import crypto, { type KeyObject } from "node:crypto";
import {
  env,
  internalServiceTlsMaterial
} from "../config/env.js";
import { encodeBase64UrlBuffer } from "../utils/crypto.js";
import { V2SigningUnavailableError } from "../utils/dependencyErrors.js";
import {
  SecureServiceClient,
  type SecureServiceResponse
} from "./secureServiceClient.js";

const COMPACT_PREFIX = "rageauth-v2";
const BASE64URL_32 = /^[A-Za-z0-9_-]{43}$/;

export type V2LoginGrant = {
  version: 2;
  type: "login_grant";
  key_id: string;
  application_id: string;
  session: string;
  session_binding: string;
  client_nonce: string;
  client_public_key: string;
  server_public_key: string;
  hardware_id: string;
  gpu_hardware_id: string;
  device_snapshot_digest: string;
  device_key_id: string;
  challenge_id: string;
  loader_version: string;
  issued_at: number;
  expires_at: number;
};

export type V2LoginChallenge = {
  version: 2;
  type: "login_challenge";
  key_id: string;
  challenge_id: string;
  application_id: string;
  client_nonce: string;
  client_public_key: string;
  preauth_server_public_key: string;
  device_key_id: string;
  loader_version: string;
  issued_at: number;
  expires_at: number;
};

export type V2ArtifactManifest = {
  version: 2;
  type: "artifact_manifest";
  key_id: string;
  application_id: string;
  artifact_id: string;
  artifact_sha256: string;
  artifact_size: number;
  chunk_size: number;
  download_token_hash: string;
  session_binding: string;
  issued_at: number;
  expires_at: number;
};

export type V2ContextFileManifest = {
  version: 2;
  type: "context_file_manifest";
  key_id: string;
  application_id: string;
  file_id: string;
  file_name: string;
  mime_type: string;
  file_size: number;
  file_sha256: string;
  session_binding: string;
  issued_at: number;
  expires_at: number;
};

export type V2LoaderStatusManifest = {
  version: 2;
  type: "loader_status";
  key_id: string;
  application_id: string;
  status: "online" | "update";
  title: string;
  message: string;
  revision: string;
  updated_at: string;
  issued_at: number;
  expires_at: number;
};

export type V2MaintenanceRestartManifest = {
  version: 2;
  type: "maintenance_restart";
  key_id: string;
  application_id: string;
  command_id: string;
  user_id: string;
  session_binding: string;
  device_key_id: string;
  hardware_id: string;
  gpu_hardware_id: string;
  loader_version: string;
  action: "restart";
  requires_user_confirmation: true;
  force_apps_closed: false;
  title: string;
  message: string;
  countdown_seconds: number;
  command_expires_at: number;
  issued_at: number;
  expires_at: number;
};

export type V2ErrorResponseProof = {
  version: 2;
  type: "error_response";
  key_id: string;
  application_id: string;
  method: string;
  path: string;
  status_code: number;
  request_body_sha256: string;
  request_nonce: string;
  code: string;
  error: string;
  title: string;
  message: string;
  issued_at: number;
  expires_at: number;
};

export class V2ProtocolService {
  private readonly signingKey: KeyObject | null;
  private readonly verificationKey: KeyObject;
  private readonly signingClient: SecureServiceClient | null;
  readonly signingPublicKey: string;

  constructor() {
    if (!env.V2_ENABLED) {
      throw new Error("The v2 protocol service cannot start while V2_ENABLED is false");
    }
    if (env.V2_SIGNING_PROVIDER === "local") {
      let privateDer: Buffer | null = null;
      try {
        privateDer = Buffer.from(env.V2_SIGNING_PRIVATE_KEY_B64, "base64");
        this.signingKey = crypto.createPrivateKey({
          key: privateDer,
          format: "der",
          type: "pkcs8"
        });
        if (this.signingKey.asymmetricKeyType !== "ed25519") {
          throw new Error("The v2 signing key must be Ed25519");
        }
        this.verificationKey = crypto.createPublicKey(this.signingKey);
        const publicJwk = this.verificationKey.export({
          format: "jwk"
        }) as crypto.JsonWebKey;
        if (
          publicJwk.kty !== "OKP" ||
          publicJwk.crv !== "Ed25519" ||
          !publicJwk.x
        ) {
          throw new Error("Unable to export the Ed25519 verification key");
        }
        this.signingPublicKey = publicJwk.x;
        this.signingClient = null;
      } catch (error) {
        if (
          error instanceof Error &&
          (
            error.message === "The v2 signing key must be Ed25519" ||
            error.message === "Unable to export the Ed25519 verification key"
          )
        ) {
          throw error;
        }
        throw new Error(
          "V2_SIGNING_PRIVATE_KEY_B64 is not a valid PKCS#8 private key"
        );
      } finally {
        privateDer?.fill(0);
      }
      return;
    }

    this.signingKey = null;
    try {
      this.verificationKey = crypto.createPublicKey({
        key: {
          kty: "OKP",
          crv: "Ed25519",
          x: env.V2_SIGNING_PUBLIC_KEY_B64URL
        },
        format: "jwk"
      });
      if (this.verificationKey.asymmetricKeyType !== "ed25519") {
        throw new Error();
      }
      this.signingPublicKey = env.V2_SIGNING_PUBLIC_KEY_B64URL;
    } catch {
      throw new Error(
        "V2_SIGNING_PUBLIC_KEY_B64URL is not a valid Ed25519 public key"
      );
    }

    const tls = internalServiceTlsMaterial();
    const sharedKey = Buffer.from(
      env.V2_SIGNING_SERVICE_SHARED_KEY_B64,
      "base64"
    );
    const spkiSha256Pins = [
      env.V2_SIGNING_SERVICE_SPKI_SHA256_B64,
      env.V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64
    ]
      .filter(Boolean)
      .map((pin) => Buffer.from(pin, "base64"));
    try {
      this.signingClient = new SecureServiceClient({
        name: "V2 signing service",
        url: env.V2_SIGNING_SERVICE_URL,
        sharedKey,
        spkiSha256Pins,
        timeoutMs: env.V2_SIGNING_SERVICE_TIMEOUT_MS,
        maxResponseBytes: 16 * 1024,
        clientCertificate: tls.clientCertificate,
        clientPrivateKey: tls.clientPrivateKey,
        certificateAuthority: tls.certificateAuthority,
        requireMutualTls: env.INTERNAL_SERVICE_REQUIRE_MTLS
      });
    } finally {
      sharedKey.fill(0);
      for (const pin of spkiSha256Pins) {
        pin.fill(0);
      }
      tls.clientCertificate?.fill(0);
      tls.clientPrivateKey?.fill(0);
      tls.certificateAuthority?.fill(0);
    }
  }

  isValidClientPublicKey(value: string): boolean {
    if (!BASE64URL_32.test(value)) {
      return false;
    }
    let shared: Buffer | null = null;
    try {
      const clientPublic = crypto.createPublicKey({
        key: {
          kty: "OKP",
          crv: "X25519",
          x: value
        },
        format: "jwk"
      });
      const ephemeral = crypto.generateKeyPairSync("x25519");
      shared = crypto.diffieHellman({
        privateKey: ephemeral.privateKey,
        publicKey: clientPublic
      });
      return !shared.every((byte) => byte === 0);
    } catch {
      return false;
    } finally {
      shared?.fill(0);
    }
  }

  async healthCheck(): Promise<boolean> {
    const issuedAt = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({
      version: 2,
      type: "signing_health",
      key_id: env.V2_SIGNING_KEY_ID,
      nonce: crypto.randomBytes(24).toString("base64url"),
      issued_at: issuedAt,
      expires_at: issuedAt + 30
    }), "utf8");
    const probe = Buffer.from(
      `${COMPACT_PREFIX}\n${env.V2_SIGNING_KEY_ID}\n${payload.toString("base64url")}`,
      "utf8"
    );
    let signature: Buffer | null = null;
    try {
      signature = await this.signInput(probe);
      return crypto.verify(
        null,
        probe,
        this.verificationKey,
        signature
      );
    } catch {
      return false;
    } finally {
      probe.fill(0);
      payload.fill(0);
      signature?.fill(0);
    }
  }

  close(): void {
    this.signingClient?.close();
  }

  deriveSessionMaterial(input: {
    clientPublicKey: string;
    clientNonce: string;
    applicationId: string;
    deviceSnapshotDigest: string;
  }): { serverPublicKey: string; proofKey: Buffer } {
    if (!BASE64URL_32.test(input.clientPublicKey) || !BASE64URL_32.test(input.clientNonce)) {
      throw new Error("Invalid v2 client key material");
    }

    let clientPublic: KeyObject;
    try {
      clientPublic = crypto.createPublicKey({
        key: {
          kty: "OKP",
          crv: "X25519",
          x: input.clientPublicKey
        },
        format: "jwk"
      });
    } catch {
      throw new Error("Invalid X25519 client public key");
    }

    const ephemeral = crypto.generateKeyPairSync("x25519");
    const serverJwk = ephemeral.publicKey.export({ format: "jwk" }) as crypto.JsonWebKey;
    if (!serverJwk.x || !BASE64URL_32.test(serverJwk.x)) {
      throw new Error("Unable to export the X25519 server public key");
    }

    let shared: Buffer | null = null;
    let salt: Buffer | null = null;
    let proofKey: Buffer | null = null;
    let encodedProofKey: Buffer | null = null;
    const context = Buffer.from("rageauth-v2/session-proof/v1", "utf8");
    try {
      shared = crypto.diffieHellman({
        privateKey: ephemeral.privateKey,
        publicKey: clientPublic
      });
      if (shared.every((value) => value === 0)) {
        throw new Error("X25519 produced an invalid shared secret");
      }

      salt = crypto
        .createHash("sha256")
        .update(
          [
            COMPACT_PREFIX,
            input.applicationId,
            input.clientNonce,
            input.deviceSnapshotDigest
          ].join("\n"),
          "utf8"
        )
        .digest();
      proofKey = Buffer.from(
        crypto.hkdfSync(
          "sha256",
          shared,
          salt,
          context,
          48
        )
      );
      encodedProofKey = encodeBase64UrlBuffer(proofKey);
      const result = encodedProofKey;
      encodedProofKey = null;
      return {
        serverPublicKey: serverJwk.x,
        proofKey: result
      };
    } finally {
      shared?.fill(0);
      salt?.fill(0);
      proofKey?.fill(0);
      encodedProofKey?.fill(0);
      context.fill(0);
    }
  }

  derivePreAuthMaterial(input: {
    clientPublicKey: string;
    clientNonce: string;
    applicationId: string;
    challengeId: string;
    deviceKeyId: string;
    loaderVersion: string;
  }): { serverPublicKey: string; encryptionKey: Buffer } {
    if (
      !BASE64URL_32.test(input.clientPublicKey) ||
      !BASE64URL_32.test(input.clientNonce) ||
      !/^[A-Za-z0-9_-]{32}$/.test(input.challengeId) ||
      !/^[0-9a-f]{64}$/.test(input.deviceKeyId)
    ) {
      throw new Error("Invalid v2 pre-authentication key material");
    }

    let clientPublic: KeyObject;
    try {
      clientPublic = crypto.createPublicKey({
        key: {
          kty: "OKP",
          crv: "X25519",
          x: input.clientPublicKey
        },
        format: "jwk"
      });
    } catch {
      throw new Error("Invalid X25519 client public key");
    }

    const ephemeral = crypto.generateKeyPairSync("x25519");
    const serverJwk = ephemeral.publicKey.export({
      format: "jwk"
    }) as crypto.JsonWebKey;
    if (!serverJwk.x || !BASE64URL_32.test(serverJwk.x)) {
      throw new Error("Unable to export the pre-authentication server key");
    }

    let shared: Buffer | null = null;
    let saltMaterial: Buffer | null = null;
    let salt: Buffer | null = null;
    let encryptionKey: Buffer | null = null;
    const context = Buffer.from(
      "rageauth-v2/preauth-envelope/aes-256-gcm/v1",
      "utf8"
    );
    try {
      shared = crypto.diffieHellman({
        privateKey: ephemeral.privateKey,
        publicKey: clientPublic
      });
      if (shared.every((value) => value === 0)) {
        throw new Error("X25519 produced an invalid shared secret");
      }
      saltMaterial = Buffer.from(
        [
          "rageauth-v2/preauth-salt/v1",
          input.applicationId,
          input.challengeId,
          input.clientNonce,
          input.clientPublicKey,
          serverJwk.x,
          input.deviceKeyId,
          input.loaderVersion
        ].join("\n"),
        "utf8"
      );
      salt = crypto.createHash("sha256").update(saltMaterial).digest();
      encryptionKey = Buffer.from(
        crypto.hkdfSync("sha256", shared, salt, context, 32)
      );
      return {
        serverPublicKey: serverJwk.x,
        encryptionKey
      };
    } catch (error) {
      encryptionKey?.fill(0);
      throw error;
    } finally {
      shared?.fill(0);
      saltMaterial?.fill(0);
      salt?.fill(0);
      context.fill(0);
    }
  }

  async signLoginGrant(
    payload: Omit<V2LoginGrant, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "login_grant",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signLoginChallenge(
    payload: Omit<V2LoginChallenge, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "login_challenge",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signArtifactManifest(
    payload: Omit<V2ArtifactManifest, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "artifact_manifest",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signContextFileManifest(
    payload: Omit<V2ContextFileManifest, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "context_file_manifest",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signLoaderStatus(
    payload: Omit<V2LoaderStatusManifest, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "loader_status",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signMaintenanceRestart(
    payload: Omit<
      V2MaintenanceRestartManifest,
      "version" | "type" | "key_id"
    >
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "maintenance_restart",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  async signErrorResponse(
    payload: Omit<V2ErrorResponseProof, "version" | "type" | "key_id">
  ): Promise<string> {
    return this.signCompact({
      version: 2,
      type: "error_response",
      key_id: env.V2_SIGNING_KEY_ID,
      ...payload
    });
  }

  private async signCompact(
    payload:
      | V2LoginGrant
      | V2LoginChallenge
      | V2ArtifactManifest
      | V2ContextFileManifest
      | V2LoaderStatusManifest
      | V2MaintenanceRestartManifest
      | V2ErrorResponseProof
  ): Promise<string> {
    const payloadBuffer = Buffer.from(JSON.stringify(payload), "utf8");
    const payloadEncoded = payloadBuffer.toString("base64url");
    const signingInput = Buffer.from(
      `${COMPACT_PREFIX}\n${env.V2_SIGNING_KEY_ID}\n${payloadEncoded}`,
      "utf8"
    );
    let signature: Buffer | null = null;
    try {
      signature = await this.signInput(signingInput);
      return [
        COMPACT_PREFIX,
        env.V2_SIGNING_KEY_ID,
        payloadEncoded,
        signature.toString("base64url")
      ].join(".");
    } finally {
      payloadBuffer.fill(0);
      signingInput.fill(0);
      signature?.fill(0);
    }
  }

  private async signInput(signingInput: Buffer): Promise<Buffer> {
    if (this.signingKey) {
      return crypto.sign(null, signingInput, this.signingKey);
    }
    if (!this.signingClient) {
      throw new Error("The remote v2 signing service is unavailable");
    }
    let response: SecureServiceResponse;
    try {
      response = await this.signingClient.postJson({
        version: 1,
        operation: "ed25519_sign",
        key_id: env.V2_SIGNING_KEY_ID,
        message: signingInput.toString("base64url")
      });
    } catch {
      throw new V2SigningUnavailableError();
    }
    if (
      response.statusCode !== 200 ||
      !isExactRemoteSignature(response.body) ||
      response.body.key_id !== env.V2_SIGNING_KEY_ID
    ) {
      throw new V2SigningUnavailableError();
    }
    const signature = Buffer.from(response.body.signature, "base64url");
    if (
      signature.length !== 64 ||
      signature.toString("base64url") !== response.body.signature ||
      !crypto.verify(
        null,
        signingInput,
        this.verificationKey,
        signature
      )
    ) {
      signature.fill(0);
      throw new Error("The remote v2 signing service returned an invalid signature");
    }
    return signature;
  }
}

function isExactRemoteSignature(
  value: unknown
): value is {
  version: 1;
  algorithm: "ed25519";
  key_id: string;
  signature: string;
} {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const expected = ["algorithm", "key_id", "signature", "version"];
  return (
    keys.length === expected.length &&
    keys.every((key, index) => key === expected[index]) &&
    record.version === 1 &&
    record.algorithm === "ed25519" &&
    typeof record.key_id === "string" &&
    /^[A-Za-z0-9_-]{1,32}$/.test(record.key_id) &&
    typeof record.signature === "string" &&
    /^[A-Za-z0-9_-]{86}$/.test(record.signature)
  );
}
