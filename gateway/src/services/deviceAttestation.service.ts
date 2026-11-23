import crypto from "node:crypto";
import {
  env,
  internalServiceTlsMaterial
} from "../config/env.js";
import type { DeviceAttestationInput } from "../validators/auth.validators.js";
import type { DeviceKeyPublicIdentity } from "./deviceBinding.service.js";
import { SecureServiceClient } from "./secureServiceClient.js";
import { randomToken } from "../utils/crypto.js";
import { AppError } from "../utils/errors.js";

export type DeviceAttestationAssurance =
  | "disabled"
  | "unverified"
  | "tpm2"
  | "vbs";

export type DeviceAttestationResult = {
  assurance: DeviceAttestationAssurance;
  evidencePresent: boolean;
  policyId?: string;
  policyRevision?: number;
  verdictId?: string;
  verifiedAt?: number;
  expiresAt?: number;
};

export class DeviceAttestationService {
  private readonly client: SecureServiceClient | null;

  constructor() {
    if (env.V2_DEVICE_ATTESTATION_MODE === "off") {
      this.client = null;
      return;
    }
    const tls = internalServiceTlsMaterial();
    const sharedKey = Buffer.from(
      env.V2_ATTESTATION_SHARED_KEY_B64,
      "base64"
    );
    const spkiSha256Pins = [
      env.V2_ATTESTATION_SPKI_SHA256_B64,
      env.V2_ATTESTATION_BACKUP_SPKI_SHA256_B64
    ]
      .filter(Boolean)
      .map((pin) => Buffer.from(pin, "base64"));
    try {
      this.client = new SecureServiceClient({
        name: "Device attestation verifier",
        url: env.V2_ATTESTATION_VERIFIER_URL,
        sharedKey,
        spkiSha256Pins,
        timeoutMs: env.V2_ATTESTATION_TIMEOUT_MS,
        maxResponseBytes: 32 * 1024,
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

  async verify(input: {
    applicationId: string;
    challengeId: string;
    loaderVersion: string;
    deviceKey: DeviceKeyPublicIdentity;
    evidence?: DeviceAttestationInput;
  }): Promise<DeviceAttestationResult> {
    if (
      env.V2_REJECT_SOFTWARE_DEVICE_KEYS &&
      input.deviceKey.storage === "software"
    ) {
      throw new AppError(
        403,
        "This device does not meet the required security policy.",
        "software_device_key_rejected"
      );
    }

    if (env.V2_DEVICE_ATTESTATION_MODE === "off") {
      return {
        assurance: "disabled",
        evidencePresent: Boolean(input.evidence)
      };
    }
    if (!input.evidence) {
      if (env.V2_DEVICE_ATTESTATION_MODE === "required") {
        throw new AppError(
          403,
          "This device does not meet the required security policy.",
          "device_attestation_required"
        );
      }
      return {
        assurance: "unverified",
        evidencePresent: false
      };
    }
    if (!this.client) {
      throw attestationUnavailable();
    }

    const requestId = randomToken(18);
    let response;
    try {
      response = await this.client.postJson({
        version: env.V2_ATTESTATION_VERDICT_VERSION,
        operation: "verify_device_key",
        request_id: requestId,
        application_id: input.applicationId,
        challenge_id: input.challengeId,
        loader_version: input.loaderVersion,
        device_key: {
          algorithm: input.deviceKey.algorithm,
          key_id: input.deviceKey.key_id,
          storage_claim: input.deviceKey.storage,
          x: input.deviceKey.x,
          y: input.deviceKey.y
        },
        evidence: input.evidence
      });
    } catch {
      throw attestationUnavailable();
    }
    if (response.statusCode !== 200) {
      if (response.statusCode >= 400 && response.statusCode < 500) {
        throw attestationRejected();
      }
      throw attestationUnavailable();
    }
    const expected = {
      requestId,
      applicationId: input.applicationId,
      challengeId: input.challengeId,
      deviceKeyId: input.deviceKey.key_id,
      assurance: assuranceForEvidence(input.evidence)
    };
    if (env.V2_ATTESTATION_VERDICT_VERSION === 1) {
      if (!isAcceptedV1Verdict(response.body, expected)) {
        throw attestationRejected();
      }
      return {
        assurance: expected.assurance,
        evidencePresent: true
      };
    }
    if (
      !isAcceptedV2Verdict(response.body, {
        ...expected,
        evidenceSha256: evidenceDigest(input.evidence)
      })
    ) {
      throw attestationRejected();
    }
    {
      return {
        assurance: expected.assurance,
        evidencePresent: true,
        policyId: response.body.policy_id,
        policyRevision: response.body.policy_revision,
        verdictId: response.body.verdict_id,
        verifiedAt: response.body.verified_at,
        expiresAt: response.body.expires_at
      };
    }
  }

  async healthCheck(): Promise<boolean> {
    if (!this.client) {
      return env.V2_DEVICE_ATTESTATION_MODE === "off";
    }
    const requestId = randomToken(18);
    try {
      const response = await this.client.postJson({
        version: 1,
        operation: "health",
        request_id: requestId
      });
      return (
        response.statusCode === 200 &&
        isExactHealthResponse(response.body, requestId)
      );
    } catch {
      return false;
    }
  }

  close(): void {
    this.client?.close();
  }
}

function isExactHealthResponse(
  value: unknown,
  requestId: string
): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return (
    Object.keys(record).sort().join(",") === "request_id,status,version" &&
    record.version === 1 &&
    record.request_id === requestId &&
    record.status === "ok"
  );
}

type AttestationVerdict = {
  version: 1;
  request_id: string;
  application_id: string;
  challenge_id: string;
  device_key_id: string;
  verified: boolean;
  assurance: "none" | "tpm2" | "vbs";
  reason_code: string;
};

function isExactAttestationVerdict(value: unknown): value is AttestationVerdict {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const expected = [
    "application_id",
    "assurance",
    "challenge_id",
    "device_key_id",
    "reason_code",
    "request_id",
    "verified",
    "version"
  ];
  return (
    keys.length === expected.length &&
    keys.every((key, index) => key === expected[index]) &&
    record.version === 1 &&
    typeof record.request_id === "string" &&
    /^[A-Za-z0-9_-]{24}$/.test(record.request_id) &&
    typeof record.application_id === "string" &&
    typeof record.challenge_id === "string" &&
    /^[A-Za-z0-9_-]{32}$/.test(record.challenge_id) &&
    typeof record.device_key_id === "string" &&
    /^[0-9a-f]{64}$/.test(record.device_key_id) &&
    typeof record.verified === "boolean" &&
    (
      record.assurance === "none" ||
      record.assurance === "tpm2" ||
      record.assurance === "vbs"
    ) &&
    typeof record.reason_code === "string" &&
    /^[a-z0-9_]{1,80}$/.test(record.reason_code)
  );
}

type AttestationVerdictV2 = {
  version: 2;
  request_id: string;
  application_id: string;
  challenge_id: string;
  device_key_id: string;
  evidence_sha256: string;
  verdict_id: string;
  policy_id: string;
  policy_revision: number;
  verified_at: number;
  expires_at: number;
  verified: boolean;
  assurance: "none" | "tpm2" | "vbs";
  reason_code: string;
  claims: {
    secure_boot: boolean;
    measured_boot: boolean;
    debug_disabled: boolean;
    code_integrity: "enforced" | "not_enforced";
    vbs_status: "running" | "not_required" | "not_running";
  };
};

function isAcceptedV1Verdict(
  value: unknown,
  expected: {
    requestId: string;
    applicationId: string;
    challengeId: string;
    deviceKeyId: string;
    assurance: "tpm2" | "vbs";
  }
): value is AttestationVerdict {
  return (
    isExactAttestationVerdict(value) &&
    value.request_id === expected.requestId &&
    value.application_id === expected.applicationId &&
    value.challenge_id === expected.challengeId &&
    timingSafeEqualHex(value.device_key_id, expected.deviceKeyId) &&
    value.verified === true &&
    value.assurance === expected.assurance &&
    value.reason_code === "verified"
  );
}

function isAcceptedV2Verdict(
  value: unknown,
  expected: {
    requestId: string;
    applicationId: string;
    challengeId: string;
    deviceKeyId: string;
    assurance: "tpm2" | "vbs";
    evidenceSha256: string;
  }
): value is AttestationVerdictV2 {
  if (
    !isExactAttestationVerdictV2(value) ||
    value.request_id !== expected.requestId ||
    value.application_id !== expected.applicationId ||
    value.challenge_id !== expected.challengeId ||
    !timingSafeEqualHex(value.device_key_id, expected.deviceKeyId) ||
    !timingSafeEqualHex(value.evidence_sha256, expected.evidenceSha256) ||
    value.verified !== true ||
    value.assurance !== expected.assurance ||
    value.reason_code !== "verified" ||
    value.policy_id !== env.V2_ATTESTATION_POLICY_ID ||
    value.policy_revision < env.V2_ATTESTATION_MIN_POLICY_REVISION ||
    value.claims.secure_boot !== true ||
    value.claims.measured_boot !== true ||
    value.claims.debug_disabled !== true ||
    value.claims.code_integrity !== "enforced" ||
    (
      value.assurance === "vbs" &&
      value.claims.vbs_status !== "running"
    ) ||
    (
      value.assurance === "tpm2" &&
      value.claims.vbs_status !== "running" &&
      value.claims.vbs_status !== "not_required"
    )
  ) {
    return false;
  }
  const now = Math.floor(Date.now() / 1000);
  return (
    value.verified_at <= now + 5 &&
    now - value.verified_at <=
      env.V2_ATTESTATION_MAX_VERDICT_AGE_SECONDS &&
    value.expires_at > now &&
    value.expires_at - value.verified_at >= 1 &&
    value.expires_at - value.verified_at <= 300
  );
}

function isExactAttestationVerdictV2(
  value: unknown
): value is AttestationVerdictV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  const expected = [
    "application_id",
    "assurance",
    "challenge_id",
    "claims",
    "device_key_id",
    "evidence_sha256",
    "expires_at",
    "policy_id",
    "policy_revision",
    "reason_code",
    "request_id",
    "verdict_id",
    "verified",
    "verified_at",
    "version"
  ];
  const keys = Object.keys(record).sort();
  if (
    keys.length !== expected.length ||
    !keys.every((key, index) => key === expected[index]) ||
    record.version !== 2 ||
    typeof record.request_id !== "string" ||
    !/^[A-Za-z0-9_-]{24}$/.test(record.request_id) ||
    typeof record.application_id !== "string" ||
    typeof record.challenge_id !== "string" ||
    !/^[A-Za-z0-9_-]{32}$/.test(record.challenge_id) ||
    typeof record.device_key_id !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.device_key_id) ||
    typeof record.evidence_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.evidence_sha256) ||
    typeof record.verdict_id !== "string" ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(record.verdict_id) ||
    typeof record.policy_id !== "string" ||
    !/^[a-z0-9][a-z0-9._-]{2,63}$/.test(record.policy_id) ||
    !Number.isSafeInteger(record.policy_revision) ||
    (record.policy_revision as number) < 1 ||
    (record.policy_revision as number) > 1_000_000 ||
    !Number.isSafeInteger(record.verified_at) ||
    !Number.isSafeInteger(record.expires_at) ||
    typeof record.verified !== "boolean" ||
    (
      record.assurance !== "none" &&
      record.assurance !== "tpm2" &&
      record.assurance !== "vbs"
    ) ||
    typeof record.reason_code !== "string" ||
    !/^[a-z0-9_]{1,80}$/.test(record.reason_code) ||
    !isExactHealthClaims(record.claims)
  ) {
    return false;
  }
  return true;
}

function isExactHealthClaims(
  value: unknown
): value is AttestationVerdictV2["claims"] {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return (
    Object.keys(record).sort().join(",") ===
      "code_integrity,debug_disabled,measured_boot,secure_boot,vbs_status" &&
    typeof record.secure_boot === "boolean" &&
    typeof record.measured_boot === "boolean" &&
    typeof record.debug_disabled === "boolean" &&
    (
      record.code_integrity === "enforced" ||
      record.code_integrity === "not_enforced"
    ) &&
    (
      record.vbs_status === "running" ||
      record.vbs_status === "not_required" ||
      record.vbs_status === "not_running"
    )
  );
}

function evidenceDigest(evidence: DeviceAttestationInput): string {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        format: evidence.format,
        statement: evidence.statement,
        certificate_chain: evidence.certificate_chain
      }),
      "utf8"
    )
    .digest("hex");
}

function timingSafeEqualHex(left: string, right: string): boolean {
  if (
    !/^[0-9a-f]{64}$/.test(left) ||
    !/^[0-9a-f]{64}$/.test(right)
  ) {
    return false;
  }
  const leftBuffer = Buffer.from(left, "hex");
  const rightBuffer = Buffer.from(right, "hex");
  try {
    return crypto.timingSafeEqual(leftBuffer, rightBuffer);
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}

function assuranceForEvidence(
  evidence: DeviceAttestationInput
): "tpm2" | "vbs" {
  return evidence.format === "windows-tpm-key-attestation-v1"
    ? "tpm2"
    : "vbs";
}

function attestationRejected(): AppError {
  return new AppError(
    403,
    "This device does not meet the required security policy.",
    "device_attestation_invalid"
  );
}

function attestationUnavailable(): AppError {
  return new AppError(
    503,
    "Device security verification is temporarily unavailable.",
    "device_attestation_unavailable"
  );
}
