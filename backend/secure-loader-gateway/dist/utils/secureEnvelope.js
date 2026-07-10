import crypto from "node:crypto";
import { env } from "../config/env.js";
import { AppError } from "./errors.js";
const ENCRYPTED_PAYLOAD_HEADER = "encrypted-v1";
const REQUEST_INFO = "rageauth-loader-gateway/request/v1";
const RESPONSE_INFO = "rageauth-loader-gateway/response/v1";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const IV_ENCODED_LENGTH = 16;
const TAG_ENCODED_LENGTH = 22;
const MAX_CIPHERTEXT_ENCODED_LENGTH = 16 * 1024;
export function decryptSessionRequestBody(input) {
    const payloadHeader = input.req.header("x-session-payload") ?? "";
    if (payloadHeader !== ENCRYPTED_PAYLOAD_HEADER) {
        if (env.REQUIRE_ENCRYPTED_SESSION_PAYLOADS) {
            throw new AppError(401, "Invalid license or session.", "session_payload_missing");
        }
        return input.req.body;
    }
    const proofKey = input.sessionService.getSessionProofKey(input.session);
    const aad = sessionEnvelopeAad(input.req, input.rawToken, "request");
    const plaintext = decryptEnvelope({
        envelope: input.req.body,
        proofKey,
        rawToken: input.rawToken,
        info: REQUEST_INFO,
        aad
    });
    try {
        return JSON.parse(plaintext);
    }
    catch {
        throw new AppError(400, "Invalid encrypted request body.", "session_payload_invalid");
    }
}
export function sendEncryptedSessionJson(input) {
    const proofKey = input.sessionService.getSessionProofKey(input.session);
    const aad = sessionEnvelopeAad(input.req, input.rawToken, "response");
    const envelope = encryptEnvelope({
        plaintext: JSON.stringify(input.body),
        proofKey,
        rawToken: input.rawToken,
        info: RESPONSE_INFO,
        aad
    });
    input.res.setHeader("x-session-payload", ENCRYPTED_PAYLOAD_HEADER);
    input.res.status(input.statusCode ?? 200).json(envelope);
}
function encryptEnvelope(input) {
    const key = deriveEnvelopeKey(input.proofKey, input.rawToken, input.info);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(input.aad, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(input.plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
        enc: "v1",
        alg: "aes-256-gcm",
        iv: iv.toString("base64url"),
        ciphertext: ciphertext.toString("base64url"),
        tag: tag.toString("base64url")
    };
}
function decryptEnvelope(input) {
    if (!isEncryptedEnvelope(input.envelope)) {
        throw new AppError(401, "Invalid license or session.", "session_payload_invalid");
    }
    try {
        const key = deriveEnvelopeKey(input.proofKey, input.rawToken, input.info);
        const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(input.envelope.iv, "base64url"));
        decipher.setAAD(Buffer.from(input.aad, "utf8"));
        decipher.setAuthTag(Buffer.from(input.envelope.tag, "base64url"));
        return Buffer.concat([
            decipher.update(Buffer.from(input.envelope.ciphertext, "base64url")),
            decipher.final()
        ]).toString("utf8");
    }
    catch (error) {
        if (error instanceof AppError) {
            throw error;
        }
        throw new AppError(401, "Invalid license or session.", "session_payload_invalid");
    }
}
function deriveEnvelopeKey(proofKey, rawToken, info) {
    return Buffer.from(crypto.hkdfSync("sha256", Buffer.from(proofKey, "utf8"), Buffer.from(rawToken, "utf8"), Buffer.from(info, "utf8"), 32));
}
function sessionEnvelopeAad(req, rawToken, direction) {
    return [
        direction,
        req.method.toUpperCase(),
        req.originalUrl.split("?")[0],
        rawToken
    ].join("\n");
}
function isEncryptedEnvelope(value) {
    if (!value || typeof value !== "object") {
        return false;
    }
    const candidate = value;
    return (candidate.enc === "v1" &&
        candidate.alg === "aes-256-gcm" &&
        isBase64Url(candidate.iv, IV_ENCODED_LENGTH, IV_ENCODED_LENGTH) &&
        isBase64Url(candidate.ciphertext, 1, MAX_CIPHERTEXT_ENCODED_LENGTH) &&
        isBase64Url(candidate.tag, TAG_ENCODED_LENGTH, TAG_ENCODED_LENGTH));
}
function isBase64Url(value, minLength, maxLength) {
    return (typeof value === "string" &&
        value.length >= minLength &&
        value.length <= maxLength &&
        BASE64URL_PATTERN.test(value));
}
