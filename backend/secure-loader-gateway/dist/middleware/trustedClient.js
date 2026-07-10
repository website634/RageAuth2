import { env, trustedClientFingerprints } from "../config/env.js";
export function trustedClientGuard(securityEvents) {
    return (req, res, next) => {
        if (env.TRUSTED_CLIENT_MODE === "off") {
            next();
            return;
        }
        const fingerprint = (req.header(env.TRUSTED_CLIENT_FINGERPRINT_HEADER) ?? "").trim().toLowerCase();
        const verified = (req.header(env.TRUSTED_CLIENT_VERIFIED_HEADER) ?? "").trim().toUpperCase();
        const hasClient = fingerprint.length > 0;
        if (!hasClient && env.TRUSTED_CLIENT_MODE === "optional") {
            next();
            return;
        }
        const isValid = hasClient &&
            verified === "SUCCESS" &&
            trustedClientFingerprints.has(fingerprint);
        if (!isValid) {
            securityEvents.recordFromRequest(req, {
                type: "trusted_client_rejected",
                code: hasClient ? "trusted_client_invalid" : "trusted_client_required",
                message: "Trusted client verification failed."
            });
            res.status(403).json({
                success: false,
                error: "Trusted client verification failed.",
                code: hasClient ? "trusted_client_invalid" : "trusted_client_required"
            });
            return;
        }
        next();
    };
}
