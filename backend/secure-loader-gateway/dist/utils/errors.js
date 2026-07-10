import { ZodError } from "zod";
export class AppError extends Error {
    statusCode;
    publicMessage;
    publicCode;
    constructor(statusCode, publicMessage, publicCode, message) {
        super(message ?? publicMessage);
        this.statusCode = statusCode;
        this.publicMessage = publicMessage;
        this.publicCode = publicCode;
    }
}
export function authFailed(publicCode = "auth_failed") {
    return new AppError(403, "Invalid license or session.", publicCode);
}
export function getClientIp(req) {
    const forwardedFor = req.header("x-forwarded-for");
    if (forwardedFor) {
        return forwardedFor.split(",", 1)[0].trim();
    }
    return req.ip || req.socket.remoteAddress || "unknown";
}
export const notFoundHandler = (_req, res) => {
    res.status(404).json({ success: false, error: "Not found." });
};
export const errorHandler = (error, _req, res, _next) => {
    if (isJsonParseError(error)) {
        res.status(400).json({
            success: false,
            error: "Invalid JSON body.",
            code: "invalid_json"
        });
        return;
    }
    if (isPayloadTooLargeError(error)) {
        res.status(413).json({
            success: false,
            error: "Request body too large.",
            code: "request_too_large"
        });
        return;
    }
    if (error instanceof ZodError) {
        res.status(400).json({
            success: false,
            error: "Invalid request.",
            issues: error.issues.map((issue) => ({
                path: issue.path.join("."),
                message: issue.message
            }))
        });
        return;
    }
    if (error instanceof AppError) {
        res.status(error.statusCode).json({
            success: false,
            error: error.publicMessage,
            ...(error.publicCode ? { code: error.publicCode } : {})
        });
        return;
    }
    console.error("Unhandled gateway error", error instanceof Error ? error.message : error);
    res.status(500).json({ success: false, error: "Internal server error." });
};
function isJsonParseError(error) {
    return (error instanceof SyntaxError &&
        typeof error.status === "number" &&
        error.type === "entity.parse.failed");
}
function isPayloadTooLargeError(error) {
    return (error instanceof Error &&
        error.status === 413 &&
        error.type === "entity.too.large");
}
