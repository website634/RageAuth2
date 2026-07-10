import { ZodError } from "zod";
export class AppError extends Error {
    statusCode;
    publicMessage;
    constructor(statusCode, publicMessage, message) {
        super(message ?? publicMessage);
        this.statusCode = statusCode;
        this.publicMessage = publicMessage;
    }
}
export function authFailed() {
    return new AppError(403, "Invalid license or session.");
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
        res.status(error.statusCode).json({ success: false, error: error.publicMessage });
        return;
    }
    console.error("Unhandled gateway error", error instanceof Error ? error.message : error);
    res.status(500).json({ success: false, error: "Internal server error." });
};
