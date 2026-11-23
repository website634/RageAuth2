export const AUTH_SECURE_COOKIES = process.env.NODE_ENV === "production";
export const AUTH_COOKIE_PREFIX = AUTH_SECURE_COOKIES ? "__Secure-" : "";
export const AUTH_SESSION_COOKIE_NAME = `${AUTH_COOKIE_PREFIX}rageauth-v2.session-token`;
