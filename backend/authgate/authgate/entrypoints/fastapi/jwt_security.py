import hashlib
import hmac

from authgate.config import SECRET_KEY

JWT_ISSUER = "rageauth"
ADMIN_JWT_AUDIENCE = "rageauth-admin-ui"
RESELLER_JWT_AUDIENCE = "rageauth-reseller-api"


def jwt_signing_key(purpose: str) -> bytes:
    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        f"rageauth-jwt:{purpose}:v1".encode("utf-8"),
        hashlib.sha256,
    ).digest()


ADMIN_JWT_SIGNING_KEY = jwt_signing_key("admin")
RESELLER_JWT_SIGNING_KEY = jwt_signing_key("reseller")


JWT_REQUIRED_CLAIMS = ["sub", "token_type", "exp", "iat", "jti", "iss", "aud"]
