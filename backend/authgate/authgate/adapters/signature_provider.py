import base64
import hashlib
import hmac
import secrets


class HmacSha256SignatureProvider:
    def generate_signature(self, canonical_string, signing_key):
        signature_bytes = hmac.new(
            signing_key, canonical_string.encode("utf-8"), hashlib.sha256
        ).digest()
        signature_b64 = (
            base64.urlsafe_b64encode(signature_bytes).decode("utf-8").rstrip("=")
        )
        return f"v1,hmac-sha256,{signature_b64}"

    def verify_signature(self, expected, actual):
        return secrets.compare_digest(expected, actual)
