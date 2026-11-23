import hashlib
from datetime import UTC, datetime
from urllib.parse import quote
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from ._01_identify_application import IdentifiedApplication


class RequestSignatureHeaders(BaseModel):
    x_signature: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^v1,hmac-sha256,[A-Za-z0-9_-]+$",
        description="Signature in format: v1,hmac-sha256,<base64url>",
    )
    x_timestamp: int = Field(
        gt=0,
        lt=4213371337,
        description="UNIX timestamp (epoch seconds)",
    )
    x_nonce: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]+$",
        description="URL-safe base64 encoded nonce",
    )


async def _verify_request_signature(
    request: Request, executor: Executor, identified_application: IdentifiedApplication
) -> None:

    x_signature = request.headers.get("x-signature", None)
    x_timestamp = request.headers.get("x-timestamp", None)
    x_nonce = request.headers.get("x-nonce", None)

    if not identified_application.settings.enable_request_signing:
        if x_signature or x_timestamp or x_nonce:
            raise HTTPException(
                403, "Request signing is not enabled for this application"
            )
        else:
            return

    try:
        RequestSignatureHeaders(
            x_signature=x_signature, x_timestamp=x_timestamp, x_nonce=x_nonce
        )
    except ValidationError:
        raise HTTPException(401, "Invalid or missing signature headers")

    timestamp = datetime.fromtimestamp(int(x_timestamp), tz=UTC)

    http_method = request.method.upper()

    request_path = quote(request.url.path, safe="/")

    query_params = sorted(request.query_params.multi_items())
    query_string = (
        "&".join(
            f"{quote(str(k), safe='')}={quote(str(v), safe='')}"
            for k, v in query_params
        )
        if query_params
        else ""
    )

    client_controlled_headers = {
        "content-type",
        "accept",
        "host",
        "x-api-key",
        "x-api-secret",
        "x-api-username",
        "x-api-password",
        "x-api-license-code",
        "x-hardware-id",
        "x-gpu-hardware-id",
        "x-rageauth-client-ip",
        "authorization",
        "x-request-id",
    }
    headers_to_sign = {
        k.lower(): v
        for k, v in request.headers.items()
        if k.lower() in client_controlled_headers
    }
    sorted_headers_list = sorted(headers_to_sign.items())
    sorted_headers = (
        "\n".join(f"{k}:{v}" for k, v in sorted_headers_list)
        if sorted_headers_list
        else ""
    )

    body = await request.body()
    body_hash = hashlib.sha256(body).hexdigest()

    signature_data = protection.model.RequestSignatureData(
        signature=x_signature,
        timestamp=timestamp,
        nonce=x_nonce,
    )

    canonical_request = protection.model.CanonicalRequest(
        http_method=http_method,
        request_path=request_path,
        query_string=query_string,
        sorted_headers=sorted_headers,
        body_hash=body_hash,
        timestamp=timestamp,
        nonce=x_nonce,
    )

    try:
        executor.handle(
            protection.commands.VerifyRequestSignature(
                identified_application=identified_application,
                signature_data=signature_data,
                canonical_request=canonical_request,
            )
        )
    except protection.exceptions.RequestSigningDisabled:
        raise HTTPException(403, "Request signing is not enabled for this application")
    except protection.exceptions.SignatureTimestampOutOfWindow:
        raise HTTPException(401, "Signature timestamp is outside the valid time window")
    except protection.exceptions.NonceAlreadyUsed:
        raise HTTPException(401, "Nonce has already been used (replay attack detected)")
    except protection.exceptions.InvalidRequestSignature:
        raise HTTPException(401, "Invalid request signature")

    request.state.request_signature_data = signature_data


VerifyRequestSignature = Depends(_verify_request_signature)
