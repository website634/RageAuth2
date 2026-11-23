import hashlib
from datetime import UTC, datetime
from typing import Callable
from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor


class ResponseSigningMiddleware(BaseHTTPMiddleware):

    def __init__(self, app: ASGIApp, executor: Executor):
        super().__init__(app)
        self.executor = executor

    async def dispatch(self, request: Request, call_next: Callable) -> Response:

        response = await call_next(request)

        authenticated_application = getattr(
            request.state, "authenticated_application", None
        )

        if not authenticated_application:
            return response

        if not authenticated_application.settings.enable_response_signing:
            return response

        if (
            response.headers.get("content-disposition", "")
            .split(";", 1)[0]
            .strip()
            .lower()
            == "attachment"
        ):
            response.headers.setdefault("x-response-signing", "skipped-streaming")
            return response

        request_signature_data = getattr(request.state, "request_signature_data", None)
        if (
            authenticated_application.settings.enable_request_signing
            and request_signature_data is None
        ):
            # A rejected request has no authenticated request transcript to bind.
            # Preserve the original 4xx response instead of converting it to a 500.
            response.headers.setdefault(
                "x-response-signing", "unavailable-no-valid-request-signature"
            )
            return response

        response_body = b""
        async for chunk in response.body_iterator:
            response_body += chunk

        status_code = response.status_code

        body_hash = hashlib.sha256(response_body).hexdigest()

        timestamp = datetime.now(UTC)

        canonical_response = protection.model.CanonicalResponse(
            status_code=status_code,
            body_hash=body_hash,
            timestamp=timestamp,
            request_signature_data=request_signature_data,
        )

        try:
            response_signature_data = self.executor.handle(
                protection.commands.GenerateResponseSignature(
                    authenticated_application=authenticated_application,
                    canonical_response=canonical_response,
                )
            )
        except protection.exceptions.ResponseSigningDisabled:

            raise HTTPException(500)
        except protection.exceptions.MissingRequestSignature:

            raise HTTPException(500)

        response.headers["x-signature"] = response_signature_data.signature
        response.headers["x-timestamp"] = str(
            int(response_signature_data.timestamp.timestamp())
        )

        from starlette.responses import Response as StarletteResponse

        signed_response = StarletteResponse(
            content=response_body,
            status_code=response.status_code,
            headers=dict(response.headers),
            media_type=response.media_type,
        )

        return signed_response


def create_response_signing_middleware(
    executor: Executor,
) -> type[ResponseSigningMiddleware]:

    class ConfiguredResponseSigningMiddleware(ResponseSigningMiddleware):
        def __init__(self, app: ASGIApp):
            super().__init__(app, executor)

    return ConfiguredResponseSigningMiddleware
