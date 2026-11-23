import ipaddress

from fastapi import HTTPException
from fastapi import Request
from authgate import config


def extract_ip_address(request: Request) -> str:

    authenticated_client_ip = request.headers.get("x-rageauth-client-ip")
    if (
        config.V2_CONTROL_PLANE_ENABLED
        and authenticated_client_ip
        and getattr(request.state, "request_signature_data", None) is not None
    ):
        canonical = _canonical_ip(authenticated_client_ip)
        if canonical is None:
            raise HTTPException(400, "Invalid authenticated client IP header")
        return canonical

    if config.TRUST_PROXY_HEADERS:
        real_ip = request.headers.get("x-real-ip")
        canonical = _canonical_ip(real_ip)
        if canonical is not None:
            return canonical

        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            canonical = _canonical_ip(forwarded_for.split(",", 1)[0])
            if canonical is not None:
                return canonical

    direct_ip = _canonical_ip(request.client.host if request.client else None)
    return direct_ip or "127.0.0.1"


def _canonical_ip(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 45:
        return None
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)
