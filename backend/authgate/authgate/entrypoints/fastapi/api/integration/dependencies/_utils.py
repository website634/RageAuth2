from fastapi import Request
from authgate import config


def extract_ip_address(request: Request) -> str:

    if config.TRUST_PROXY_HEADERS:
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()

        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:

            return forwarded_for.split(",")[0].strip()

    return request.client.host if request.client else "127.0.0.1"
