import http.client
import ipaddress
import mimetypes
import os
import socket
import ssl
from dataclasses import dataclass
from email.message import Message
from pathlib import PurePosixPath
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

_MAX_URL_LENGTH = 4096
_MAX_REDIRECTS = 3
_CHUNK_SIZE = 64 * 1024
_USER_AGENT = "RageAuth-File-Importer/1.0"


class RemoteFileImportError(ValueError):
    pass


@dataclass(frozen=True)
class RemoteFileMetadata:
    original_filename: str
    mime_type: str
    size_bytes: int


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        hostname: str,
        resolved_ip: str,
        *,
        timeout_seconds: float,
    ):
        super().__init__(
            hostname,
            port=443,
            timeout=timeout_seconds,
            context=ssl.create_default_context(),
        )
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _is_public_ip(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return address.is_global and not any(
        (
            address.is_private,
            address.is_loopback,
            address.is_link_local,
            address.is_multicast,
            address.is_reserved,
            address.is_unspecified,
        )
    )


def _normalize_url(value: str) -> str:
    normalized = value.strip()
    if not normalized or len(normalized) > _MAX_URL_LENGTH:
        raise RemoteFileImportError("Direct download URL is invalid")

    try:
        parsed = urlsplit(normalized)
        port = parsed.port
    except ValueError as error:
        raise RemoteFileImportError("Direct download URL is invalid") from error

    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
        or port not in {None, 443}
    ):
        raise RemoteFileImportError(
            "Direct download URL must be an HTTPS URL on port 443 without embedded credentials"
        )

    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as error:
        raise RemoteFileImportError("Direct download URL host is invalid") from error

    if (
        not hostname
        or hostname in {"localhost", "localhost.localdomain"}
        or hostname.endswith((".localhost", ".local", ".internal"))
    ):
        raise RemoteFileImportError(
            "Direct download URL must not target a private or local host"
        )

    netloc = f"[{hostname}]" if ":" in hostname else hostname
    path = parsed.path or "/"
    normalized = urlunsplit(("https", netloc, path, parsed.query, ""))
    try:
        normalized.encode("ascii")
    except UnicodeEncodeError as error:
        raise RemoteFileImportError(
            "Direct download URL path must be percent-encoded"
        ) from error
    return normalized


def _resolve_public_addresses(hostname: str) -> list[str]:
    try:
        records = socket.getaddrinfo(
            hostname,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except OSError as error:
        raise RemoteFileImportError(
            "Direct download host could not be resolved"
        ) from error

    addresses = sorted({record[4][0] for record in records})
    if not addresses or any(not _is_public_ip(address) for address in addresses):
        raise RemoteFileImportError(
            "Direct download URL must not target a private or local address"
        )
    return addresses


def _open_response(url: str, timeout_seconds: float):
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if not hostname:
        raise RemoteFileImportError("Direct download URL host is invalid")

    addresses = _resolve_public_addresses(hostname)
    path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    last_error: Exception | None = None

    for address in addresses:
        connection = _PinnedHTTPSConnection(
            hostname,
            address,
            timeout_seconds=timeout_seconds,
        )
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "User-Agent": _USER_AGENT,
                },
            )
            return connection, connection.getresponse()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            last_error = error
            connection.close()

    raise RemoteFileImportError(
        "Direct download host could not be reached"
    ) from last_error


def _response_filename(response: http.client.HTTPResponse, url: str) -> str:
    disposition = response.getheader("Content-Disposition", "")
    if disposition:
        message = Message()
        message["Content-Disposition"] = disposition
        candidate = message.get_filename()
    else:
        candidate = None

    if not candidate:
        candidate = PurePosixPath(unquote(urlsplit(url).path)).name
    candidate = PurePosixPath(
        (candidate or "download.bin").replace("\\", "/")
    ).name.strip()
    candidate = "".join(character for character in candidate if ord(character) >= 32)
    return (candidate or "download.bin")[:255]


def import_remote_file(
    url: str,
    destination_path: str,
    *,
    max_bytes: int,
    timeout_seconds: float = 15.0,
) -> RemoteFileMetadata:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    current_url = _normalize_url(url)
    for redirect_count in range(_MAX_REDIRECTS + 1):
        connection = None
        response = None
        try:
            connection, response = _open_response(current_url, timeout_seconds)
            if response.status in {301, 302, 303, 307, 308}:
                if redirect_count >= _MAX_REDIRECTS:
                    raise RemoteFileImportError(
                        "Direct download URL redirected too many times"
                    )
                location = response.getheader("Location")
                if not location:
                    raise RemoteFileImportError("Direct download redirect is invalid")
                current_url = _normalize_url(urljoin(current_url, location))
                continue
            if response.status != 200:
                raise RemoteFileImportError(
                    f"Direct download returned HTTP {response.status}"
                )

            content_length = response.getheader("Content-Length")
            declared_size = None
            if content_length:
                try:
                    declared_size = int(content_length)
                except ValueError as error:
                    raise RemoteFileImportError(
                        "Direct download returned an invalid content length"
                    ) from error
                if declared_size <= 0:
                    raise RemoteFileImportError("Direct download file is empty")
                if declared_size > max_bytes:
                    raise RemoteFileImportError("Direct download file is too large")

            size_bytes = 0
            with open(destination_path, "wb") as destination:
                while chunk := response.read(_CHUNK_SIZE):
                    size_bytes += len(chunk)
                    if size_bytes > max_bytes:
                        raise RemoteFileImportError("Direct download file is too large")
                    destination.write(chunk)

            if size_bytes == 0:
                raise RemoteFileImportError("Direct download file is empty")
            if declared_size is not None and size_bytes != declared_size:
                raise RemoteFileImportError(
                    "Direct download ended before the file was complete"
                )

            original_filename = _response_filename(response, current_url)
            content_type = (
                (response.getheader("Content-Type") or "").split(";", 1)[0].strip()
            )
            mime_type = content_type or mimetypes.guess_type(original_filename)[0]
            return RemoteFileMetadata(
                original_filename=original_filename,
                mime_type=mime_type or "application/octet-stream",
                size_bytes=size_bytes,
            )
        except RemoteFileImportError:
            try:
                os.unlink(destination_path)
            except FileNotFoundError:
                pass
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            try:
                os.unlink(destination_path)
            except FileNotFoundError:
                pass
            raise RemoteFileImportError("Direct download failed") from error
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()

    raise RemoteFileImportError("Direct download failed")
