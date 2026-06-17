#!/usr/bin/env python3
import base64
import hashlib
import hmac
import json
import secrets
import ssl
import time
import urllib.error
import urllib.request
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import quote, urlencode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AuthgateApiError(Exception):
    """Base exception for all AuthgateAPI errors."""

    def __init__(self, status_code: int = None, response_data: dict = None):
        self.status_code = status_code
        self.response_data = response_data

    def __str__(self):
        error_msg = ""

        if self.status_code:
            error_msg += f"{self.status_code} "
        if self.response_data:
            error_msg += f"Response: {json.dumps(self.response_data, indent=2)}"

        if not error_msg:
            error_msg = ""
        return error_msg


class ValidationError(AuthgateApiError):
    """Raised when the API returns a 422 Validation Error."""

    def get_validation_errors(self) -> list[dict[str, str]]:
        """
        Extract field names and error messages from validation errors.

        Returns:
            List of dictionaries with 'field' and 'message' keys.
            Example:
            [
                {
                  "field": "email",
                  "message": "Invalid email format"
                }
            ]
        """
        if not self.response_data or "detail" not in self.response_data:
            return []

        result = []
        for error in self.response_data["detail"]:
            if "loc" in error and "msg" in error:
                # Extract field name from location array
                # FastAPI validation errors have location as ["body", "field_name"]
                field = error["loc"][-1] if len(error["loc"]) > 1 else error["loc"][0]

                # Skip body prefix which is common in FastAPI validation errors
                if isinstance(field, str) and field != "body":
                    result.append({"field": field, "message": error["msg"]})

        return result

    def __str__(self):
        return f"422 Response: {self.get_validation_errors()}"


class AuthenticationError(AuthgateApiError):
    """Raised when the API returns a 401 Authentication Error."""

    def __str__(self):
        return f"401 Response: {self.response_data['detail']}"


class AuthorizationError(AuthgateApiError):
    """Raised when the API returns a 403 Authorization Error (e.g., inactive membership, banned)."""

    def __init__(self, status_code: int = None, response_data: dict = None):
        super().__init__(status_code, response_data)
        # Extract error_code from structured error response if available
        self.error_code = None
        if response_data and isinstance(response_data, dict):
            # Check for structured error format (flattened: {error_code, message})
            if "error_code" in response_data:
                self.error_code = response_data["error_code"]

    def get_error_code(self) -> str | None:
        """
        Get the error code that specifies the reason for authorization failure.

        Returns:
            Error code string (e.g., 'BANNED', 'INACTIVE_MEMBERSHIP') or None if not available.
        """
        return self.error_code

    def __str__(self):
        if self.error_code:
            message = self.response_data.get(
                "message", self.response_data.get("detail", "")
            )
            return f"403 {self.error_code}: {message}"
        return f"403 Response: {self.response_data.get('detail', self.response_data)}"


class NetworkError(AuthgateApiError):
    """Raised when there's a network-level error."""

    pass


class AuthStrategy(ABC):
    """Abstract base class for authentication strategies."""

    @abstractmethod
    def get_headers(self) -> dict[str, str]:
        """Return headers required for this authentication strategy."""
        pass

    @abstractmethod
    def can_refresh(self) -> bool:
        """Return True if this strategy can refresh tokens/credentials."""
        pass

    @abstractmethod
    def refresh(self, api_client) -> None:
        """Refresh token."""
        pass


class TokenAuthStrategy(AuthStrategy):
    """Authentication strategy that uses session tokens with automatic refresh."""

    def __init__(
        self,
        username: str = None,
        password: str = None,
        license_code: str = None,
        hardware_id: str = None,
    ):
        self.username = username
        self.password = password
        self.license_code = license_code
        self.hardware_id = hardware_id

    def get_headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}

    def can_refresh(self) -> bool:
        # Can refresh if we have credentials to get a new token
        return (self.username and self.password) or self.license_code is not None

    def refresh(self, api_client) -> None:
        """Refresh the token using stored credentials."""
        if not self.can_refresh():
            return

        if self.username and self.password:
            new_token = api_client._get_token_from_credentials(
                username=self.username,
                password=self.password,
                hardware_id=self.hardware_id,
            )
        else:
            new_token = api_client._get_token_from_credentials(
                license_code=self.license_code, hardware_id=self.hardware_id
            )

        self.token = new_token


class LegacyAuthStrategy(AuthStrategy):
    """Authentication strategy that uses legacy username/password or license code headers."""

    def __init__(
        self,
        username: str = None,
        password: str = None,
        license_code: str = None,
        hardware_id: str = None,
    ):
        self.username = username
        self.password = password
        self.license_code = license_code
        self.hardware_id = hardware_id

    def get_headers(self) -> dict[str, str]:
        headers = {}
        if self.username and self.password:
            headers["x-api-username"] = self.username
            headers["x-api-password"] = self.password
        elif self.license_code:
            headers["x-api-license-code"] = self.license_code

        # Add hardware_id header if provided (required when device authentication is enabled)
        if self.hardware_id:
            headers["x-hardware-id"] = self.hardware_id

        return headers

    def can_refresh(self) -> bool:
        # Legacy auth doesn't need refresh - credentials are sent every time
        return False

    def refresh(self, api_client) -> None:
        # Legacy auth doesn't support refresh
        return None


@dataclass
class Variable:
    name: str
    value: str


@dataclass
class UserVariable:
    name: str
    value: str

    @classmethod
    def from_dict(cls, data: dict) -> "UserVariable":
        return cls(name=data["name"], value=data["value"])


@dataclass
class File:
    id: uuid.UUID
    name: str
    mime_type: str
    is_encrypted: bool


@dataclass
class Application:
    id: uuid.UUID
    name: str
    variables: list[Variable]
    files: list[File]

    @classmethod
    def from_dict(cls, data: dict) -> "Application":
        return cls(
            id=uuid.UUID(data["id"]),
            name=data["name"],
            variables=[Variable(v["name"], v["value"]) for v in data["variables"]],
            files=[
                File(v["id"], v["name"], v["mime_type"], v["is_encrypted"])
                for v in data["files"]
            ],
        )


@dataclass
class Membership:
    is_active: bool
    is_lifetime: bool
    # Absolute UTC instant the membership expires. None when lifetime or when no
    # membership time was ever granted.
    active_until: datetime | None

    @classmethod
    def from_dict(cls, data: dict) -> "Membership":
        active_until = data.get("active_until")
        return cls(
            is_active=data["is_active"],
            is_lifetime=data["is_lifetime"],
            active_until=(
                datetime.fromisoformat(active_until.replace("Z", "+00:00"))
                if active_until
                else None
            ),
        )

    def remaining_time(self, server_time: datetime) -> timedelta | None:
        """Time left on the membership, measured against the server's clock.

        Pass the ``server_time`` from :class:`AppContext` rather than the local
        clock so the result isn't affected by a wrong or tampered device clock.

        Returns ``None`` for a lifetime membership (no limit). Otherwise returns a
        non-negative ``timedelta`` (``0`` once expired or if no time was granted).
        """
        if self.is_lifetime:
            return None
        if self.active_until is None:
            return timedelta(0)
        return max(self.active_until - server_time, timedelta(0))


@dataclass
class User:
    id: uuid.UUID
    username: str
    membership: Membership

    @classmethod
    def from_dict(cls, data: dict) -> "User":
        return cls(
            id=uuid.UUID(data["id"]),
            username=data["username"],
            membership=Membership.from_dict(data["membership"]),
        )


@dataclass
class AppContext:
    application: Application
    # Server's current UTC time, for measuring membership.remaining_time().
    server_time: datetime
    user: User | None = None

    @classmethod
    def from_dict(cls, data: dict) -> "AppContext":
        return cls(
            application=Application.from_dict(data["application"]),
            server_time=datetime.fromisoformat(
                data["server_time"].replace("Z", "+00:00")
            ),
            user=User.from_dict(data["user"]) if data.get("user") else None,
        )


@dataclass
class MembershipLicenseAdjustment:
    id: uuid.UUID
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    license_id: uuid.UUID
    type: str

    @classmethod
    def from_dict(cls, data: dict) -> "MembershipLicenseAdjustment":
        return cls(
            id=uuid.UUID(data["id"]),
            occurred_at=datetime.fromisoformat(
                data["occurred_at"].replace("Z", "+00:00")
            ),
            minutes=data["minutes"],
            grants_lifetime_access=data["grants_lifetime_access"],
            revokes_lifetime_access=data["revokes_lifetime_access"],
            license_id=uuid.UUID(data["license_id"]),
            type=data["type"],
        )


class ResponseSignatureError(AuthgateApiError):
    """Raised when response signature verification fails."""

    pass


class AuthgateAPI:
    """
    A fully-featured client for the Authgate Integration API.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        api_secret: str,
        files_encryption_key: str,
        request_signing_key: str,
        request_signing_enabled: bool,
        response_signing_key: str,
        response_signing_enabled: bool,
        verify_ssl: bool = True,
    ):
        """
        Initialize the AuthgateAPI client.

        Args:
            base_url: Base URL for the Authgate API (e.g., 'http://localhost:8000/api/integration')
            api_key: API Key for application authentication
            api_secret: API Secret for application authentication
            files_encryption_key: Key for encrypting/decrypting files
            request_signing_key: Key for signing requests
            request_signing_enabled: Whether to sign requests
            response_signing_key: Key for verifying response signatures
            response_signing_enabled: Whether to verify response signatures
            verify_ssl: Whether to verify SSL certificates
        """
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.api_secret = api_secret
        self.files_encryption_key = base64.b64decode(files_encryption_key)
        self.request_signing_key = base64.b64decode(request_signing_key)
        self.request_signing_enabled = request_signing_enabled
        self.response_signing_key = (
            base64.b64decode(response_signing_key) if response_signing_key else None
        )
        self.response_signing_enabled = response_signing_enabled
        self.verify_ssl = verify_ssl
        self.auth_strategy = None
        # Store request signature data for response verification
        self._last_request_signature = None

    def _generate_nonce(self) -> str:
        """Generate a cryptographically secure nonce."""
        nonce_bytes = secrets.token_bytes(32)
        return base64.urlsafe_b64encode(nonce_bytes).decode("utf-8").rstrip("=")

    def _sign_request(
        self,
        method: str,
        url: str,
        headers: dict,
        body: bytes,
    ) -> None:
        """Add request signature headers to the headers dict.

        Args:
            method: HTTP method (uppercase)
            url: Full URL including query parameters
            headers: Headers dict to update with signature headers
            body: Raw request body bytes (empty bytes if no body)
        """
        from urllib.parse import parse_qsl, urlparse

        # Parse URL to get path and query string
        parsed_url = urlparse(url)
        request_path = quote(parsed_url.path, safe="/")

        # Set Host header if not already present (required for signature)
        # netloc includes hostname and port (e.g., "localhost:8000" or "example.com")
        if "host" not in headers and "Host" not in headers:
            headers["Host"] = parsed_url.netloc

        # Sort query parameters
        query_params = sorted(parse_qsl(parsed_url.query))
        query_string = (
            "&".join(
                f"{quote(str(k), safe='')}={quote(str(v), safe='')}"
                for k, v in query_params
            )
            if query_params
            else ""
        )

        # Build sorted headers string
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
            "authorization",
        }
        headers_to_sign = {
            k.lower(): v
            for k, v in headers.items()
            if k.lower() in client_controlled_headers
        }
        sorted_headers_list = sorted(headers_to_sign.items())
        sorted_headers = (
            "\n".join(f"{k}:{v}" for k, v in sorted_headers_list)
            if sorted_headers_list
            else ""
        )

        # Compute body hash
        body_hash = hashlib.sha256(body).hexdigest()

        # Generate timestamp and nonce
        timestamp = int(time.time())
        nonce = self._generate_nonce()

        # Build canonical string (using Unix timestamp as integer)
        canonical_string = (
            f"{method}\n"
            f"{request_path}\n"
            f"{query_string}\n"
            f"{sorted_headers}\n"
            f"{body_hash}\n"
            f"{timestamp}\n"
            f"{nonce}"
        )

        # Generate HMAC-SHA256 signature
        signature_bytes = hmac.new(
            self.request_signing_key,
            canonical_string.encode("utf-8"),
            hashlib.sha256,
        ).digest()

        # Encode to base64url (URL-safe base64 without padding)
        signature_b64 = (
            base64.urlsafe_b64encode(signature_bytes).decode("utf-8").rstrip("=")
        )

        # Add signature headers to the headers dict
        signature = f"v1,hmac-sha256,{signature_b64}"
        headers["x-signature"] = signature
        headers["x-timestamp"] = str(timestamp)
        headers["x-nonce"] = nonce

        # Store for response verification (if response signing is enabled)
        self._last_request_signature = {
            "signature": signature,
            "timestamp": timestamp,
            "nonce": nonce,
        }

    def _verify_response_signature(
        self, status_code: int, response_body: bytes, response_headers: dict
    ) -> None:
        """Verify the response signature.

        Args:
            status_code: HTTP status code of the response
            response_body: Raw response body bytes
            response_headers: Response headers dict

        Raises:
            ResponseSignatureError: If signature verification fails
        """
        if not self.response_signing_enabled or not self.response_signing_key:
            return

        # Extract signature headers
        signature = response_headers.get("x-signature") or response_headers.get(
            "X-Signature"
        )
        timestamp_str = response_headers.get("x-timestamp") or response_headers.get(
            "X-Timestamp"
        )

        if not signature or not timestamp_str:
            raise ResponseSignatureError(
                "Response signature headers missing (x-signature, x-timestamp)"
            )

        try:
            response_timestamp = int(timestamp_str)
        except ValueError:
            raise ResponseSignatureError(f"Invalid timestamp: {timestamp_str}")

        # Build canonical response string
        body_hash = hashlib.sha256(response_body).hexdigest()

        if self.request_signing_enabled and self._last_request_signature:
            # Bind response to request when request signing is also enabled
            canonical_string = (
                f"{status_code}\n"
                f"{body_hash}\n"
                f"{self._last_request_signature['signature']}\n"
                f"{self._last_request_signature['timestamp']}\n"
                f"{self._last_request_signature['nonce']}\n"
                f"{response_timestamp}"
            )
        else:
            # Simple response signature without request binding
            canonical_string = f"{status_code}\n{body_hash}\n{response_timestamp}"

        # Generate expected signature
        signature_bytes = hmac.new(
            self.response_signing_key,
            canonical_string.encode("utf-8"),
            hashlib.sha256,
        ).digest()

        signature_b64 = (
            base64.urlsafe_b64encode(signature_bytes).decode("utf-8").rstrip("=")
        )
        expected_signature = f"v1,hmac-sha256,{signature_b64}"

        # Verify signature using constant-time comparison
        if not secrets.compare_digest(expected_signature, signature):
            raise ResponseSignatureError("Response signature verification failed")

    def _request(
        self,
        method: str,
        endpoint: str,
        data: dict = None,
        headers: dict[str, str] = None,
        params: dict[str, str] = None,
        expect_json: bool = True,
    ) -> dict | bytes:
        """
        Send a request to the Authgate API.

        Args:
            method: HTTP method (GET, POST, etc.)
            endpoint: API endpoint
            data: Request data (for POST/PUT)
            headers: Additional headers
            params: Query parameters
            expect_json: Whether to expect JSON response (default: True)

        Returns:
            Dict containing the JSON response if expect_json=True, bytes otherwise

        Raises:
            ValidationError: If the API returns a 422 Validation Error
            AuthenticationError: If the API returns a 401 Authentication Error
            AuthorizationError: If the API returns a 403 Authorization Error
            NetworkError: For other network-level errors
            AuthgateApiError: For any other API errors
        """
        url = f"{self.base_url}/{endpoint.lstrip('/')}"

        # Add query parameters if provided
        if params:
            url = f"{url}?{urlencode(params)}"

        # Prepare headers
        request_headers = {
            "x-api-key": self.api_key,
            "x-api-secret": self.api_secret,
        }

        # Add auth strategy headers
        if self.auth_strategy:
            request_headers.update(self.auth_strategy.get_headers())

        # Only set JSON headers if expecting JSON
        if expect_json:
            request_headers.update(
                {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                }
            )

        if headers:
            request_headers.update(headers)

        # Prepare request data
        request_data = None
        if data and method.upper() in ["POST", "PUT", "PATCH"]:
            if expect_json:
                request_data = json.dumps(data).encode("utf-8")
            else:
                request_data = data

        # Add request signing if enabled
        if self.request_signing_enabled:
            body = request_data if request_data else b""
            self._sign_request(method.upper(), url, request_headers, body)

        # Create request
        req = urllib.request.Request(
            url, data=request_data, headers=request_headers, method=method.upper()
        )

        # Handle SSL verification settings
        context = None
        if not self.verify_ssl:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        try:
            with urllib.request.urlopen(req, context=context) as response:
                # Get response body
                response_body = response.read()

                # Verify response signature if enabled
                if self.response_signing_enabled:
                    self._verify_response_signature(
                        response.status, response_body, dict(response.headers)
                    )

                if expect_json:
                    if response_body:
                        return json.loads(response_body.decode("utf-8"))
                    return {}
                else:
                    return response_body
        except urllib.error.HTTPError as e:
            error_body = e.read().decode("utf-8")

            try:
                error_data = json.loads(error_body)
            except json.JSONDecodeError:
                error_data = {"detail": error_body}

            if e.code == 401:
                # Try to refresh token if not a login request and strategy supports refresh
                if (
                    endpoint != "/auth/login"
                    and self.auth_strategy
                    and self.auth_strategy.can_refresh()
                ):
                    self.auth_strategy.refresh(self)

                    # Retry request
                    request_headers.update(self.auth_strategy.get_headers())

                    # Re-sign the request if signing is enabled
                    if self.request_signing_enabled:
                        body = request_data if request_data else b""
                        self._sign_request(method.upper(), url, request_headers, body)

                    # Retry the request with new auth headers
                    req = urllib.request.Request(
                        url,
                        data=request_data,
                        headers=request_headers,
                        method=method.upper(),
                    )

                    try:
                        with urllib.request.urlopen(req, context=context) as response:
                            # Get response body
                            response_body = response.read()

                            # Verify response signature if enabled
                            if self.response_signing_enabled:
                                self._verify_response_signature(
                                    response.status,
                                    response_body,
                                    dict(response.headers),
                                )

                            if expect_json:
                                if response_body:
                                    return json.loads(response_body.decode("utf-8"))
                                return {}
                            else:
                                return response_body
                    except urllib.error.HTTPError:
                        # If retry also fails, fall through to raise original error
                        pass

                raise AuthenticationError(e.code, error_data)
            elif e.code == 403:
                raise AuthorizationError(e.code, error_data)
            elif e.code == 422:
                raise ValidationError(e.code, error_data)
            else:
                raise AuthgateApiError(e.code, error_data)
        except urllib.error.URLError as e:
            raise NetworkError(f"Network error: {str(e)}")
        except Exception as e:
            raise AuthgateApiError(f"Unexpected error: {str(e)}")

    def get_app_context(self) -> AppContext:
        """
        Get the current application context information.

        Returns:
            AppContext object

        Raises:
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """

        response = self._request("GET", "/app_context")

        return AppContext.from_dict(response)

    def sign_up(self, username: str, password: str, hardware_id: str = None) -> User:
        """
        Create a new user account.

        Args:
            username: The username for the new account
            password: The password for the new account
            hardware_id: Hardware/Device ID (required when device authentication is enabled)

        Returns:
            User object for the newly created account

        Raises:
            ValidationError: If the provided data is invalid (e.g., device authentication required but no hardware_id provided)
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        data = {"username": username, "password": password, "hardware_id": hardware_id}

        response = self._request("POST", "/sign_up", data=data)
        return User.from_dict(response)

    def sign_up_with_license_code(self, code: str, hardware_id: str = None) -> User:
        """
        Create a new user account using a license code.

        Args:
            code: The license code to use for creating the account
            hardware_id: Hardware/Device ID (required when device authentication is enabled)

        Returns:
            User object for the newly created account

        Raises:
            ValidationError: If the provided data is invalid (e.g., invalid license code, license already activated, license cannot create user, device authentication required but no hardware_id provided)
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        data = {"code": code, "hardware_id": hardware_id}

        response = self._request("POST", "/sign_up_with_license_code", data=data)
        return User.from_dict(response)

    def activate_license(
        self, code: str, username: str, password: str
    ) -> MembershipLicenseAdjustment:
        """
        Activate a license code for a user.

        Args:
            code: The license code to activate
            username: The username of the account
            password: The password of the account

        Returns:
            MembershipLicenseAdjustment object

        Raises:
            ValidationError: If the provided data is invalid
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        data = {"code": code, "username": username, "password": password}

        response = self._request("POST", "/activate_license", data=data)
        return MembershipLicenseAdjustment.from_dict(response)

    def download_file(
        self, file_id: uuid.UUID, decrypt: bool = True, output_path: str = None
    ) -> bytes:
        """
        Download a file from the Authgate API.

        Args:
            file_id: UUID of the file to download
            decrypt: Whether to decrypt the file using AES-GCM (default: True)
            output_path: Optional path to save the file to disk

        Returns:
            Bytes of the file content (decrypted if decrypt=True)

        Raises:
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        # Download file using the reusable _request method
        file_data = self._request(
            "GET", f"/files/{file_id}/download", expect_json=False
        )

        # Decrypt if requested
        if decrypt:
            if len(file_data) < 28:  # IV (12) + tag (16) = minimum 28 bytes
                raise AuthgateApiError("File data too short for AES-GCM decryption")

            # Extract components for AES-GCM decryption
            iv = file_data[:12]  # First 12 bytes
            tag = file_data[-16:]  # Last 16 bytes
            ciphertext = file_data[12:-16]  # Everything in between

            # Decrypt using AES-GCM
            try:
                aesgcm = AESGCM(self.files_encryption_key)
                file_data = aesgcm.decrypt(iv, ciphertext + tag, None)
            except Exception as e:
                raise AuthgateApiError(f"Decryption failed: {str(e)}")

        # Write to file if output_path is provided
        if output_path:
            with open(output_path, "wb") as f:
                f.write(file_data)

        return file_data

    def get_user_variable(self, name: str) -> UserVariable | None:
        """
        Get a user variable by name.

        Args:
            name: The name of the user variable to retrieve

        Returns:
            UserVariable object if found, None if not found

        Raises:
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        try:
            response = self._request("GET", f"/user_variables/{name}")
            return UserVariable.from_dict(response)
        except AuthgateApiError as e:
            if e.status_code == 404:
                return None
            raise

    def get_all_user_variables(self) -> list[UserVariable]:
        """
        Get all user variables for the authenticated user.

        Returns:
            List of UserVariable objects

        Raises:
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        response = self._request("GET", "/user_variables")
        return [UserVariable.from_dict(v) for v in response]

    def set_user_variable(self, name: str, value: str) -> UserVariable:
        """
        Set a user variable (upsert - creates if not exists, updates if exists).

        Args:
            name: The name of the user variable
            value: The value to set

        Returns:
            UserVariable object with the set value

        Raises:
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            ValidationError: If the provided data is invalid
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        data = {"value": value}
        response = self._request("PUT", f"/user_variables/{name}", data=data)
        return UserVariable.from_dict(response)

    def login(self, auth_strategy: AuthStrategy) -> None:
        """
        Login with credentials and return a session token.
        Updates the current auth strategy to use the token.

        Args:
            auth_strategy: Authentication strategy to use for login

        Raises:
            ValidationError: If the provided credentials are invalid
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """

        # If auth strategy is TokenAuthStrategy, get a token
        if type(auth_strategy) is TokenAuthStrategy:
            token = self._get_token_from_credentials(
                username=auth_strategy.username,
                password=auth_strategy.password,
                license_code=auth_strategy.license_code,
                hardware_id=auth_strategy.hardware_id,
            )
            auth_strategy.token = token

        # Legacy auth strategy doesn't need a token
        self.auth_strategy = auth_strategy

    def logout(self) -> None:
        self.auth_strategy = None

    def _get_token_from_credentials(
        self,
        username: str = None,
        password: str = None,
        license_code: str = None,
        hardware_id: str = None,
    ) -> str:
        """
        Get a session token using credentials.

        Args:
            username: Username for authentication (required with password)
            password: Password for authentication (required with username)
            license_code: License code for authentication (alternative to username/password)
            hardware_id: Hardware/Device ID (required when device authentication is enabled)

        Returns:
            Session token string

        Raises:
            ValidationError: If the provided credentials are invalid
            AuthenticationError: If authentication fails (401)
            AuthorizationError: If authorization fails, e.g., inactive membership (403)
            NetworkError: If there's a network error
            AuthgateApiError: For any other API errors
        """
        if username and password:
            credentials = {"username": username, "password": password}
        elif license_code:
            credentials = {"code": license_code}
        else:
            raise ValueError("Must provide either username/password or license_code")

        data = {"credentials": credentials, "hardware_id": hardware_id}
        response = self._request("POST", "/auth/login", data=data)

        return response["session_token"]
