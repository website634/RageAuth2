from fastapi.openapi.utils import get_openapi

RAGEAUTH_AUTH_GUIDE = """
## RAGEAUTH AUTHENTICATION INTEGRATION GUIDE

RageAuth uses a two-level authentication system designed for desktop applications 
that need to validate both the application and its users against a licensing backend.

### AUTHENTICATION LEVELS:
1. **Application Authentication** (Required for all requests)
2. **User Authentication** (Optional or Required depending on endpoint)

### APPLICATION AUTHENTICATION:
Every request to RageAuth must include application-level credentials:

**Headers:**
- `x-api-key`: Your application's API key
- `x-api-secret`: Your application's API secret

These credentials identify your application to RageAuth and are obtained when
you register your application in the RageAuth dashboard.

### USER AUTHENTICATION:
RageAuth supports three methods for user authentication:

**Method 1: Bearer Token Authentication (Recommended)**
- `Authorization: Bearer <session_token>`: A valid session token

**Method 2: License Code Authentication**  
- `x-api-license-code`: A credentials license code that has been activated

**Method 3: Username/Password Authentication**
- `x-api-username`: The user's username
- `x-api-password`: The user's password

*Note: Authentication methods are prioritized in the order listed above. Bearer token authentication takes highest precedence, followed by license code, then username/password.*

### DEVICE AUTHENTICATION:
Applications can optionally enable device authentication to restrict users to a specific number of devices:

**Header:**
- `x-hardware-id`: A unique identifier for the user's device (e.g., MAC address, CPU ID, or composite hash)
- `x-gpu-hardware-id`: Optional GPU-specific hardware identifier stored beside the primary hardware ID

When device authentication is enabled for your application:
- The `x-hardware-id` header becomes **required** during login (both legacy auth and `/auth/login`)
- Send `x-gpu-hardware-id` when your loader can read a stable GPU identifier; RageAuth stores it with the registered device.
- Users can register up to their allowed number of devices
- Each device is automatically registered on first login with that hardware_id and optional gpu_hardware_id
- Sessions are tied to specific devices
- Re-logging in on a registered device revokes previous sessions for that device
- Users are limited to a maximum number of simultaneous sessions across all devices

### ENDPOINT TYPES:
1. **Application-only endpoints**: Require only x-api-key and x-api-secret
2. **Optional user auth endpoints**: Accept anonymous requests if application allows it
3. **Required user auth endpoints**: Must include user credentials

### ANONYMOUS ACCESS:
Some endpoints support anonymous access when the application setting 
"allow_anonymous_access" is enabled. If disabled, user authentication is required.

### MEMBERSHIP VALIDATION:
All authenticated users must have an active membership. Expired memberships 
will result in a 401 error with message "Your membership has expired".

### INTEGRATION EXAMPLES:

**Basic Application Request:**
```
GET /api/integration/...
Headers:
  x-api-key: your_api_key
  x-api-secret: your_api_secret
```

**User Authentication with Bearer Token (Recommended):**
```
GET /api/integration/...
Headers:
  x-api-key: your_api_key
  x-api-secret: your_api_secret
  Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

**User Authentication with License Code:**
```
GET /api/integration/...
Headers:
  x-api-key: your_api_key  
  x-api-secret: your_api_secret
  x-api-license-code: ABC123XYZ789
```

**User Authentication with Username/Password:**
```
GET /api/integration/...
Headers:
  x-api-key: your_api_key
  x-api-secret: your_api_secret
  x-api-username: john_doe
  x-api-password: user_password
```

**User Authentication with Device ID (when device authentication is enabled):**
```
GET /api/integration/...
Headers:
  x-api-key: your_api_key
  x-api-secret: your_api_secret
  x-api-username: john_doe
  x-api-password: user_password
  x-hardware-id: 00:1B:44:11:3A:B7
  x-gpu-hardware-id: GPU-10DE-2684-ABCDEF
```

### ERROR RESPONSES:
- `401 "Missing 'x-api-key' header"` - API key not provided
- `401 "Missing 'x-api-secret' header"` - API secret not provided  
- `401 "Invalid API key or secret"` - Application credentials invalid
- `401 "Invalid or expired session token"` - Bearer token invalid, expired, or for wrong application
- `401 "Missing 'x-api-username' header"` - Username required but not provided
- `401 "Missing 'x-api-password' header"` - Password required but not provided
- `401 "Invalid username or password"` - User credentials invalid
- `401 "Invalid license code"` - License code invalid
- `401 "Your membership has expired"` - User membership is not active
- `401 "Only logged in users are allowed to access"` - Anonymous access disabled
- `401 "Device authentication is required"` - x-hardware-id header required but not provided
- `401 "Maximum number of devices reached"` - User has reached their device limit
- `401 "Maximum number of simultaneous sessions reached"` - User has too many active sessions

### IMPLEMENTATION TIPS:
1. Store API credentials securely in your application
2. Use Bearer token authentication when possible for better security and performance
3. Handle 401 errors gracefully and prompt users for valid credentials
4. Consider implementing license code authentication for simplified user experience
5. Cache session tokens securely and handle token expiration gracefully
6. Check membership status regularly to handle expired memberships
7. Use HTTPS in production to protect credentials in transit
8. Session tokens are application-specific and cannot be used across different applications
9. Generate consistent hardware IDs using stable system identifiers (CPU ID, MAC address, etc.) and pass a separate GPU hardware ID when available.

### CLIENT LIBRARIES:
RageAuth provides single-file client libraries for C++ and Python that handle
authentication automatically.
"""


def _analyze_route_dependencies(route):

    has_app = False
    has_optional_user = False
    has_required_user = False

    if hasattr(route, "endpoint") and hasattr(route.endpoint, "__annotations__"):
        for param_name, param_type in route.endpoint.__annotations__.items():
            param_str = str(param_type)

            if (
                param_name == "authenticated_application"
                and "_authenticated_application" in param_str
            ):
                has_app = True

            if (
                param_name == "authenticated_user"
                and "_optional_authenticated_user" in param_str
            ):
                has_optional_user = True

            if (
                param_name == "authenticated_user"
                and "_required_authenticated_user" in param_str
            ):
                has_required_user = True

    return (has_app, has_optional_user, has_required_user)


def custom_openapi(app):

    def _custom_openapi():
        if app.openapi_schema:
            return app.openapi_schema

        openapi_schema = get_openapi(
            title=app.title,
            version=app.version,
            openapi_version=app.openapi_version,
            description=app.description,
            routes=app.routes,
        )

        current_description = openapi_schema.get("info", {}).get("description", "")
        if current_description:
            openapi_schema["info"]["description"] = (
                current_description + "\n\n" + RAGEAUTH_AUTH_GUIDE
            )
        else:
            openapi_schema["info"]["description"] = RAGEAUTH_AUTH_GUIDE

        app_headers = [
            {
                "name": "x-api-key",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": "API Key for application authentication",
            },
            {
                "name": "x-api-secret",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": "API Secret for application authentication",
            },
        ]

        optional_session_headers = [
            {
                "name": "Authorization",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Bearer token for session-based authentication (format: 'Bearer <token>') - takes priority if provided",
            },
            {
                "name": "x-api-username",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Username for authentication (required with x-api-password if Authorization and x-api-license-code not provided)",
            },
            {
                "name": "x-api-password",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Password for authentication (required with x-api-username if Authorization and x-api-license-code not provided)",
            },
            {
                "name": "x-api-license-code",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "License code for authentication (alternative to Authorization or username/password)",
            },
            {
                "name": "x-hardware-id",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Hardware/Device ID (required with x-api-username/x-api-password authentication when device authentication is enabled for the application)",
            },
            {
                "name": "x-gpu-hardware-id",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Optional GPU hardware ID stored alongside x-hardware-id for stronger device fingerprinting",
            },
        ]

        required_session_headers = [
            {
                "name": "Authorization",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Bearer token for session-based authentication (format: 'Bearer <token>') - takes priority if provided",
            },
            {
                "name": "x-api-username",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": "Username for authentication (required with x-api-password if Authorization and x-api-license-code not provided)",
            },
            {
                "name": "x-api-password",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": "Password for authentication (required with x-api-username if Authorization and x-api-license-code not provided)",
            },
            {
                "name": "x-api-license-code",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": "License code for authentication (alternative to Authorization or username/password)",
            },
            {
                "name": "x-hardware-id",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Hardware/Device ID (required with x-api-username/x-api-password authentication when device authentication is enabled for the application)",
            },
            {
                "name": "x-gpu-hardware-id",
                "in": "header",
                "required": False,
                "schema": {"type": "string"},
                "description": "Optional GPU hardware ID stored alongside x-hardware-id for stronger device fingerprinting",
            },
        ]

        for path, path_item in openapi_schema["paths"].items():
            for method, operation in path_item.items():
                if method in ["get", "post", "put", "delete", "patch"]:

                    route = None
                    for r in app.routes:
                        if (
                            hasattr(r, "path")
                            and r.path == path
                            and method.upper() in r.methods
                        ):
                            route = r
                            break

                    if route:
                        has_app, has_optional_user, has_required_user = (
                            _analyze_route_dependencies(route)
                        )

                        if "parameters" not in operation:
                            operation["parameters"] = []

                        if has_app:
                            operation["parameters"].extend(app_headers)

                        if has_optional_user:
                            operation["parameters"].extend(optional_session_headers)

                        if has_required_user:
                            operation["parameters"].extend(required_session_headers)

        app.openapi_schema = openapi_schema
        return app.openapi_schema

    return _custom_openapi
