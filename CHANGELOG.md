# Changelog

## [v1.0.0] - 21 May, 2025

### New

- Initial release of RageAuth self-hosted
- User management with authentication
- License management system
- Server-sided variables
- C++ API client
- Python API client
- Setup script for VPS deployment
- Update script for easy upgrades
- Docker-based deployment with nginx and PostgreSQL

## [v1.1.0] - 30 May, 2025

### New

- **License Code Authentication** - New authentication method allowing users to log in using license codes instead of traditional usernames and passwords. Perfect for simplified user onboarding.
- **KeyAuth Import Script** - Powerful script to import data from KeyAuth to your database. Ideal for fast migration to RageAuth.

### Improvements

- Updated API client libraries with license code authentication support
- Enhanced admin interface with credential management capabilities
- Refactored membership database structure for better performance

### Fixed

- Fixed a bug in the update script that was causing missing SSL certificates after updating

## [v1.2.0] - 1 Jul, 2025

### New

- **Bulk Membership Adjustments** - Admins can now perform bulk membership adjustments for selected users, including upgrades, downgrades, lifetime access changes, and optional reason tracking.
- **Background Task Engine** - A new task system allows long-running operations to be processed in the background for improved scalability and responsiveness.
- **Row Selection and Bulk Actions** - Data tables now support row selection and bulk actions, making it easy to perform batch operations from the UI.
- **Membership Timeline Enhancements** - Visual improvements and contextual tooltips added to the MembershipTimeline, including support for bulk actions and reasoning.

### Improvements

- Switched UnitOfWork pattern to be request-scoped for concurrency safety
- Improved messaging in LICENSE_CANNOT_CREATE_USER_MESSAGE constant
- Refactored backend models and endpoints for membership adjustment clarity

### Fixed

- Fixed edge case where database session would expire after commit

### Removed

- Removed legacy debug script for export_extension_data

## [v1.3.0] - 6 Jul, 2025

### New

- **Bulk License Generation** - Generate multiple licenses at once using the new bulk license creation interface and API. Ideal for onboarding large user groups efficiently.
- **Active Task Polling** - Pages with long-running tasks now auto-refresh every few seconds to keep task statuses up to date without needing manual reloads.
- **Task Management in Admin Views** - Admins now get full visibility into backend task execution, including status alerts, dismiss functionality, and result tracking.

### Improvements

- Refined C++ and Python API client comments for easier integration

## [v1.4.0] - 28 Jul, 2025

### New

- **Encrypted File Storage** - You can now upload, store, and download files directly in RageAuth with optional encryption for extra security. File access and decryption works seamlessly through the admin panel and your apps, with full support in the included Python and C++ clients.
- **Smarter Update Script** - Keeping your RageAuth installation up to date is now much easier. The improved update script handles configuration and environment changes for you.

### Improvements

- Form state now auto-resets after successful updates

## [v1.5.0] - 3 Sep, 2025

### New

- **Token-Based Authentication** - Integration API now supports secure Bearer token authentication. This enables seamless login/logout flows and automatic token refresh for a smoother developer experience.
- **App Context** - Complete application state in a single request, providing everything your desktop app needs to initialize securely.
- **Timestamps Everywhere** - Added created_at and updated_at fields across all models for better insight into data history and changes.

### Improvements

- All data tables now return results ordered by creation date (newest first)

## [v1.6.0] - 5 Oct, 2025

### New

- **Secure Request Signing** - Introducing a robust request signing system with signature verification and nonce management to prevent replay attacks.
- **SDKs with Built-In Signing** - C++ and Python SDKs now natively support signed requests, ensuring every integration is secure and fully trusted end to end.

## [v1.6.1] - 5 Oct, 2025

### Fixed

- Added missing database migration script for request_signing_key column

## [v1.6.2] - 12 Oct, 2025

### New

- **AES-GCM Encryption for Keys** - Application keys now use AES-GCM encryption for improved security.
- **Regenerate Request Signing Key** - Ability to regenerate request signing keys from the admin panel.

### Improvements

- Streamlined file and key encryption handling with removal of legacy methods
- Updated clients to new key schema with improved base64 handling

### Fixed

- Fixed downgrade path in database migration script 0007
- Fixed regeneration of application keys

## [v1.7.0] - 7 Nov, 2025

### New

- **Device Authentication** - Hardware ID-based device authentication for desktop apps. Bind user sessions to specific devices and manage registered devices from the admin panel.
- **Domain Events** - Internal event system for better decoupling and extensibility. Enables reactive workflows and cleaner architecture.

### Improvements

- Added device authentication toggle to application settings

## [v1.8.0] - 17 Nov, 2025

### New

- **Admin API** - Programmatic access to admin operations with dedicated API key authentication. Includes endpoints for user details, license details, active users, and device reset operations.
- **Response Signing** - Server responses are now cryptographically signed, ensuring integrity and authenticity of all data returned from your RageAuth instance.
- **Documentation Site** - Comprehensive documentation with architecture overview, features, API reference, SDK guides, and more.

### Improvements

- Request signing now enabled by default
- Renamed DirectAuthStrategy to LegacyAuthStrategy in clients for clarity

### Fixed

- Fixed C++ client curl options to be set before retrying requests

## [v1.8.1] - 17 Nov, 2025

### Improvements

- Added safety check to prevent running update script from within the deployment directory
- Release archives now include top-level directory for cleaner extraction

### Fixed

- Various fixes in C++ client

## [v1.8.2] - 19 Nov, 2025

### Improvements

- Added optional HTTP and HTTPS port configuration for flexible deployment setups

### Fixed

- Fixed sign handling for adjustment minutes in membership timeline display
- Fixed C++ client header handling to properly clear and rebuild headers when refreshing authentication
- Standardized error message for inactive membership across all endpoints
- Changed status code for expired membership from 401 to 403
- Fixed lifetime membership session capping
- Added x-hardware-id to client-controlled headers for request signing

## [v1.9.0] - 5 Dec, 2025

### New

- **Automatic Ban System** - Intelligent cross-banning that automatically detects a banned user, IP, HWID, or license and blocks all related ones. Manage bans from the admin panel with full CRUD operations and reporting.
- **Known IP Addresses** - Track and display IP addresses associated with users, including last seen timestamps for better security visibility.
- **User Ban Status** - Ban status now visible in user management views with one-click ban/unban actions.

### Improvements

- Pagination support added to Form Data Tables component
- Added configurable maximum file upload size in nginx

## [v1.9.1] - 5 Dec, 2025

### Fixed

- Made IP address extraction more robust
- Fixed update script to preserve file storage during updates

## [v1.9.2] - 7 Dec, 2025

### Improvements

- Enhanced real IP detection for multi-tier reverse proxy setups in nginx configuration

### Fixed

- Fixed missing volume mount for file storage in Docker Compose

## [v1.9.3] - 18 Dec, 2025

### New

- **Bulk Delete Users** - Select and delete multiple users at once from the admin panel
- **Bulk Delete Licenses** - Select and delete multiple licenses at once from the admin panel
- **User Deletion** - Delete users with automatic credential anonymization
- **License Deletion** - Delete licenses with optional time revocation from associated users
- **Change User Password** - Admins can now change user passwords from the admin panel

## [v1.9.4] - 23 Dec, 2025

### New

- **User Variables** - Store and manage custom key-value data per user. Access user variables from the admin panel and through the Integration API and SDKs.
- **Bulk Delete Bans** - Select and delete multiple bans at once from the admin panel
- **Ban Deletion** - Delete individual bans from the admin panel

## [v1.9.5] - 24 Dec, 2025

### New

- **Check Credentials Endpoint** - New Admin API endpoint to validate user credentials without creating a session. Returns user ID and membership status, useful for external integrations.
- **Bundled Documentation** - Documentation is now included in the release bundle and automatically deployed to your-domain.com/docs, ensuring docs always match your RageAuth version.

### Fixed

- Fixed dead docs links in the admin dashboard

## [v1.9.6] - 19 Feb, 2026

### Fixed

- Fixed credential anonymization on user delete to properly reassign anonymized credentials instead of mutating the original object

## [v1.9.7] - 21 May, 2026

### New

- **Adjust Membership Time via Admin API** - New `POST /adjust-membership-time` Admin API endpoint to add or remove time from a user's membership. Admin API adjustments are shown in the user's membership timeline in the admin panel.

## [v1.9.8] - 7 Jun, 2026

### New

- **Edit User Variables from the Admin Panel** - Admins can now add, edit, rename, and delete user variables directly from the user detail page, in addition to the existing Integration API access.

### Improvements

- **Unlimited User Variable Size** - User variable values are no longer capped at 10,000 characters and can now store arbitrarily large content.

## [v1.9.9] - 8 Jun, 2026

### New

- **File Management via Admin API** - Upload, replace, list, download, and delete files programmatically through the Admin API, authenticated with your Admin API Key. Ideal for CI/CD pipelines that push new builds to RageAuth files. Includes an upsert-by-name endpoint (`PUT /files/by-name/{name}`) so pipelines can push by a stable file name without tracking file IDs. Files can be stored encrypted or in plain form, just like dashboard uploads.
- **File Source Badge** - Each file now records whether it was last written from the Dashboard or the Admin API, shown as a badge in the files table so you can tell CI-managed files from manually uploaded ones.

## [v1.9.10] - 8 Jun, 2026

### New

- **Bulk Set & Delete User Variables** - Set or remove a user variable across many users at once from the admin users table. Select users (or all that match your filters), then set a variable to the same value for everyone (creating it where missing and overwriting where present) or delete a named variable wherever it exists.

## [v1.9.11] - 15 Jun, 2026

### New

- **Membership Expiry in App Context** - The integration API now returns when a membership expires, not just whether it's active. `GET /app_context` includes `active_until` (the UTC time the membership ends), `is_lifetime` (true when it never expires), and a top-level `server_time` so apps can show users their remaining time. Comparing against `server_time` keeps the countdown correct even if the device clock is wrong or has been tampered with.
- **SDK Support** - The C++ and Python clients expose the new fields. The Python client adds a `membership.remaining_time(server_time)` helper that returns the time left.

## [v1.9.12] - 17 Jun, 2026

### Fixed

- Fixed a 500 error when fetching a user from the Admin API (`GET /admin/user/{username_or_license_code}`) if that user had a bulk membership adjustment recorded without a reason. The reason field is optional, so the response now allows it to be empty.
