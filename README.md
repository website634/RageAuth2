# RageAuth V2

This branch contains the latest local V2 source snapshot and the Rob Run C++
SDK 2.0.6 developer release. It does not represent a verified production
deployment.

- `control-plane/`: backend, admin portal, and database schema migrations.
- `gateway/`: loader gateway and protocol tests.
- `sdk/`: V2 SDK source and integration notes.
- `RobRun-SDK-2.0.6/`: Rob Run developer package and checksums.
- `integrations/lovable-v2/`: signed server-side client and protocol tests.
- [Rob Run admin API handoff](docs/ROB-RUN-V2-LICENSE-GENERATION-API.md).

Use test-only credentials in development and Codex Cloud. Live secrets,
databases, and operational backups are intentionally excluded. Merging or
pushing to this branch does not deploy RageAuth.
