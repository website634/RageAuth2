# Rob Run V2: Loader and module heartbeat

Use the Rob Run C++ SDK 2.0.6 for a loader and module running inside an
application you own. This integration does not attach to or control another
process. Keep the public trust config bundled with the SDK.

- Gateway: `https://api.ragebyte.xyz/v2-rubrun-loader-gateway`
- Application ID: `9f043da8-ad1e-4418-bff9-2e088d03e0a9`
- SDK header: `rageauth_rubrun_client.hpp`
- Working example in the SDK ZIP: `examples/product_example.cpp`

## One owner for the V2 session

1. In the loader, initialize libcurl and construct an SDK `Client` using
   `rageauth_rubrun::make_config()`. Collect the standard device identity once
   with `sdk::HardwareIds::collect(RAGEAUTH_V2_APPLICATION_ID)`, where `sdk` is
   `rageauth_rubrun::sdk`. Call `client.login(license, hardware)` and discard the
   input after login. Show `GatewayError::display_message()` on failure.
2. After successful login, create a fresh `rageauth_rubrun::ProductHeartbeat`.
   Keep the client, hardware identity, and lease together in the loader's
   session owner. Don't pass the raw license, session token, or signing material
   to the module. Don't start a second heartbeat or call the gateway with a
   hand-written `key` and `hwid` request.
3. If the developer puts the heartbeat worker in their module, start it via an
   explicit initialization function after the loader has logged in, not from
   `DllMain`. For a module in the same process, the loader can give it a
   host-owned callback that calls `poll_product(lease, client, hardware)`.
   Use one worker. The SDK prevents overlapping probes and decides when the
   next one is due; the worker can wake every 200 ms as in the example. The
   loader must keep the callbacks and session owner alive until the worker joins.

## Gate the module's own features

- Before starting work and on each work-loop tick, consult a host-owned
  callback that reads `lease.allowed()`. Start disabled and wait for the first
  verified heartbeat. If access is denied, stop starting new work and cancel or
  drain work owned by the module. Don't cache an earlier `true` indefinitely.
- On the owner thread, call `lease.dispatch_stop_once(callback)`. Keep the
  callback non-throwing and use it to stop only the module's own licensed work
  and show a message. `presence()` can drive the waiting, online, reconnecting,
  or ended indicator. Presence means a recent verified session heartbeat, not
  proof of game activity.
- On shutdown, stop and join the worker outside `DllMain`, then call
  `client.logout(hardware)` and destroy the session owner. After a terminal
  denial, use a fresh login and a new lease rather than reusing the ended one.

## What connects to the backend

`poll_product()` calls the authenticated V2 session check (`POST /v2/auth/session`)
and presence heartbeat (`POST /v2/presence/heartbeat`) under the gateway URL above.
The SDK handles session proof, rotation, TLS pinning, and response verification.
The loader and module do not need an admin API key or another backend route.
The existing signed loader maintenance status is application-wide; it is not a
device command or a per-user software blocklist.

## Check before shipping

- Start with a short-lived test license. Verify that the module does no licensed
  work before the first heartbeat, works after verification, and stops its own
  work once on expiry. Confirm the server rejects the expired session.
- After a successful heartbeat, temporarily disconnect the network. Confirm
  retries stop at the earliest of license expiry, signed session expiry, and
  the SDK's 75-second heartbeat deadline. Disconnect before the first heartbeat and confirm that
  access never opens. A verification error must not use the outage grace period.
  If a verified session check reports an earlier expiry, that deadline applies
  even when the following presence request fails.
- Exit with a heartbeat in flight. Verify the worker joins before logout or
  unloading the owned module. Run these checks on the developer's final signed
  build; the SDK probe is not a substitute for that build's integration test.
