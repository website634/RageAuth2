# RageAuth C++ SDK Loader

This is a self-contained Windows test loader that uses the current
`rageauth_loader_gateway.hpp` SDK.

It collects:

- machine HWID
- GPU HWID
- loader version

It calls:

- `POST /loader-gateway/auth/login`
- `POST /loader-gateway/auth/session`
- `POST /loader-gateway/presence/heartbeat`
- `POST /loader-gateway/protected/action`
- `POST /loader-gateway/auth/logout`

Authenticated request bodies are AES-256-GCM encrypted and signed with a
short-lived session proof key. Session/proof secrets remain private inside the
SDK client and are cleared when replaced or destroyed. A managed heartbeat keeps
the server-authoritative online status current and logout marks it offline.
Successful authenticated responses are required to use encrypted envelopes;
plaintext success responses fail closed.

## Build

Open a Visual Studio Developer Command Prompt, or run:

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
build-msvc.bat
```

Output:

```text
rageauth-loader-v1.1.exe
```

## Run

```bat
rageauth-loader-v1.1.exe
```

Or pass a license key:

```bat
rageauth-loader-v1.1.exe --license rage-your-key --no-wait
rageauth-loader-v1.1.exe --license rage-your-key --test-rotation --no-wait
rageauth-loader-v1.1.exe --license rage-your-key --hold-seconds 60 --no-wait
```

`--hold-seconds` keeps the session open (maximum 600 seconds) so the managed
heartbeat and dashboard online indicator can be tested before logout.

Set `RAGEAUTH_TLS_PIN` to a libcurl-compatible `sha256//...` SPKI pin to test
certificate public-key pinning. The bundled WinHTTP compatibility transport
performs the same SPKI SHA-256 comparison; production integrations should use
official libcurl and nlohmann/json.

The local `third_party` folder only provides tiny Windows shims for this test
loader so it can build without installing libcurl or nlohmann/json globally.
Production developers can use real `libcurl` and `nlohmann/json` instead.
