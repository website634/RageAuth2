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
- `POST /loader-gateway/protected/action`
- `POST /loader-gateway/auth/logout`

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
```

The local `third_party` folder only provides tiny Windows shims for this test
loader so it can build without installing libcurl or nlohmann/json globally.
Production developers can use real `libcurl` and `nlohmann/json` instead.
