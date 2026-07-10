# RageAuth Gateway Test Loader

This builds `loader.exe`, a minimal Windows console loader that talks only to:

```text
https://api.ragebyte.xyz/loader-gateway
```

It sends:

```text
license
hardware_id
gpu_hardware_id
loader_version
```

No RageAuth API key, API secret, request signing key, response signing key,
admin key, or file encryption key is included in this loader.

## Build

```powershell
.\.local-tools\dotnet-sdk\dotnet.exe publish .\loader\gateway-test-loader\RageAuth.GatewayTestLoader.csproj -c Release -o .\loader\gateway-test-loader\publish
```

## Run

```powershell
.\loader\gateway-test-loader\publish\loader.exe
```

Non-interactive:

```powershell
.\loader\gateway-test-loader\publish\loader.exe --license rage-x-x-x --no-wait
```
