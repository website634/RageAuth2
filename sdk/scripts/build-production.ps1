[CmdletBinding()]
param(
    [string]$BuildDirectory = "",
    [string]$GatewayUrl = $env:RAGEAUTH_V2_GATEWAY_URL,
    [string]$ApplicationId = $env:RAGEAUTH_V2_APPLICATION_ID,
    [string]$LoaderVersion = $env:RAGEAUTH_V2_LOADER_VERSION,
    [string]$ArtifactId = $env:RAGEAUTH_V2_ARTIFACT_ID,
    [string]$SigningKeyId = $env:RAGEAUTH_V2_SIGNING_KEY_ID,
    [string]$ServerPublicKey = $env:RAGEAUTH_V2_SERVER_PUBLIC_KEY,
    [string]$SecondarySigningKeyId =
        $env:RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID,
    [string]$SecondaryServerPublicKey =
        $env:RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY,
    [string]$TlsSpkiPin = $env:RAGEAUTH_V2_TLS_SPKI_PIN,
    [string]$TlsCaCertificatePath = $env:RAGEAUTH_V2_TLS_CA_CERT_FILE,
    [string]$SourceUri = $env:RAGEAUTH_SOURCE_URI,
    [string]$SourceRevision = $env:RAGEAUTH_SOURCE_REVISION,
    [string]$HardwareInventoryConsentVersion =
        $env:RAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION,
    [switch]$EnableHardwareInventory,
    [switch]$EnableExtendedDeviceTelemetry,
    [switch]$EnableUserConfirmedMaintenanceRestart,
    [switch]$SkipStaticAnalysis
)

$ErrorActionPreference = "Stop"
$buildStartedAt = [DateTimeOffset]::UtcNow
$sdkRoot = Split-Path -Parent $PSScriptRoot
$repositoryRoot = Split-Path -Parent $sdkRoot
if (-not $BuildDirectory) {
    $BuildDirectory = Join-Path $repositoryRoot "build\p"
}
$BuildDirectory = [System.IO.Path]::GetFullPath($BuildDirectory)

$requiredTrustValues = [ordered]@{
    GatewayUrl = $GatewayUrl
    ApplicationId = $ApplicationId
    LoaderVersion = $LoaderVersion
    ArtifactId = $ArtifactId
    SigningKeyId = $SigningKeyId
    ServerPublicKey = $ServerPublicKey
    SecondarySigningKeyId = $SecondarySigningKeyId
    SecondaryServerPublicKey = $SecondaryServerPublicKey
    TlsSpkiPin = $TlsSpkiPin
    SourceUri = $SourceUri
    SourceRevision = $SourceRevision
}
foreach ($entry in $requiredTrustValues.GetEnumerator()) {
    if ([string]::IsNullOrWhiteSpace($entry.Value)) {
        throw "$($entry.Key) is required for a production SDK build."
    }
}
if ($SourceRevision -notmatch "^[0-9a-fA-F]{40,64}$") {
    throw "SourceRevision must be a full Git commit digest."
}
try {
    $parsedSourceUri = [Uri]$SourceUri
} catch {
    throw "SourceUri must be an absolute HTTPS or SSH repository URI."
}
if (
    -not $parsedSourceUri.IsAbsoluteUri -or
    $parsedSourceUri.Scheme -notin @("https", "ssh") -or
    -not [string]::IsNullOrEmpty($parsedSourceUri.UserInfo)
) {
    throw "SourceUri must be an absolute HTTPS or SSH repository URI without credentials."
}
$gatewayUri = [Uri]$GatewayUrl
$gatewayUsesIpLiteral = $gatewayUri.HostNameType -in @(
    [UriHostNameType]::IPv4,
    [UriHostNameType]::IPv6
)
if ($TlsCaCertificatePath) {
    $TlsCaCertificatePath = (Resolve-Path -LiteralPath $TlsCaCertificatePath).Path
    $tlsCa = [System.IO.File]::ReadAllText($TlsCaCertificatePath)
    if (
        $tlsCa.Length -gt 65536 -or
        -not $tlsCa.StartsWith("-----BEGIN CERTIFICATE-----") -or
        -not $tlsCa.Contains("-----END CERTIFICATE-----")
    ) {
        throw "TlsCaCertificatePath must contain a bounded PEM certificate bundle."
    }
} elseif ($gatewayUsesIpLiteral) {
    throw "An HTTPS IP gateway requires TlsCaCertificatePath."
}
if ($EnableExtendedDeviceTelemetry -and -not $EnableHardwareInventory) {
    throw "Extended device telemetry requires -EnableHardwareInventory."
}
if (
    $EnableHardwareInventory -and
    [string]::IsNullOrWhiteSpace($HardwareInventoryConsentVersion)
) {
    throw "A versioned hardware inventory consent notice is required."
}
if ([string]::IsNullOrWhiteSpace($HardwareInventoryConsentVersion)) {
    $HardwareInventoryConsentVersion = "privacy-notice-v1"
}

$cmake = Get-Command cmake.exe -ErrorAction SilentlyContinue
if (-not $cmake) {
    $candidate = Get-ChildItem `
        -LiteralPath "${env:ProgramFiles}\Microsoft Visual Studio" `
        -Filter cmake.exe `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\CommonExtensions\\Microsoft\\CMake\\" } |
        Select-Object -First 1
    if (-not $candidate) {
        throw "CMake from Visual Studio Build Tools was not found."
    }
    $cmakePath = $candidate.FullName
} else {
    $cmakePath = $cmake.Source
}

$toolchainCandidates = @()
if ($env:VCPKG_ROOT) {
    $toolchainCandidates += Join-Path `
        $env:VCPKG_ROOT `
        "scripts\buildsystems\vcpkg.cmake"
}
$toolchainCandidates += Get-ChildItem `
    -LiteralPath "${env:ProgramFiles}\Microsoft Visual Studio" `
    -Filter vcpkg.cmake `
    -Recurse `
    -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\VC\\vcpkg\\scripts\\buildsystems\\" } |
    ForEach-Object FullName
$toolchain = $toolchainCandidates |
    Where-Object { Test-Path -LiteralPath $_ } |
    Select-Object -First 1
if (-not $toolchain) {
    throw "The vcpkg CMake toolchain was not found."
}

$analysis = if ($SkipStaticAnalysis) { "OFF" } else { "ON" }
$inventory = if ($EnableHardwareInventory) { "ON" } else { "OFF" }
$extendedTelemetry = if ($EnableExtendedDeviceTelemetry) {
    "ON"
} else {
    "OFF"
}
$maintenanceRestart = if ($EnableUserConfirmedMaintenanceRestart) {
    "ON"
} else {
    "OFF"
}
$validationModule = Join-Path $sdkRoot "cmake\RageAuthBuildConfigValidation.cmake"
$validationCase = Join-Path $sdkRoot "cmake\ValidateBuildConfigCase.cmake"
$validationTest = Join-Path $sdkRoot "cmake\TestBuildConfigValidation.cmake"
& $cmakePath `
    "-DRAGEAUTH_VALIDATION_MODULE=$validationModule" `
    "-DRAGEAUTH_VALIDATION_CASE_SCRIPT=$validationCase" `
    -P $validationTest
if ($LASTEXITCODE -ne 0) {
    throw "Production SDK build-configuration validation tests failed."
}

$configureArguments = @(
    "-S", $sdkRoot,
    "-B", $BuildDirectory,
    "-A", "x64",
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain",
    "-DVCPKG_TARGET_TRIPLET=x64-ra",
    "-DVCPKG_OVERLAY_TRIPLETS=$(Join-Path $sdkRoot 'triplets')",
    "-DRAGEAUTH_ALLOW_DISCONNECTED_REVIEW_CONFIG=OFF",
    "-DRAGEAUTH_V2_GATEWAY_URL=$GatewayUrl",
    "-DRAGEAUTH_V2_APPLICATION_ID=$ApplicationId",
    "-DRAGEAUTH_V2_LOADER_VERSION=$LoaderVersion",
    "-DRAGEAUTH_V2_ARTIFACT_ID=$ArtifactId",
    "-DRAGEAUTH_V2_SIGNING_KEY_ID=$SigningKeyId",
    "-DRAGEAUTH_V2_SERVER_PUBLIC_KEY=$ServerPublicKey",
    "-DRAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=$SecondarySigningKeyId",
    "-DRAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=$SecondaryServerPublicKey",
    "-DRAGEAUTH_V2_TLS_SPKI_PIN=$TlsSpkiPin",
    "-DRAGEAUTH_V2_TLS_CA_CERT_FILE=$TlsCaCertificatePath",
    "-DRAGEAUTH_ENABLE_HARDWARE_INVENTORY=$inventory",
    "-DRAGEAUTH_ENABLE_EXTENDED_DEVICE_TELEMETRY=$extendedTelemetry",
    "-DRAGEAUTH_ENABLE_USER_CONFIRMED_MAINTENANCE_RESTART=$maintenanceRestart",
    "-DRAGEAUTH_HARDWARE_INVENTORY_CONSENT_VERSION=$HardwareInventoryConsentVersion",
    "-DRAGEAUTH_ENABLE_MSVC_STATIC_ANALYSIS=$analysis",
    "-DRAGEAUTH_ENABLE_SPECTRE_MITIGATIONS=ON"
)
& $cmakePath @configureArguments
if ($LASTEXITCODE -ne 0) {
    throw "Production SDK configuration failed."
}

$buildLog = Join-Path $BuildDirectory "production-build.log"
& $cmakePath `
    --build $BuildDirectory `
    --config Release `
    --parallel 2>&1 |
    Tee-Object -FilePath $buildLog
if ($LASTEXITCODE -ne 0) {
    throw "Production SDK build failed."
}
if (Select-String `
        -LiteralPath $buildLog `
        -Pattern "warning (C[0-9]+|LNK[0-9]+)|error C[0-9]+|fatal error" `
        -Quiet) {
    throw "Production SDK build emitted a compiler or linker diagnostic."
}

$ctestPath = Join-Path (Split-Path -Parent $cmakePath) "ctest.exe"
if (-not (Test-Path -LiteralPath $ctestPath)) {
    throw "CTest was not found beside CMake."
}
& $ctestPath `
    --test-dir $BuildDirectory `
    -C Release `
    --output-on-failure
if ($LASTEXITCODE -ne 0) {
    throw "Production SDK native tests failed."
}

$releaseExecutable = Join-Path `
    $BuildDirectory `
    "Release\rageauth-v2-example.exe"
if (-not (Test-Path -LiteralPath $releaseExecutable)) {
    throw "The production example executable was not produced."
}
& (Join-Path $PSScriptRoot "verify-binary-hardening.ps1") `
    -InputPath $releaseExecutable

$metadataPath = "$releaseExecutable.build.json"
$artifactHash = (
    Get-FileHash -LiteralPath $releaseExecutable -Algorithm SHA256
).Hash.ToLowerInvariant()
$buildMetadata = [ordered]@{
    schema = "rageauth.release-build.v1"
    artifact = [System.IO.Path]::GetFileName($releaseExecutable)
    unsigned_sha256 = $artifactHash
    source_uri = $SourceUri
    source_revision = $SourceRevision.ToLowerInvariant()
    build_started_at = $buildStartedAt.UtcDateTime.ToString("O")
    build_finished_at = [DateTimeOffset]::UtcNow.UtcDateTime.ToString("O")
}
$metadataJson = $buildMetadata | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText(
    $metadataPath,
    $metadataJson + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "Production SDK build and native tests passed: $BuildDirectory"
Write-Host "Unsigned build metadata: $metadataPath"
Write-Host "The executable is not releasable until sign-release.ps1 completes."
