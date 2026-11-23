[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputPath,

    [Parameter(Mandatory)]
    [ValidatePattern("^[0-9A-Fa-f]{40}$")]
    [string]$CertificateThumbprint,

    [Parameter(Mandatory)]
    [ValidatePattern("^https?://")]
    [string]$TimestampUrl,

    [string]$BuildMetadataPath = "",

    [Parameter(Mandatory)]
    [string]$ProvenanceKeyReference,

    [Parameter(Mandatory)]
    [string]$ProvenanceVerificationKey,

    [string]$CosignPath = "",

    [ValidateRange(10, 600)]
    [int]$SignToolTimeoutSeconds = 120
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "signtool-process.ps1")
try {
    $parsedTimestampUrl = [Uri]$TimestampUrl
} catch {
    throw "TimestampUrl must be an absolute HTTP or HTTPS RFC 3161 endpoint."
}
if (
    -not $parsedTimestampUrl.IsAbsoluteUri -or
    $parsedTimestampUrl.Scheme -notin @("http", "https") -or
    [string]::IsNullOrWhiteSpace($parsedTimestampUrl.Host) -or
    -not [string]::IsNullOrEmpty($parsedTimestampUrl.UserInfo) -or
    -not [string]::IsNullOrEmpty($parsedTimestampUrl.Fragment) -or
    $TimestampUrl -match "\s"
) {
    throw "TimestampUrl must be an absolute HTTP or HTTPS RFC 3161 endpoint without credentials or fragments."
}
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
if ([System.IO.Path]::GetExtension($resolvedInput) -ne ".exe") {
    throw "Only a Windows executable can be signed by this release script."
}
if (-not $BuildMetadataPath) {
    $BuildMetadataPath = "$resolvedInput.build.json"
}
$resolvedMetadata = (Resolve-Path -LiteralPath $BuildMetadataPath).Path
$metadata = Get-Content -LiteralPath $resolvedMetadata -Raw |
    ConvertFrom-Json -ErrorAction Stop
$unsignedHash = (
    Get-FileHash -LiteralPath $resolvedInput -Algorithm SHA256
).Hash.ToLowerInvariant()
if (
    $metadata.schema -ne "rageauth.release-build.v1" -or
    $metadata.artifact -ne [System.IO.Path]::GetFileName($resolvedInput) -or
    $metadata.unsigned_sha256 -ne $unsignedHash -or
    $metadata.source_revision -notmatch "^[0-9a-f]{40,64}$" -or
    [string]::IsNullOrWhiteSpace($metadata.source_uri)
) {
    throw "The unsigned build metadata does not match this executable."
}
$buildStartedAt = [DateTimeOffset]::MinValue
if (
    -not [DateTimeOffset]::TryParse(
        [string]$metadata.build_started_at,
        [ref]$buildStartedAt
    )
) {
    throw "The unsigned build metadata contains an invalid start time."
}
if (
    $ProvenanceKeyReference -notmatch
        "^(?:awskms|azurekms|gcpkms|hashivault|pkcs11|sk)[:/]"
) {
    throw "ProvenanceKeyReference must use a protected KMS, HSM, or hardware-token key."
}

$signature = Get-AuthenticodeSignature -LiteralPath $resolvedInput
if ($signature.Status -eq "Valid") {
    throw "The executable is already Authenticode-signed."
}

$signTool = Get-ChildItem `
    -LiteralPath "${env:ProgramFiles(x86)}\Windows Kits\10\bin" `
    -Filter signtool.exe `
    -Recurse `
    -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1
if (-not $signTool) {
    throw "The Windows SDK x64 signtool.exe was not found."
}

Invoke-RageAuthSignTool `
    -SignToolPath $signTool.FullName `
    -Arguments @(
        "sign",
        "/sha1",
        $CertificateThumbprint,
        "/fd",
        "SHA256",
        "/tr",
        $TimestampUrl,
        "/td",
        "SHA256",
        "/v",
        $resolvedInput
    ) `
    -TimeoutSeconds $SignToolTimeoutSeconds `
    -Operation "Authenticode signing"

Invoke-RageAuthSignTool `
    -SignToolPath $signTool.FullName `
    -Arguments @("verify", "/pa", "/all", "/v", $resolvedInput) `
    -TimeoutSeconds $SignToolTimeoutSeconds `
    -Operation "Authenticode verification after signing"

$provenancePath = "$resolvedInput.intoto.json"
$provenanceBundlePath = "$provenancePath.sigstore.json"
& (Join-Path $PSScriptRoot "generate-provenance.ps1") `
    -ArtifactPath $resolvedInput `
    -OutputPath $provenancePath `
    -BuildStartedAt $buildStartedAt `
    -SourceUri ([string]$metadata.source_uri) `
    -SourceRevision ([string]$metadata.source_revision) `
    -RequireSourceIdentity
& (Join-Path $PSScriptRoot "sign-provenance.ps1") `
    -InputPath $provenancePath `
    -BundlePath $provenanceBundlePath `
    -KeyReference $ProvenanceKeyReference `
    -VerificationKey $ProvenanceVerificationKey `
    -CosignPath $CosignPath
& (Join-Path $PSScriptRoot "verify-release.ps1") `
    -InputPath $resolvedInput `
    -ExpectedCertificateThumbprint $CertificateThumbprint `
    -ProvenancePath $provenancePath `
    -ProvenanceBundlePath $provenanceBundlePath `
    -ProvenanceVerificationKey $ProvenanceVerificationKey `
    -CosignPath $CosignPath `
    -SignToolTimeoutSeconds $SignToolTimeoutSeconds

$hash = Get-FileHash -LiteralPath $resolvedInput -Algorithm SHA256
Write-Host "Signed and verified $resolvedInput"
Write-Host "SHA256 $($hash.Hash)"
Write-Host "Signed provenance $provenanceBundlePath"
