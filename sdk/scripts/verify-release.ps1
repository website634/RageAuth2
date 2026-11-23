[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputPath,

    [Parameter(Mandatory)]
    [ValidatePattern("^[0-9A-Fa-f]{40}$")]
    [string]$ExpectedCertificateThumbprint,

    [Parameter(Mandatory)]
    [string]$ProvenancePath,

    [Parameter(Mandatory)]
    [string]$ProvenanceBundlePath,

    [Parameter(Mandatory)]
    [string]$ProvenanceVerificationKey,

    [string]$CosignPath = "",

    [ValidateRange(10, 600)]
    [int]$SignToolTimeoutSeconds = 120
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "signtool-process.ps1")
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$signature = Get-AuthenticodeSignature -LiteralPath $resolvedInput
if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate) {
    throw "The executable does not have a valid Authenticode signature."
}
$expectedThumbprint = $ExpectedCertificateThumbprint.ToUpperInvariant()
if (
    $signature.SignerCertificate.Thumbprint.ToUpperInvariant() -ne
        $expectedThumbprint
) {
    throw "The executable was signed by an unexpected certificate."
}
if (-not $signature.TimeStamperCertificate) {
    throw "The executable does not contain a trusted timestamp signature."
}
$codeSigningEku = $signature.SignerCertificate.EnhancedKeyUsageList |
    Where-Object { $_.ObjectId.Value -eq "1.3.6.1.5.5.7.3.3" }
if (-not $codeSigningEku) {
    throw "The signer certificate is not authorized for code signing."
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
    -Arguments @("verify", "/pa", "/all", "/v", $resolvedInput) `
    -TimeoutSeconds $SignToolTimeoutSeconds `
    -Operation "Authenticode trust verification"

$hash = Get-FileHash -LiteralPath $resolvedInput -Algorithm SHA256
$resolvedProvenance = (Resolve-Path -LiteralPath $ProvenancePath).Path
$provenance = Get-Content -LiteralPath $resolvedProvenance -Raw |
    ConvertFrom-Json -ErrorAction Stop
$subjects = @($provenance.subject)
if (
    $provenance._type -ne "https://in-toto.io/Statement/v1" -or
    $provenance.predicateType -ne "https://slsa.dev/provenance/v1" -or
    $subjects.Count -ne 1 -or
    $subjects[0].name -ne [System.IO.Path]::GetFileName($resolvedInput) -or
    $subjects[0].digest.sha256 -ne $hash.Hash.ToLowerInvariant() -or
    $provenance.predicate.buildDefinition.resolvedDependencies.Count -ne 1
) {
    throw "Release provenance does not describe the final signed executable."
}
& (Join-Path $PSScriptRoot "verify-provenance.ps1") `
    -InputPath $resolvedProvenance `
    -BundlePath $ProvenanceBundlePath `
    -VerificationKey $ProvenanceVerificationKey `
    -CosignPath $CosignPath

[pscustomobject]@{
    Path = $resolvedInput
    Signer = $signature.SignerCertificate.Subject
    Thumbprint = $signature.SignerCertificate.Thumbprint
    TimestampSigner = $signature.TimeStamperCertificate.Subject
    Status = $signature.Status
    SHA256 = $hash.Hash
    Provenance = $resolvedProvenance
    ProvenanceBundle = (Resolve-Path -LiteralPath $ProvenanceBundlePath).Path
}
