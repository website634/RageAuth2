[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputPath,

    [Parameter(Mandatory)]
    [string]$BundlePath,

    [Parameter(Mandatory)]
    [string]$KeyReference,

    [Parameter(Mandatory)]
    [string]$VerificationKey,

    [string]$CosignPath = ""
)

$ErrorActionPreference = "Stop"
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$resolvedBundle = [System.IO.Path]::GetFullPath($BundlePath)
if (
    $KeyReference -notmatch
        "^(?:awskms|azurekms|gcpkms|hashivault|pkcs11|sk)[:/]"
) {
    throw "The provenance signing key must be protected by a KMS, HSM, or hardware token."
}

if ($CosignPath) {
    $cosign = Get-Item -LiteralPath $CosignPath -ErrorAction Stop
} else {
    $cosign = Get-Command cosign.exe -ErrorAction SilentlyContinue
    if (-not $cosign) {
        $cosign = Get-Command cosign -ErrorAction SilentlyContinue
    }
}
if (-not $cosign) {
    throw "Cosign is required to sign release provenance."
}
$cosignExecutable = if ($cosign.Source) { $cosign.Source } else { $cosign.FullName }

& $cosignExecutable sign-blob `
    --yes `
    --key $KeyReference `
    --bundle $resolvedBundle `
    $resolvedInput
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $resolvedBundle)) {
    throw "Cosign failed to create the provenance signature bundle."
}

& (Join-Path $PSScriptRoot "verify-provenance.ps1") `
    -InputPath $resolvedInput `
    -BundlePath $resolvedBundle `
    -VerificationKey $VerificationKey `
    -CosignPath $cosignExecutable

Write-Host "Signed provenance bundle: $resolvedBundle"
