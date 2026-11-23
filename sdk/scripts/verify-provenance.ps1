[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputPath,

    [Parameter(Mandatory)]
    [string]$BundlePath,

    [Parameter(Mandatory)]
    [string]$VerificationKey,

    [string]$CosignPath = ""
)

$ErrorActionPreference = "Stop"
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$resolvedBundle = (Resolve-Path -LiteralPath $BundlePath).Path
if ([string]::IsNullOrWhiteSpace($VerificationKey)) {
    throw "A provenance verification key is required."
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
    throw "Cosign is required to verify release provenance."
}
$cosignExecutable = if ($cosign.Source) { $cosign.Source } else { $cosign.FullName }

& $cosignExecutable verify-blob `
    --key $VerificationKey `
    --bundle $resolvedBundle `
    $resolvedInput
if ($LASTEXITCODE -ne 0) {
    throw "Cosign provenance verification failed."
}

Write-Host "Verified provenance bundle: $resolvedBundle"
