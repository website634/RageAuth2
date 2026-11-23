[CmdletBinding()]
param(
    [string]$InputPath = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",

    [ValidateRange(10, 120)]
    [int]$SignToolTimeoutSeconds = 30
)

$ErrorActionPreference = "Stop"
$sdkRoot = Split-Path -Parent $PSScriptRoot
$repositoryRoot = Split-Path -Parent $sdkRoot
if (-not $InputPath) {
    $InputPath = Join-Path `
        $repositoryRoot `
        "build\sdk-rc4\Release\rageauth-v2-example.exe"
}
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$temporaryRoot = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ("rageauth-release-pipeline-" + [Guid]::NewGuid().ToString("N"))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$certificate = $null
. (Join-Path $PSScriptRoot "signtool-process.ps1")

try {
    $testExecutable = Join-Path $temporaryRoot "rageauth-v2-release-test.exe"
    Copy-Item -LiteralPath $resolvedInput -Destination $testExecutable
    $unsignedHash = (
        Get-FileHash -LiteralPath $testExecutable -Algorithm SHA256
    ).Hash.ToLowerInvariant()
    $startedAt = [DateTimeOffset]::UtcNow.AddMinutes(-1)

    $mockCosign = Join-Path $temporaryRoot "cosign-mock.cmd"
    [System.IO.File]::WriteAllText(
        $mockCosign,
        @'
@echo off
setlocal
:loop
if "%~1"=="" exit /b 0
if /I "%~1"=="--bundle" goto bundle
shift
goto loop
:bundle
shift
>"%~1" echo {"test_bundle":true}
shift
goto loop
'@,
        [System.Text.Encoding]::ASCII
    )

    $certificate = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=RageAuth Release Pipeline Test" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -KeyExportPolicy NonExportable `
        -NotAfter (Get-Date).AddDays(2)
    $publicCertificate = Join-Path $temporaryRoot "release-test.cer"
    Export-Certificate `
        -Cert $certificate `
        -FilePath $publicCertificate `
        -Force | Out-Null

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
            $certificate.Thumbprint,
            "/fd",
            "SHA256",
            "/tr",
            $TimestampUrl,
            "/td",
            "SHA256",
            "/v",
            $testExecutable
        ) `
        -TimeoutSeconds $SignToolTimeoutSeconds `
        -Operation "Release-pipeline test signing"

    $signature = Get-AuthenticodeSignature -LiteralPath $testExecutable
    if (
        -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint -or
        -not $signature.TimeStamperCertificate
    ) {
        throw "The test executable does not contain the expected signer and timestamp."
    }

    $signedHash = (
        Get-FileHash -LiteralPath $testExecutable -Algorithm SHA256
    ).Hash.ToLowerInvariant()
    if ($signedHash -eq $unsignedHash) {
        throw "Authenticode signing did not change the executable digest."
    }
    $provenancePath = "$testExecutable.intoto.json"
    $provenanceBundlePath = "$provenancePath.sigstore.json"
    & (Join-Path $PSScriptRoot "generate-provenance.ps1") `
        -ArtifactPath $testExecutable `
        -OutputPath $provenancePath `
        -BuildStartedAt $startedAt `
        -SourceUri "https://example.invalid/rageauth-v2.git" `
        -SourceRevision ("1" * 40) `
        -RequireSourceIdentity
    & (Join-Path $PSScriptRoot "sign-provenance.ps1") `
        -InputPath $provenancePath `
        -BundlePath $provenanceBundlePath `
        -KeyReference "pkcs11:test-release-pipeline" `
        -VerificationKey "test-verification-key" `
        -CosignPath $mockCosign
    $provenance = Get-Content `
        -LiteralPath $provenancePath `
        -Raw |
        ConvertFrom-Json -ErrorAction Stop
    if (
        $provenance.subject.Count -ne 1 -or
        $provenance.subject[0].digest.sha256 -ne $signedHash -or
        $provenance.predicate.buildDefinition.resolvedDependencies.Count -ne 1
    ) {
        throw "Provenance was not generated from the final signed bytes."
    }

    $releaseScript = Get-Content `
        -LiteralPath (Join-Path $PSScriptRoot "sign-release.ps1") `
        -Raw
    $signIndex = $releaseScript.IndexOf(
        '-Operation "Authenticode signing"',
        [System.StringComparison]::Ordinal
    )
    $generateIndex = $releaseScript.IndexOf(
        '"generate-provenance.ps1"',
        [System.StringComparison]::Ordinal
    )
    $provenanceSignIndex = $releaseScript.IndexOf(
        '"sign-provenance.ps1"',
        [System.StringComparison]::Ordinal
    )
    $releaseVerifyIndex = $releaseScript.IndexOf(
        '"verify-release.ps1"',
        [System.StringComparison]::Ordinal
    )
    if (
        $signIndex -lt 0 -or
        $generateIndex -le $signIndex -or
        $provenanceSignIndex -le $generateIndex -or
        $releaseVerifyIndex -le $provenanceSignIndex
    ) {
        throw "The production release script no longer signs before provenance."
    }

    Write-Host "RELEASE_PIPELINE_ORDERING_OK"
    Write-Host "Unsigned SHA256: $unsignedHash"
    Write-Host "Signed SHA256:   $signedHash"
} finally {
    if ($certificate) {
        & certutil.exe `
            -user `
            -delstore `
            My `
            $certificate.Thumbprint 2>&1 | Out-Null
    }
    if ([System.IO.Directory]::Exists($temporaryRoot)) {
        [System.IO.Directory]::Delete($temporaryRoot, $true)
    }
}
