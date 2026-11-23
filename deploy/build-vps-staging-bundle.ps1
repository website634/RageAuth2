[CmdletBinding()]
param(
    [string]$SourceArchive,
    [string]$OutputArchive,

    [ValidatePattern("^[0-9a-fA-F]{64}$")]
    [string]$ExpectedSourceSha256 = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $SourceArchive) {
    $SourceArchive = Join-Path $repoRoot "release\RageAuth-v2-RC5.1-nondeployed-source.zip"
}
if (-not $OutputArchive) {
    $OutputArchive = Join-Path $repoRoot "release\RageAuth-v2-RC5.1-vps-staging-bundle.zip"
}

$buildParent = Join-Path $repoRoot "build"
$bundleRoot = Join-Path $buildParent "vps-staging-bundle-rc5.1"
$resolvedBuildParent = [IO.Path]::GetFullPath($buildParent)
$resolvedBundleRoot = [IO.Path]::GetFullPath($bundleRoot)
if (-not $resolvedBundleRoot.StartsWith(
    $resolvedBuildParent + [IO.Path]::DirectorySeparatorChar,
    [StringComparison]::OrdinalIgnoreCase
)) {
    throw "Bundle path escaped the repository build directory"
}

if (Test-Path -LiteralPath $bundleRoot) {
    Remove-Item -LiteralPath $bundleRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $bundleRoot | Out-Null
New-Item -ItemType Directory -Path (Join-Path $bundleRoot "source") | Out-Null

$expectedSourceHash = $ExpectedSourceSha256.ToLowerInvariant()
if (-not $expectedSourceHash) {
    throw "ExpectedSourceSha256 is required; obtain it from the reviewed RC5.1 source package checksum"
}
$sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $SourceArchive).Hash.ToLowerInvariant()
if ($sourceHash -ne $expectedSourceHash) {
    throw "RC5.1 source archive hash mismatch: $sourceHash"
}

Expand-Archive `
    -LiteralPath $SourceArchive `
    -DestinationPath (Join-Path $bundleRoot "source")

$deploymentFiles = @(
    "docker-compose.v2-staging.yml",
    "prepare-v2-staging-root.sh",
    "provision-v2-staging.sh",
    "install-v2-staging-route.sh",
    "validate-v2-staging.sh",
    "check-v2-internal.sh",
    "check-v2-final.sh",
    "rollback-v2-staging.sh",
    "nginx-v2-staging-upstream.conf",
    "nginx-v2-staging-location.conf",
    "README.md"
)
foreach ($name in $deploymentFiles) {
    Copy-Item `
        -LiteralPath (Join-Path $PSScriptRoot $name) `
        -Destination (Join-Path $bundleRoot $name)
}

$manifestPath = Join-Path $bundleRoot "BUNDLE-SHA256SUMS.txt"
$bundleUri = [Uri]($bundleRoot.TrimEnd("\") + "\")
$manifestLines = Get-ChildItem -LiteralPath $bundleRoot -Recurse -File |
    Where-Object FullName -ne $manifestPath |
    Sort-Object FullName |
    ForEach-Object {
        $relative = [Uri]::UnescapeDataString(
            $bundleUri.MakeRelativeUri([Uri]$_.FullName).ToString()
        )
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
        "$hash  $relative"
    }
[IO.File]::WriteAllLines($manifestPath, $manifestLines, [Text.ASCIIEncoding]::new())

$resolvedOutput = [IO.Path]::GetFullPath($OutputArchive)
$resolvedRelease = [IO.Path]::GetFullPath((Join-Path $repoRoot "release"))
if (-not $resolvedOutput.StartsWith(
    $resolvedRelease + [IO.Path]::DirectorySeparatorChar,
    [StringComparison]::OrdinalIgnoreCase
)) {
    throw "Output archive must remain inside the repository release directory"
}
if (Test-Path -LiteralPath $OutputArchive) {
    Remove-Item -LiteralPath $OutputArchive -Force
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open(
    $OutputArchive,
    [IO.Compression.ZipArchiveMode]::Create
)
try {
    Get-ChildItem -LiteralPath $bundleRoot -Recurse -File |
        Sort-Object FullName |
        ForEach-Object {
            $entryName = [Uri]::UnescapeDataString(
                $bundleUri.MakeRelativeUri([Uri]$_.FullName).ToString()
            )
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $_.FullName,
                $entryName,
                [IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
}
finally {
    $zip.Dispose()
}
$bundleHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $OutputArchive).Hash.ToLowerInvariant()

Write-Output "BUNDLE=$OutputArchive"
Write-Output "SHA256=$bundleHash"
Write-Output "FILES=$($manifestLines.Count)"
