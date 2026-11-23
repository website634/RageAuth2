param(
    [string]$SourceRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$OutputRoot = (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\single-host-bundle'),
    [string]$BundlePath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\rageauth-v2-single-host-bundle.tar')
)

$ErrorActionPreference = 'Stop'
$sourceRootResolved = (Resolve-Path -LiteralPath $SourceRoot).Path
$outputRootResolved = [System.IO.Path]::GetFullPath($OutputRoot)
$allowedBuildRoot = [System.IO.Path]::GetFullPath((Join-Path $sourceRootResolved 'build'))
if (-not $outputRootResolved.StartsWith($allowedBuildRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputRoot must be a child of the hardening-v2 build directory.'
}
$bundlePathResolved = [System.IO.Path]::GetFullPath($BundlePath)
if (-not $bundlePathResolved.StartsWith($allowedBuildRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'BundlePath must be a child of the hardening-v2 build directory.'
}
if ($bundlePathResolved.StartsWith($outputRootResolved + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'BundlePath must not be inside OutputRoot.'
}
$OutputRoot = $outputRootResolved
$BundlePath = $bundlePathResolved
$gatewayRoot = Join-Path $sourceRootResolved 'gateway'
$sdkRoot = Join-Path $sourceRootResolved 'sdk'
$deployRoot = Join-Path $sourceRootResolved 'deploy'
$normalizedTarOptions = @(
    '--format', 'ustar',
    '--mtime', '2020-01-01 00:00:00',
    '--uid', '0', '--gid', '0', '--uname', 'root', '--gname', 'root'
)
if (-not (Test-Path -LiteralPath (Join-Path $gatewayRoot 'Dockerfile') -PathType Leaf)) {
    throw 'Gateway Dockerfile is missing.'
}
if (-not (Test-Path -LiteralPath (Join-Path $sdkRoot 'CMakeLists.txt') -PathType Leaf)) {
    throw 'C++ SDK CMake project is missing.'
}

if (Test-Path -LiteralPath $OutputRoot) {
    Remove-Item -LiteralPath $OutputRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputRoot | Out-Null
$candidateRoot = Join-Path $OutputRoot 'candidate'
$candidateGateway = Join-Path $candidateRoot 'gateway'
New-Item -ItemType Directory -Path $candidateGateway | Out-Null

foreach ($name in @('Dockerfile', '.dockerignore', 'package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'tsconfig.json')) {
    Copy-Item -LiteralPath (Join-Path $gatewayRoot $name) -Destination $candidateGateway
}
Copy-Item -LiteralPath (Join-Path $gatewayRoot 'src') -Destination $candidateGateway -Recurse
$candidateSdk = Join-Path $candidateRoot 'sdk'
Copy-Item -LiteralPath $sdkRoot -Destination $candidateSdk -Recurse

$deploymentRoot = Join-Path $OutputRoot 'deployment'
New-Item -ItemType Directory -Path $deploymentRoot | Out-Null
$deploymentFiles = @(
    'build-sign-v2-single-host-image.sh',
    'deploy-v2-single-host.sh',
    'docker-compose.v2-single-host.yml',
    'install-v2-build-tools.sh',
    'nginx-v2-single-host-location.conf',
    'nginx-v2-single-host-upstream.conf',
    'preflight-v2-single-host.sh',
    'prepare-v2-single-host-source.sh',
    'provision-v2-single-host.sh',
    'rollback-v2-single-host.sh',
    'single-host-audit.env.example',
    'single-host-core-adapter.env.example',
    'single-host-edge-nginx.conf',
    'single-host-v1-bridge-nginx.conf',
    'single-host-gateway.env.example',
    'single-host-signer.env.example',
    'validate-v2-dockerfile-base-pins.sh',
    'verify-v2-single-host-image.sh'
)
foreach ($name in $deploymentFiles) {
    Copy-Item -LiteralPath (Join-Path $deployRoot $name) -Destination $deploymentRoot
}

$archive = Join-Path $OutputRoot 'rageauth-v2-source-candidate.tar'
& tar.exe -cf $archive @normalizedTarOptions -C $candidateRoot .
if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the source candidate archive.'
}
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $OutputRoot 'rageauth-v2-source-candidate.sha256') -Value $hash -Encoding ascii -NoNewline

Get-ChildItem -LiteralPath $OutputRoot -Recurse -File | ForEach-Object {
    if ($_.Extension -in @('.env', '.pem', '.key') -or $_.Name -like 'id_ed25519*') {
        throw "Forbidden file entered the deployment bundle: $($_.FullName)"
    }
}

if (Test-Path -LiteralPath $BundlePath) {
    Remove-Item -LiteralPath $BundlePath -Force
}
$bundleHashPath = "$BundlePath.sha256"
if (Test-Path -LiteralPath $bundleHashPath) {
    Remove-Item -LiteralPath $bundleHashPath -Force
}
& tar.exe -cf $BundlePath @normalizedTarOptions -C $OutputRoot .
if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the complete single-host deployment bundle.'
}
$bundleHash = (Get-FileHash -LiteralPath $BundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath $bundleHashPath -Value $bundleHash -Encoding ascii -NoNewline

[pscustomobject]@{
    SourceArchive = $archive
    SourceSha256 = $hash
    Deployment = $deploymentRoot
    Bundle = $BundlePath
    BundleSha256 = $bundleHash
}
