[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ArtifactPath,

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [Parameter(Mandatory)]
    [DateTimeOffset]$BuildStartedAt,

    [string]$SourceUri = $env:RAGEAUTH_SOURCE_URI,
    [string]$SourceRevision = $env:RAGEAUTH_SOURCE_REVISION,

    [switch]$RequireSourceIdentity
)

$ErrorActionPreference = "Stop"
$artifact = (Resolve-Path -LiteralPath $ArtifactPath).Path
$output = [System.IO.Path]::GetFullPath($OutputPath)
$artifactHash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
$completedAt = [DateTimeOffset]::UtcNow

if (-not $SourceRevision) {
    $git = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($git) {
        $previousErrorAction = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $candidateRevision = & $git.Source rev-parse --verify HEAD 2>$null
        $gitExitCode = $LASTEXITCODE
        $ErrorActionPreference = $previousErrorAction
        if ($gitExitCode -eq 0 -and $candidateRevision) {
            $SourceRevision = ([string]$candidateRevision).Trim()
        } else {
            $SourceRevision = ""
        }
    }
}
if ($SourceRevision -and $SourceRevision -notmatch "^[0-9a-fA-F]{40,64}$") {
    throw "SourceRevision must be a full Git commit digest."
}
if (
    $RequireSourceIdentity -and
    (
        [string]::IsNullOrWhiteSpace($SourceUri) -or
        [string]::IsNullOrWhiteSpace($SourceRevision)
    )
) {
    throw "SourceUri and SourceRevision are required for release provenance."
}
if ($SourceUri) {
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
}

$resolvedDependencies = @()
if ($SourceUri -and $SourceRevision) {
    $resolvedDependencies += [ordered]@{
        uri = $SourceUri
        digest = [ordered]@{ gitCommit = $SourceRevision.ToLowerInvariant() }
    }
}

$statement = [ordered]@{
    "_type" = "https://in-toto.io/Statement/v1"
    subject = @(
        [ordered]@{
            name = [System.IO.Path]::GetFileName($artifact)
            digest = [ordered]@{ sha256 = $artifactHash }
        }
    )
    predicateType = "https://slsa.dev/provenance/v1"
    predicate = [ordered]@{
        buildDefinition = [ordered]@{
            buildType = "https://rageauth.app/build-types/windows-cmake/v1"
            externalParameters = [ordered]@{
                configuration = "Release"
                architecture = "x64"
                source = $SourceUri
            }
            internalParameters = [ordered]@{}
            resolvedDependencies = $resolvedDependencies
        }
        runDetails = [ordered]@{
            builder = [ordered]@{
                id = "https://rageauth.app/builders/windows-msvc-v1"
            }
            metadata = [ordered]@{
                invocationId = [Guid]::NewGuid().ToString()
                startedOn = $BuildStartedAt.UtcDateTime.ToString("O")
                finishedOn = $completedAt.UtcDateTime.ToString("O")
            }
        }
    }
}

$directory = Split-Path -Parent $output
if ($directory -and -not (Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}
$json = $statement | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText(
    $output,
    $json + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false)
)
Write-Host "Generated unsigned SLSA-format provenance: $output"
Write-Host "The release service must sign and publish this statement with the artifact."
