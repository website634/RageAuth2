[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputPath
)

$ErrorActionPreference = "Stop"
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
if ([System.IO.Path]::GetExtension($resolvedInput) -ne ".exe") {
    throw "Binary hardening verification currently supports Windows executables."
}

$dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if (-not $dumpbin) {
    $dumpbin = Get-ChildItem `
        -LiteralPath "${env:ProgramFiles}\Microsoft Visual Studio" `
        -Filter dumpbin.exe `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Where-Object {
            $_.FullName -match "\\bin\\Hostx64\\x64\\dumpbin\.exe$"
        } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
}
if (-not $dumpbin) {
    throw "The x64 Visual Studio dumpbin.exe tool was not found."
}

$dumpbinPath = if ($dumpbin.Source) {
    $dumpbin.Source
} else {
    $dumpbin.FullName
}
$output = (& $dumpbinPath /headers /loadconfig $resolvedInput 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin failed while inspecting the release executable."
}

$requiredPatterns = [ordered]@{
    "x64 machine" = "(?im)^\s*8664 machine \(x64\)\s*$"
    "high-entropy ASLR" = "(?im)^\s*High Entropy Virtual Addresses\s*$"
    "ASLR" = "(?im)^\s*Dynamic base\s*$"
    "DEP" = "(?im)^\s*NX compatible\s*$"
    "Control Flow Guard" = "(?im)^\s*Control Flow Guard\s*$"
    "CET compatibility" = "(?im)^\s*CET compatible\s*$"
    "CFG instrumentation" = "(?im)^\s*[1-9A-F][0-9A-F]* Guard CF function count\s*$"
    "EH continuation protection" = "(?im)^\s*[1-9A-F][0-9A-F]* Guard EH continuation count\s*$"
}
foreach ($control in $requiredPatterns.GetEnumerator()) {
    if ($output -notmatch $control.Value) {
        throw "Release executable is missing required mitigation: $($control.Key)."
    }
}

[pscustomobject]@{
    Path = $resolvedInput
    Architecture = "x64"
    HighEntropyASLR = $true
    DEP = $true
    ControlFlowGuard = $true
    CET = $true
    EHContinuationGuard = $true
}
