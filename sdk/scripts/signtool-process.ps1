function ConvertTo-RageAuthWindowsArgument {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [Parameter(Mandatory)]
        [string]$Argument
    )

    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') {
        return $Argument
    }

    $builder = [System.Text.StringBuilder]::new()
    $null = $builder.Append('"')
    $backslashCount = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') {
            $backslashCount++
            continue
        }
        if ($character -eq '"') {
            $null = $builder.Append('\' * (($backslashCount * 2) + 1))
            $null = $builder.Append('"')
            $backslashCount = 0
            continue
        }
        if ($backslashCount -gt 0) {
            $null = $builder.Append('\' * $backslashCount)
            $backslashCount = 0
        }
        $null = $builder.Append($character)
    }
    if ($backslashCount -gt 0) {
        $null = $builder.Append('\' * ($backslashCount * 2))
    }
    $null = $builder.Append('"')
    return $builder.ToString()
}

function Invoke-RageAuthSignTool {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SignToolPath,

        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [Parameter(Mandatory)]
        [ValidateRange(10, 600)]
        [int]$TimeoutSeconds,

        [Parameter(Mandatory)]
        [string]$Operation
    )

    $resolvedSignTool = (Resolve-Path -LiteralPath $SignToolPath).Path
    $argumentLine = (
        $Arguments |
        ForEach-Object { ConvertTo-RageAuthWindowsArgument -Argument $_ }
    ) -join " "
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $resolvedSignTool
    $startInfo.Arguments = $argumentLine
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo

    try {
        if (-not $process.Start()) {
            throw "$Operation could not start SignTool."
        }
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try {
                $process.Kill()
                $process.WaitForExit()
            } catch {
                # Preserve the timeout as the primary release failure.
            }
            throw "$Operation timed out after $TimeoutSeconds seconds."
        }
        $process.WaitForExit()
        $process.Refresh()
        $exitCode = $process.ExitCode
        if ($null -eq $exitCode) {
            throw "$Operation completed without reporting an exit code."
        }
        if ($exitCode -ne 0) {
            throw "$Operation failed with exit code $exitCode."
        }
    } finally {
        $process.Dispose()
    }
}
