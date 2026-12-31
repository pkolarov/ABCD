<#
.SYNOPSIS
    Checks all PowerShell scripts of platform\windows and runs their tests.

.DESCRIPTION
    Run it with Windows PowerShell 5.1 (powershell.exe), the version these
    scripts meet on a customer PC:

      powershell -NoProfile -ExecutionPolicy Bypass -File platform\windows\installer\Test-Scripts.ps1

    Checks every *.ps1:
      * it parses without errors;
      * a file with non-ASCII characters starts with a byte-order mark.
        Without one, 5.1 reads it as Windows-1252, where a dash inside a
        string can end the string.
    Then runs every scripts\*.Tests.ps1 in its own process.

    Exit code is 0 only if everything passed.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$windowsDir = Split-Path -Parent $PSScriptRoot
$problems   = @()

foreach ($file in @(Get-ChildItem -Path $windowsDir -Filter '*.ps1' -Recurse -File)) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    foreach ($err in @($errors)) {
        $problems += "$($file.FullName):$($err.Extent.StartLineNumber): $($err.Message)"
    }
    $bytes  = [IO.File]::ReadAllBytes($file.FullName)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if (-not $hasBom -and @($bytes | Where-Object { $_ -gt 127 } | Select-Object -First 1).Count -gt 0) {
        $problems += "$($file.FullName): has non-ASCII characters but no byte-order mark. Save it as UTF-8 with BOM."
    }
}

$tests = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'scripts') -Filter '*.Tests.ps1' -File | Sort-Object Name)
if ($tests.Count -eq 0) { $problems += 'No *.Tests.ps1 found.' }
foreach ($test in $tests) {
    Write-Host ""
    Write-Host "=== $($test.Name) ==="
    & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $test.FullName
    if ($LASTEXITCODE -ne 0) { $problems += "$($test.Name) failed (exit $LASTEXITCODE)." }
}

Write-Host ""
if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "FAIL  $_" -ForegroundColor Red }
    exit 1
}
Write-Host "All scripts parse and all $($tests.Count) test files passed." -ForegroundColor Green
exit 0
