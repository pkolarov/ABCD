<#
.SYNOPSIS
    Saves the domain signing key before DDS is uninstalled.

.DESCRIPTION
    Run by the MSI (as SYSTEM) before the uninstall deletes
    %ProgramData%\DDS. On a PC that holds domain_key.bin it copies the key to
    %ProgramData%\DDS-domain-key-<domain>-<time>, a folder only Administrators
    can open. On every other PC it does nothing.

    Losing the key means that no PC can ever be added to or revoked from that
    domain again, and "Uninstall" gives no chance to say so.

.PARAMETER DataRoot
    DDS data dir. Defaults to "C:\ProgramData\DDS".
#>
[CmdletBinding()]
param(
    [string]$DataRoot = "C:\ProgramData\DDS"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")

try {
    $saved = Backup-DomainKey -DataRoot $DataRoot
} catch {
    Write-Host "Error: The domain signing key could not be saved. $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
if ($saved) { Write-Host "The domain signing key was saved to $saved" -ForegroundColor Green }
else        { Write-Host "This PC does not hold a domain signing key. Nothing to save." }
exit 0
