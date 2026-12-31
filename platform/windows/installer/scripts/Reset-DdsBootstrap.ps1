<#
.SYNOPSIS
    Wipe DDS provisioning state on the local machine so the wizard can
    restart bootstrap from a clean slate.

.DESCRIPTION
    Stops the three DDS services, deletes node-data\, node_key.bin,
    dds.toml, the bootstrap resume marker and what DDS noted about the domain
    in the registry, and puts the unconfigured node.toml back so this PC can
    join or create a domain again. Leaves the MSI's installed binaries,
    services, and DACL alone — only the per-domain identity is removed.

    Intended to be invoked from the Onboarding Wizard's "Discard and
    restart" button when the user has a half-completed bootstrap state.

    Self-elevates via UAC if not already running as Administrator.

.PARAMETER Force
    Skip the confirmation prompt. Not enough on its own when this PC holds
    the domain signing key; see -DeleteDomainKey.

.PARAMETER DeleteDomainKey
    With -Force: also wipe the domain signing key (domain_key.bin). Without a
    backup of it no PC can be added to or revoked from the domain any more.

.PARAMETER InstallRoot
    DDS install dir. Defaults to "C:\Program Files\DDS".

.PARAMETER DataRoot
    DDS data dir. Defaults to "C:\ProgramData\DDS".

.OUTPUTS
    Exit code 0 = everything removed, 1 = failed or incomplete, 3 = cancelled
    before anything was changed.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$DeleteDomainKey,
    [string]$InstallRoot = "C:\Program Files\DDS",
    [string]$DataRoot    = "C:\ProgramData\DDS"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")

# ── Self-elevate ─────────────────────────────────────────────────
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal $identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath)
    $argList += @("-InstallRoot", $InstallRoot, "-DataRoot", $DataRoot)
    if ($Force)           { $argList += "-Force" }
    if ($DeleteDomainKey) { $argList += "-DeleteDomainKey" }
    $elevated = Start-Process powershell.exe -Verb RunAs -ArgumentList (Join-ProcessArguments $argList) -Wait -PassThru
    exit $elevated.ExitCode
}

trap {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    if (-not $Force) { Read-Host "Press Enter to close" }
    exit 1
}

$NodeData     = Join-Path $DataRoot "node-data"
$statePaths   = Get-DdsStatePaths -InstallRoot $InstallRoot -DataRoot $DataRoot
$hasDomainKey = Test-Path (Join-Path $NodeData "domain_key.bin")
$domainName   = Get-TomlString -Path (Join-Path $NodeData "domain.toml") -Key 'name'

Write-Host ""
Write-Host "=== DDS Reset ===" -ForegroundColor Yellow
Write-Host "This will wipe:"
foreach ($p in $statePaths) {
    if (Test-Path $p) { Write-Host "  - $p" }
}
if ($hasDomainKey) {
    Write-Host ""
    Write-Host (Get-DomainKeyWarning -DomainName $domainName) -ForegroundColor Red
}
Write-Host ""

if ($Force -and $hasDomainKey -and -not $DeleteDomainKey) {
    throw "Nothing was wiped. This PC holds the domain signing key. Back it up, then run Reset again with -Force -DeleteDomainKey."
}
if (-not $Force) {
    $expected = if ($hasDomainKey -and $domainName) { $domainName } else { 'WIPE' }
    $resp = Read-Host "Type '$expected' to confirm, anything else to cancel"
    if ($resp -ne $expected) {
        Write-Host "Cancelled. Nothing on this PC was changed." -ForegroundColor Cyan
        exit 3
    }
}

Write-Host "Stopping services..." -ForegroundColor Yellow
$stillRunning = @(Stop-DdsServices)

Write-Host "Removing state..." -ForegroundColor Yellow
$left = @(Remove-DdsState -Paths $statePaths)
$left += @($stillRunning | ForEach-Object { "service $_ (still running)" })
# The template replaces only a node.toml that is really gone; one that could
# not be deleted is reported below.
$nodeToml = Join-Path $InstallRoot "config\node.toml"
if (-not (Test-Path $nodeToml) -and -not (Restore-NodeTomlTemplate -InstallRoot $InstallRoot)) {
    Write-Host "  The node.toml template is missing. Reinstall DDS before you join or create a domain." -ForegroundColor Yellow
}

$left += @(Remove-DdsRegistryState)

if ($left.Count -gt 0) {
    throw "Reset is NOT complete. These could not be removed: $($left -join ', '). Close the DDS tray agent, restart Windows and run Reset again."
}
Write-Host "Reset complete. Open the DDS Console to create or join a domain." -ForegroundColor Green
exit 0
