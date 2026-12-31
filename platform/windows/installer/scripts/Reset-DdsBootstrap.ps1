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

    If node-data\ holds the domain key (domain_key.bin), the wipe needs a
    separate yes: -DeleteDomainKey, or typing DELETE KEY at the prompt.
    Without that key nobody can revoke a machine or make new provision
    bundles for the domain again, and it cannot be recreated. -Force alone
    therefore stops before it touches anything.

    Self-elevates via UAC if not already running as Administrator.

    Exit codes: 0 = wiped; 3 = nothing was changed (cancelled, or refused
    because of the domain key); 4 = some files could not be removed (they are
    listed); 1 = another error.

.PARAMETER Force
    Skip the WIPE confirmation prompt. Does not cover the domain key.

.PARAMETER DeleteDomainKey
    Also delete domain_key.bin if it is on this machine. Make a copy first.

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
$hasDomainKey = Test-Path -LiteralPath (Join-Path $NodeData "domain_key.bin")

Write-Host ""
Write-Host "=== DDS Reset ===" -ForegroundColor Yellow
Write-Host "This will wipe:"
foreach ($p in $statePaths) {
    if (Test-Path $p) { Write-Host "  - $p" }
}
if ($hasDomainKey) {
    # The name is only for the warning: a file that is in use must not stop here.
    $domainName = ''
    try { $domainName = Get-TomlString -Path (Join-Path $NodeData "domain.toml") -Key 'name' } catch { }
    Write-Host ""
    Write-Host (Get-DomainKeyWarning -DomainName $domainName) -ForegroundColor Red
}
Write-Host ""

# The whole domain depends on its key, not just this PC, so -Force alone does
# not cover it. Decided before any service is stopped or file removed.
if ($Force -and $hasDomainKey -and -not $DeleteDomainKey) {
    Write-Host "Refused. Nothing was wiped. Copy domain_key.bin and domain.toml from $NodeData to a safe place, then run this again with -DeleteDomainKey." -ForegroundColor Red
    exit 3
}
if (-not $Force) {
    $confirmed = (Read-Host "Type 'WIPE' to confirm, anything else to cancel") -eq 'WIPE'
    if ($confirmed -and $hasDomainKey -and -not $DeleteDomainKey) {
        $confirmed = (Read-Host "Type 'DELETE KEY' if you have a copy of the domain key and want it deleted here") -eq 'DELETE KEY'
    }
    if (-not $confirmed) {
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
    Write-Host "Reset is NOT complete. These could not be removed: $($left -join ', '). Close the DDS tray agent, restart Windows and run Reset again." -ForegroundColor Red
    if (-not $Force) { Read-Host "Press Enter to close" }
    exit 4
}
Write-Host "Reset complete. Open the DDS Console to create or join a domain." -ForegroundColor Green
exit 0
