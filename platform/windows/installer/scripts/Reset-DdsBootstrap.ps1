<#
.SYNOPSIS
    Wipe DDS provisioning state on the local machine so the wizard can
    restart bootstrap from a clean slate.

.DESCRIPTION
    Stops the three DDS services, deletes node-data\, node_key.bin,
    node.toml, and the bootstrap resume marker. Leaves the MSI's installed
    binaries, services, and DACL alone — only the per-domain identity is
    removed.

    Intended to be invoked from the Onboarding Wizard's "Discard and
    restart" button when the user has a half-completed bootstrap state.

    If node-data\ holds the domain key (domain_key.bin), the wipe needs a
    separate yes: -DeleteDomainKey, or typing DELETE KEY at the prompt.
    Without that key nobody can revoke a machine or make new provision
    bundles for the domain again, and it cannot be recreated. -Force alone
    therefore stops before it touches anything.

    Self-elevates via UAC if not already running as Administrator.

    Exit codes: 0 = wiped, or the operator cancelled at a prompt;
    3 = refused, the domain key is here and -DeleteDomainKey was not given;
    4 = some files could not be removed (they are listed).

.PARAMETER Force
    Skip the WIPE confirmation prompt. Does not cover the domain key.

.PARAMETER DeleteDomainKey
    Also delete domain_key.bin if it is on this machine. Make a copy first.

.PARAMETER InstallRoot
    DDS install dir. Defaults to "C:\Program Files\DDS".

.PARAMETER DataRoot
    DDS data dir. Defaults to "C:\ProgramData\DDS".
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

# ── Self-elevate ─────────────────────────────────────────────────
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal $identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($Force)           { $argList += "-Force" }
    if ($DeleteDomainKey) { $argList += "-DeleteDomainKey" }
    $argList += @("-InstallRoot", "`"$($InstallRoot.TrimEnd('\'))`"", "-DataRoot", "`"$($DataRoot.TrimEnd('\'))`"")
    $child = Start-Process powershell.exe -Verb RunAs -ArgumentList $argList -Wait -PassThru
    exit $child.ExitCode
}

$NodeData     = Join-Path $DataRoot    "node-data"
$DomainKey    = Join-Path $NodeData    "domain_key.bin"
$NodeKey      = Join-Path $DataRoot    "node_key.bin"
$Passphrase   = Join-Path $DataRoot    "node-passphrase.dpapi"
$ProvBundle   = Join-Path $DataRoot    "provision.dds"
$ConfigDir    = Join-Path $InstallRoot "config"
$NodeToml     = Join-Path $ConfigDir   "node.toml"
$ResumeMarker = Join-Path $DataRoot    "bootstrap\.in-progress.json"
$JoinEnv      = Join-Path $DataRoot    "join.env"
$BootstrapEnv = Join-Path $DataRoot    "bootstrap.env"

Write-Host ""
Write-Host "=== DDS Reset ===" -ForegroundColor Yellow
Write-Host "This will wipe:"
foreach ($p in @($NodeData, $NodeKey, $Passphrase, $ProvBundle, $NodeToml, $ResumeMarker, $JoinEnv, $BootstrapEnv)) {
    if (Test-Path $p) { Write-Host "  - $p" }
}
Write-Host ""

# The domain key is not just this machine's state: the whole domain depends
# on it. Decide about it before any service is stopped or file removed.
$domainKeyHere = Test-Path -LiteralPath $DomainKey
if ($domainKeyHere) {
    Write-Host "This machine holds the DOMAIN KEY: $DomainKey" -ForegroundColor Red
    Write-Host "Without it nobody can revoke a machine or make new provision bundles for this domain, and it cannot be recreated."
    Write-Host ""
    if ($Force -and -not $DeleteDomainKey) {
        Write-Host "Refused. Nothing was changed. Copy domain_key.bin and domain.toml to a safe place, then run this again with -DeleteDomainKey." -ForegroundColor Red
        exit 3
    }
}

if (-not $Force) {
    $resp = Read-Host "Type 'WIPE' to confirm"
    if ($resp -ne 'WIPE') {
        Write-Host "Aborted." -ForegroundColor Cyan
        exit 0
    }
    if ($domainKeyHere -and -not $DeleteDomainKey) {
        $resp = Read-Host "Type 'DELETE KEY' if you have a copy of the domain key and want it deleted here"
        if ($resp -ne 'DELETE KEY') {
            Write-Host "Aborted. Nothing was changed." -ForegroundColor Cyan
            exit 0
        }
    }
}

Write-Host "Stopping services..." -ForegroundColor Yellow
foreach ($svc in @('DdsPolicyAgent','DdsAuthBridge','DdsNode')) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Stopped') {
        Write-Host "  Stopping $svc..."
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Removing state..." -ForegroundColor Yellow
foreach ($p in @($NodeData)) {
    if (Test-Path $p) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $p }
}
foreach ($p in @($NodeKey, $Passphrase, $ProvBundle, $NodeToml, $ResumeMarker, $JoinEnv, $BootstrapEnv)) {
    if (Test-Path $p) { Remove-Item -Force -ErrorAction SilentlyContinue $p }
}

# Clear the AuthBridge DeviceUrn registry stamp so it doesn't point at a
# now-vanished device URN.
$bridgeKey = 'HKLM:\SOFTWARE\DDS\AuthBridge'
if (Test-Path $bridgeKey) {
    try { Remove-ItemProperty -Path $bridgeKey -Name DeviceUrn -ErrorAction SilentlyContinue } catch { }
}

# The removals above don't stop at a locked file, so look at what is left
# instead of reporting success regardless.
$left = @(@($NodeData, $NodeKey, $Passphrase, $ProvBundle, $NodeToml, $ResumeMarker, $JoinEnv, $BootstrapEnv) |
    Where-Object { Test-Path -LiteralPath $_ })
if ($left.Count -gt 0) {
    Write-Host "Reset NOT complete. Could not remove:" -ForegroundColor Red
    foreach ($p in $left) { Write-Host "  - $p" }
    Write-Host "Close programs that use these files, then run the reset again." -ForegroundColor Red
    exit 4
}

Write-Host "Reset complete. Run the onboarding wizard to bootstrap or join again." -ForegroundColor Green
exit 0
