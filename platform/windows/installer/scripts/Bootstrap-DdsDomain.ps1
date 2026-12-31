<#
.SYNOPSIS
    Bootstrap a brand-new DDS domain on this Windows host.

.DESCRIPTION
    Windows analog of platform/macos/packaging/dds-bootstrap-domain.sh.
    Run after installing the DDS MSI. The MSI installs all binaries and
    registers services in the stopped state; this script:

      1. Creates the domain (init-domain --fido2 — touch your FIDO2 key)
      2. Generates this node's libp2p identity (gen-node-key)
      3. Self-admits this node into the domain (admit)
      4. Generates the provision bundle for sibling nodes
      5. Writes a real node.toml with org_hash + domain section
      6. Starts the DdsNode service and waits for the API
      7. Calls /v1/enroll/device to register this machine
      8. Stamps DeviceUrn + PinnedNodePubkeyB64 into appsettings.json
      9. Starts DdsAuthBridge and DdsPolicyAgent

    Self-elevates via UAC if not already running as Administrator.

.PARAMETER Name
    Domain name (e.g. acme.corp). Prompted if not supplied.

.PARAMETER OrgHash
    Short organization hash for gossip topic partitioning (e.g. acme).
    Prompted if not supplied.

.PARAMETER NoFido2
    Protect the domain key with a passphrase instead of a FIDO2 hardware
    key. The default is FIDO2.

.PARAMETER Force
    Wipe existing DDS state on this machine without asking. Does not cover
    the domain key: if domain_key.bin is here, the script stops (exit 3)
    before it changes anything, unless -DeleteDomainKey is given too.

.PARAMETER DeleteDomainKey
    Also delete the domain_key.bin of the domain this machine has now.
    Without that key nobody can revoke a machine or make new provision
    bundles for that domain again. Make a copy first.

.PARAMETER InstallRoot
    DDS install dir. Defaults to "C:\Program Files\DDS".

.PARAMETER DataRoot
    DDS data dir. Defaults to "C:\ProgramData\DDS".

.OUTPUTS
    Exit code 0 = domain created, 1 = failed, 3 = cancelled by the person
    before anything was changed. DdsConsole.ps1 relies on 3.

.EXAMPLE
    .\Bootstrap-DdsDomain.ps1 -Name acme.corp -OrgHash acme

    Single-prompt flow: type the FIDO2 PIN if your key requires one,
    then touch the key when prompted.
#>
[CmdletBinding()]
param(
    [string]$Name     = "",
    [string]$OrgHash  = "",
    [switch]$NoFido2,
    [switch]$Force,
    [switch]$DeleteDomainKey,
    [string]$InstallRoot = "C:\Program Files\DDS",
    [string]$DataRoot    = "C:\ProgramData\DDS"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")

# ── Self-elevate ─────────────────────────────────────────────────
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal $identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath)
    $argList += @("-InstallRoot", $InstallRoot, "-DataRoot", $DataRoot)
    if ($Name)    { $argList += @("-Name", $Name) }
    if ($OrgHash) { $argList += @("-OrgHash", $OrgHash) }
    if ($NoFido2) { $argList += "-NoFido2" }
    if ($Force)   { $argList += "-Force" }
    if ($DeleteDomainKey) { $argList += "-DeleteDomainKey" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList (Join-ProcessArguments $argList)
    exit
}

# ── Paths ──────────────────────────────────────────────────────────
$NodeBin    = Join-Path $InstallRoot "bin\dds-node.exe"
$ConfigDir  = Join-Path $InstallRoot "config"
$NodeToml   = Join-Path $ConfigDir   "node.toml"
$AppSettings = Join-Path $ConfigDir  "appsettings.json"
$NodeData   = Join-Path $DataRoot    "node-data"
$ProvisionBundle = Join-Path $DataRoot "provision.dds"
$BootstrapMarkerDir  = Join-Path $DataRoot    "bootstrap"
$BootstrapMarkerFile = Join-Path $BootstrapMarkerDir ".in-progress.json"

# Emit a machine-parseable step marker the wizard tails for progress.
# Mirrors the "[N/9] ..." human line so existing eyes still see it.
function Write-DdsStep {
    param([int]$Idx, [string]$Slug)
    Write-Host ("##DDS-STEP## {0}/9 {1}" -f $Idx, $Slug)
}

# Persist resume state. The wizard offers Resume/Restart on relaunch when
# this file exists.
function Write-BootstrapMarker {
    param([int]$Step, [string]$Slug)
    try {
        if (-not (Test-Path $BootstrapMarkerDir)) {
            New-Item -ItemType Directory -Force -Path $BootstrapMarkerDir | Out-Null
        }
        $obj = @{
            domain_name = $Name
            org_hash    = $OrgHash
            step        = $Step
            slug        = $Slug
            timestamp   = (Get-Date).ToString('o')
        }
        ($obj | ConvertTo-Json -Compress) |
            Set-Content -Path $BootstrapMarkerFile -Encoding UTF8 -Force
    } catch { }
}

function Clear-BootstrapMarker {
    try {
        if (Test-Path $BootstrapMarkerFile) {
            Remove-Item -Force -ErrorAction SilentlyContinue $BootstrapMarkerFile
        }
    } catch { }
}

# Transcript log so even an instant-close window leaves an inspectable record.
# DdsConsole.ps1 sets DDS_BOOTSTRAP_TRANSCRIPT before launching the bootstrap so
# the GUI can tail this exact path; honour it when present.
$logPath = if (-not [string]::IsNullOrEmpty($env:DDS_BOOTSTRAP_TRANSCRIPT)) {
    $env:DDS_BOOTSTRAP_TRANSCRIPT
} else {
    Join-Path $env:TEMP ("dds-bootstrap-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
}
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

# Always pause before exiting (success or failure), so a Start-menu-launched
# PowerShell window stays open long enough for the operator to read the result.
trap {
    Remove-Item Env:\DDS_DOMAIN_PASSPHRASE, Env:\DDS_NODE_PASSPHRASE -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Red
    Write-Host "  Bootstrap FAILED" -ForegroundColor Red
    Write-Host "============================================================" -ForegroundColor Red
    Write-Host ""
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    if ($_.InvocationInfo) {
        Write-Host "  at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)" -ForegroundColor DarkGray
        Write-Host "  $($_.InvocationInfo.Line.Trim())" -ForegroundColor DarkGray
    }
    Write-Host ""
    Write-Host "Full transcript: $logPath" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Press Enter to close"
    try { Stop-Transcript | Out-Null } catch { }
    exit 1
}

Write-Host ""
Write-Host "=== DDS Domain Bootstrap ===" -ForegroundColor Cyan
Write-Host "(transcript: $logPath)"
Write-Host ""

# ── Preflight ──────────────────────────────────────────────────────
if (-not (Test-Path $NodeBin)) {
    Write-Error "dds-node.exe not found at $NodeBin. Install the DDS MSI first."
    exit 1
}

# Asked for here and not further down, so that nothing is wiped for a name
# that cannot be used.
if (-not $Name)    { $Name    = Read-Host "Domain name (e.g. acme.corp)" }
if (-not $OrgHash) { $OrgHash = Read-Host "Organization hash (short ID, e.g. acme)" }
if (-not $Name)    { Write-Error "Domain name is required."; exit 1 }
if (-not $OrgHash) { Write-Error "Organization hash is required."; exit 1 }
foreach ($problem in @((Test-DomainText $Name 'The domain name'), (Test-DomainText $OrgHash 'The org tag'))) {
    if ($problem) { throw $problem }
}

# ── Check service registration first ──────────────────────────────
foreach ($svc in @("DdsNode","DdsAuthBridge","DdsPolicyAgent")) {
    if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) {
        Write-Error "Service '$svc' is not registered. Reinstall the DDS MSI."
        exit 1
    }
}

# ── Detect existing bootstrap state ──────────────────────────────
$existing = @(Get-ExistingDdsState -InstallRoot $InstallRoot -DataRoot $DataRoot)

if ($existing.Count -gt 0) {
    $hasDomainKey = Test-Path (Join-Path $NodeData "domain_key.bin")
    $oldDomain    = Get-TomlString -Path (Join-Path $NodeData "domain.toml") -Key 'name'
    Write-Host ""
    Write-Host "This PC already has DDS data:" -ForegroundColor Yellow
    foreach ($f in $existing) { Write-Host "  - $f" }
    Write-Host ""
    Write-Host "Creating a new domain will WIPE all of the above." -ForegroundColor Yellow
    Write-Host "  - You will need to touch your security key again."
    Write-Host "  - People and PCs of the old domain will no longer work with this PC."
    Write-Host "  - Provision bundles made here before can no longer be used."
    if ($hasDomainKey) {
        Write-Host ""
        Write-Host (Get-DomainKeyWarning -DomainName $oldDomain) -ForegroundColor Red
        Write-Host "A copy of the key is saved first, in the folder $env:ProgramData\DDS-domain-key-..."
    }
    Write-Host ""
    # The whole domain depends on its key, not just this PC, so -Force alone
    # does not cover it. Decided before any service is stopped or file removed.
    if ($hasDomainKey -and $Force -and -not $DeleteDomainKey) {
        Write-Host "Refused. Nothing was changed. Run this again with -DeleteDomainKey to wipe the domain key as well." -ForegroundColor Red
        Read-Host "Press Enter to close"
        exit 3
    }
    if ($Force) {
        Write-Host "  -Force given, wiping without confirmation." -ForegroundColor Yellow
    } else {
        $confirmed = (Read-Host "Wipe and create a new domain? Type 'WIPE' to confirm, anything else to cancel") -eq 'WIPE'
        if ($confirmed -and $hasDomainKey -and -not $DeleteDomainKey) {
            $confirmed = (Read-Host "Type 'DELETE KEY' to delete this domain's key from this PC as well, anything else to cancel") -eq 'DELETE KEY'
        }
        if (-not $confirmed) {
            Write-Host "Cancelled. Nothing on this PC was changed." -ForegroundColor Cyan
            Read-Host "Press Enter to close"
            exit 3
        }
    }

    if ($hasDomainKey) {
        $keyBackup = Backup-DomainKey -DataRoot $DataRoot
        Write-Host "  The old domain signing key was saved to $keyBackup" -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "Stopping services and removing the old data..." -ForegroundColor Yellow
    $stillRunning = @(Stop-DdsServices)
    if ($stillRunning.Count -gt 0) {
        throw "These services did not stop: $($stillRunning -join ', '). Nothing was wiped. Restart Windows and try again."
    }
    $left = @(Remove-DdsState -Paths (Get-DdsStatePaths -InstallRoot $InstallRoot -DataRoot $DataRoot))
    $left += @(Remove-DdsRegistryState)
    # Without a node.toml the service cannot start, so a bootstrap that fails
    # further down would leave this PC unable to join a domain either.
    if (-not (Restore-NodeTomlTemplate -InstallRoot $InstallRoot)) {
        Write-Host "  The node.toml template is missing. Reinstall DDS if this setup does not finish." -ForegroundColor Yellow
    }
    if ($left.Count -gt 0) {
        throw "The old data could not be removed completely: $($left -join ', '). Close the DDS tray agent, restart Windows and try again."
    }
    Write-Host "  Wiped." -ForegroundColor Green
}

# ── Stop services if running (clean state for first-time bootstrap) ──
foreach ($svc in @("DdsPolicyAgent","DdsAuthBridge","DdsNode")) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Stopped') {
        Write-Host "Stopping $svc (currently $($s.Status))..." -ForegroundColor Yellow
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    }
}

# ── Collect inputs ─────────────────────────────────────────────────
function Read-PlainText {
    param([string]$Prompt)
    $secure = Read-Host $Prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try     { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$useFido2 = -not $NoFido2
$fido2Args = @()
if ($useFido2) {
    $fido2Args = @("--fido2")
    Write-Host "  Domain key will be protected by your FIDO2 hardware key."
    Write-Host "  If that key is lost, the domain cannot be managed any more. There is no spare key." -ForegroundColor Yellow
    Write-Host "  You will need to touch the key during creation."
} else {
    Write-Host ""
    Write-Host "Choose a passphrase that protects the domain key." -ForegroundColor Yellow
    Write-Host "Write it down and keep it safe. Every PC you add needs it, and it cannot be recovered."
    while ($true) {
        $first  = Read-PlainText "Domain passphrase (at least 12 characters)"
        $second = Read-PlainText "Type the same passphrase again"
        $problem = Test-DomainPassphrase -First $first -Second $second
        if (-not $problem) { break }
        Write-Host $problem -ForegroundColor Yellow
    }
    $env:DDS_DOMAIN_PASSPHRASE = $first
    $first = $second = $null
}

# ── 1. init-domain ─────────────────────────────────────────────────
Write-Host ""
Write-Host "[1/9] Creating domain '$Name'..." -ForegroundColor Green
Write-DdsStep 1 "init-domain"
Write-BootstrapMarker 1 "init-domain"
New-Item -ItemType Directory -Force -Path $NodeData | Out-Null
# Passphrase mode: never let an empty passphrase end in an unprotected key.
if (-not $useFido2) { $env:DDS_REQUIRE_ENCRYPTED_KEYS = '1' }
& $NodeBin init-domain --name $Name --dir $NodeData @fido2Args
$initExit = $LASTEXITCODE
if (-not $useFido2) { Remove-Item Env:\DDS_REQUIRE_ENCRYPTED_KEYS -ErrorAction SilentlyContinue }
if ($initExit -ne 0) { throw "The domain could not be created. $(Get-ScreenError)" }

# Parse domain.toml for id + pubkey (used to populate node.toml)
$domainToml = [IO.File]::ReadAllText((Join-Path $NodeData "domain.toml"))
$domainId     = if ($domainToml -match '(?m)^id\s*=\s*"([^"]+)"')     { $Matches[1] } else { $null }
$domainPubkey = if ($domainToml -match '(?m)^pubkey\s*=\s*"([^"]+)"') { $Matches[1] } else { $null }
if (-not $domainId -or -not $domainPubkey) {
    throw "Could not parse domain id/pubkey from $NodeData\domain.toml"
}
# Z-1 Phase A / SC-1 parity: init-domain defaults to a HYBRID domain
# (Ed25519 + ML-DSA-65) and writes the optional `pq_pubkey` (hex-encoded
# ML-DSA-65 public key) into domain.toml. dds-node treats a MISSING
# [domain].pq_pubkey as a legacy Ed25519-only domain and silently skips
# ML-DSA verification of admission certs + revocations (dds-node/src/node.rs
# ~703; dds_domain::verify_with_domain) — a post-quantum verification
# downgrade on any hybrid (passphrase-protected) domain. Propagate the
# field into node.toml when present so a hybrid domain keeps its PQ
# verification. Absent (FIDO2 v3 / --legacy Ed25519-only domains) ⇒ empty
# line ⇒ byte-identical to the pre-fix config. Mirrors run_provision's
# pq_pubkey_line in dds-node/src/provision.rs. NOTE: the `^pubkey` regex
# above cannot match `pq_pubkey` (different leading token), so the two
# parses don't collide.
$domainPq = if ($domainToml -match '(?m)^pq_pubkey\s*=\s*"([^"]+)"') { $Matches[1] } else { $null }
$domainPqLine = if ($domainPq) { "pq_pubkey = `"$domainPq`"`n" } else { "" }
if ($domainPq) {
    Write-Host "  pq_pubkey: present ($([int]($domainPq.Length / 2)) bytes ML-DSA-65) — hybrid domain, PQ verification retained"
}
Write-Host "  domain_id: $domainId"

# ── 2. provision bundle ────────────────────────────────────────────
Write-Host ""
Write-Host "[2/9] Creating provision bundle for sibling nodes..." -ForegroundColor Green
Write-DdsStep 2 "create-provision-bundle"
Write-BootstrapMarker 2 "create-provision-bundle"
& $NodeBin create-provision-bundle --dir $NodeData --org $OrgHash --out $ProvisionBundle
if ($LASTEXITCODE -ne 0) { throw "The provision bundle could not be created. $(Get-ScreenError)" }
Write-Host "  Bundle: $ProvisionBundle"

# ── 2b. Seal node passphrase (DPAPI machine scope) ─────────────────
# Generate a random passphrase, seal it under DPAPI machine scope, and set
# DDS_NODE_PASSPHRASE so subsequent key-generation steps (gen-node-key,
# self-admit, provision) write identity files encrypted at rest.  The
# DdsNode service is registered with --unseal-passphrase-from pointing at
# this blob, so the passphrase is automatically unsealed at every service
# start without any operator action.
Write-Host ""
Write-Host "[2b/9] Sealing node passphrase..." -ForegroundColor Green
$SealedBlobPath = Join-Path $DataRoot "node-passphrase.dpapi"
$env:DDS_NODE_PASSPHRASE = & $NodeBin seal-passphrase --out $SealedBlobPath
if ($LASTEXITCODE -ne 0) { throw "The node passphrase could not be sealed. $(Get-ScreenError)" }
Write-Host "  Sealed blob: $SealedBlobPath"
Write-Host "  Node identity will be encrypted at rest."

# ── 3. node identity ───────────────────────────────────────────────
Write-Host ""
Write-Host "[3/9] Generating node libp2p identity..." -ForegroundColor Green
Write-DdsStep 3 "gen-node-key"
Write-BootstrapMarker 3 "gen-node-key"
# Capture stdout+stderr WITHOUT letting a benign stderr line abort the
# script: under $ErrorActionPreference='Stop', `native 2>&1` wraps each
# stderr line as a NativeCommandError terminating error even when the
# exe exits 0. Drop to 'Continue' for just this call, then gate on the
# real exit code. "$_" makes plain text of the error records, so that
# Get-ScreenError finds the "Error:" line.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$genOut = & $NodeBin gen-node-key --data-dir $NodeData 2>&1 | ForEach-Object { "$_" }
$genExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
$genOut | Tee-Object -FilePath (Join-Path $NodeData "gen-node-key.out")
if ($genExit -ne 0) { throw "The identity of this PC could not be created. $(Get-ScreenError)" }
# StrictMode-safe parse: resolve the match to $null before touching
# .Matches so a missing peer_id line yields the friendly throw below,
# not a PropertyNotFound.
$peerMatch = $genOut | Select-String -Pattern 'peer_id:\s*(\S+)' | Select-Object -Last 1
$peerId = if ($peerMatch) { $peerMatch.Matches.Groups[1].Value } else { $null }
if (-not $peerId) { throw "Failed to determine peer_id from gen-node-key output" }
Write-Host "  peer_id: $peerId"
# PQ-DEFAULT-2: capture this node's hybrid KEM pubkey so the self-admit
# cert lets peers encapsulate epoch-key releases to it. Without it,
# encrypted-gossip (enc-v3) peers can never deliver their epoch keys
# here and replication from this node's peers stays dark.
$kemMatch = $genOut | Select-String -Pattern 'kem_pubkey_hex:\s*([0-9a-fA-F]+)' | Select-Object -Last 1
$kemHex = $null
if ($kemMatch) { $kemHex = $kemMatch.Matches.Groups[1].Value }
if ($kemHex) { Write-Host "  kem_pubkey: captured ($(($kemHex.Length / 2)) bytes)" }
else { Write-Warning "gen-node-key printed no kem_pubkey_hex; self-admit cert will lack the KEM pubkey (node self-repairs it at first start)" }

# ── 4. self-admit ──────────────────────────────────────────────────
Write-Host ""
Write-Host "[4/9] Self-admitting this node..." -ForegroundColor Green
Write-DdsStep 4 "self-admit"
Write-BootstrapMarker 4 "self-admit"
$admitArgs = @(
    'admit',
    '--domain-key', (Join-Path $NodeData "domain_key.bin"),
    '--domain',     (Join-Path $NodeData "domain.toml"),
    '--peer-id',    $peerId,
    '--out',        (Join-Path $NodeData "admission.cbor"),
    '--ttl-days',   '3650'
)
if ($kemHex) { $admitArgs += @('--kem-pubkey', $kemHex) }
& $NodeBin @admitArgs
if ($LASTEXITCODE -ne 0) { throw "This PC could not be admitted to the domain. $(Get-ScreenError)" }

# ── 5. node.toml ───────────────────────────────────────────────────
Write-Host ""
Write-Host "[5/9] Writing node configuration..." -ForegroundColor Green
Write-DdsStep 5 "write-node-toml"
Write-BootstrapMarker 5 "write-node-toml"
# A-2: dds-node's named-pipe admin gate accepts S-1-5-18 (LocalSystem)
# automatically and any SID listed in windows_admin_sids. The bootstrap
# script itself runs as the operator's elevated user (e.g.
# S-1-5-21-...-1001) — that primary SID needs to be in the allowlist
# for the upcoming /v1/enroll/device + /v1/admin/* calls (steps 7-8).
# DdsAuthBridge / DdsPolicyAgent run as LocalSystem so they don't
# need the entry; this is purely the bootstrap operator's seat.
$operatorSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
Write-Host "  Operator SID: $operatorSid (added to windows_admin_sids)"
$tomlContent = @"
# DDS Node Configuration — generated by Bootstrap-DdsDomain.ps1
data_dir = '$NodeData'
org_hash = "$OrgHash"
trusted_roots = []

[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"
bootstrap_peers = []
mdns_enabled = true
heartbeat_secs = 5
idle_timeout_secs = 60
# A-2: named-pipe transport so /v1/* admin endpoints see a real CallerIdentity.
api_addr = "pipe:dds-api"

[network.api_auth]
# A-2: refuse anonymous loopback-TCP fallback to admin endpoints.
trust_loopback_tcp_admin = false
node_hmac_secret_path = '$DataRoot\node-hmac.key'
# Operator SID — needed for bootstrap-time /v1/enroll/device + /v1/admin/*.
# LocalSystem (S-1-5-18) is implicit; everyone else must be listed here.
windows_admin_sids = ["$operatorSid"]

[domain]
name = "$Name"
id = "$domainId"
pubkey = "$domainPubkey"
${domainPqLine}admission_path = '$NodeData\admission.cbor'
audit_log_enabled = false
"@
# BOM-less UTF-8 (see step 8 for rationale — applies equally here).
[IO.File]::WriteAllText($NodeToml, $tomlContent, (New-Object Text.UTF8Encoding $false))
Write-Host "  Written: $NodeToml"

# ── 6. start dds-node + wait for pipe ──────────────────────────────
Write-Host ""
Write-Host "[6/9] Starting DdsNode service..." -ForegroundColor Green
Write-DdsStep 6 "start-node"
Write-BootstrapMarker 6 "start-node"

# Stamp the invoking user's primary SID into
# [network.api_auth].windows_admin_sids so the next dds-node restart
# admits this user as admin on the named-pipe transport. Without this,
# step 7's POST /v1/enroll/device fails with 403 not_authorized because
# dds-node only allowlists primary SIDs (BUILTIN\Administrators is a
# group SID, never a primary; see http.rs G1-S3 workaround).
$callerSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
Add-WindowsAdminSid -TomlPath $NodeToml -Sid $callerSid
Write-Host "  Allowlisted SID $callerSid in node.toml windows_admin_sids."

# The MSI starts DdsNode at install time with a stub config that has no
# [domain], so this has to be a restart.
Restart-DdsNodeService -DataRoot $DataRoot
Write-Host "  DdsNode is ready."

# ── 7. enroll device + read node pubkey via named-pipe HTTP ────────
function Invoke-DdsNodePipe {
    param(
        [string]$Method,
        [string]$Path,
        [string]$Body = ""
    )
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'dds-api',
        [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $client.Connect(5000)
        $bodyBytes = [Text.Encoding]::UTF8.GetBytes($Body)
        $req = "$Method $Path HTTP/1.1`r`nHost: localhost`r`nUser-Agent: Bootstrap-DdsDomain/1.0`r`nConnection: close`r`n"
        if ($Body) {
            $req += "Content-Type: application/json`r`nContent-Length: $($bodyBytes.Length)`r`n"
        }
        $req += "`r`n"
        $reqBytes = [Text.Encoding]::UTF8.GetBytes($req)
        $client.Write($reqBytes, 0, $reqBytes.Length)
        if ($Body) { $client.Write($bodyBytes, 0, $bodyBytes.Length) }
        $client.Flush()

        $ms = New-Object System.IO.MemoryStream
        $buf = New-Object byte[] 8192
        while (($n = $client.Read($buf, 0, $buf.Length)) -gt 0) {
            $ms.Write($buf, 0, $n)
        }
        $raw = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $sep = $raw.IndexOf("`r`n`r`n")
        $head = $raw.Substring(0, $sep)
        $payload = $raw.Substring($sep + 4)
        $statusLine = ($head -split "`r`n")[0]
        if ($statusLine -notmatch '\s2\d\d\s') {
            throw (Get-ApiFailureText -What "The DDS service on this PC refused a setup step ($Path)." -StatusLine $statusLine -Body $payload)
        }
        return $payload
    } finally {
        $client.Dispose()
    }
}

Write-Host ""
Write-Host "[7/9] Enrolling this device via /v1/enroll/device..." -ForegroundColor Green
Write-DdsStep 7 "enroll-device"
Write-BootstrapMarker 7 "enroll-device"
$hostName = $env:COMPUTERNAME
$deviceId = "DDS-WIN-$($hostName.ToUpper())"
$osVersion = (Get-CimInstance Win32_OperatingSystem).Version
$enrollBody = @{
    label       = $hostName
    device_id   = $deviceId
    hostname    = $hostName
    os          = "Windows"
    os_version  = $osVersion
    tpm_ek_hash = $null
    org_unit    = $OrgHash
    tags        = @("bootstrap-node")
} | ConvertTo-Json -Compress
$enrollResp = Invoke-DdsNodePipe -Method POST -Path "/v1/enroll/device" -Body $enrollBody
$deviceUrn = ($enrollResp | ConvertFrom-Json).urn
if (-not $deviceUrn) { throw "Failed to extract urn from /v1/enroll/device response: $enrollResp" }
Write-Host "  device_urn: $deviceUrn"

$nodeInfo = Invoke-DdsNodePipe -Method GET -Path "/v1/node/info"
$nodePubkeyB64 = ($nodeInfo | ConvertFrom-Json).node_pubkey_b64
if (-not $nodePubkeyB64) { throw "Failed to extract node_pubkey_b64 from /v1/node/info response: $nodeInfo" }

# ── 8. stamp appsettings.json ──────────────────────────────────────
Write-Host ""
Write-Host "[8/9] Stamping appsettings.json with DeviceUrn + PinnedNodePubkeyB64..." -ForegroundColor Green
Write-DdsStep 8 "stamp-appsettings"
Write-BootstrapMarker 8 "stamp-appsettings"
if (-not (Test-Path $AppSettings)) {
    throw "appsettings.json not found at $AppSettings (MSI install incomplete?)"
}
$cfg = Get-Content $AppSettings -Raw | ConvertFrom-Json
if (-not $cfg.PSObject.Properties.Match('DdsPolicyAgent').Count) {
    $cfg | Add-Member -NotePropertyName DdsPolicyAgent -NotePropertyValue (New-Object PSObject)
}
$cfg.DdsPolicyAgent | Add-Member -NotePropertyName DeviceUrn -NotePropertyValue $deviceUrn -Force
$cfg.DdsPolicyAgent | Add-Member -NotePropertyName PinnedNodePubkeyB64 -NotePropertyValue $nodePubkeyB64 -Force
# PS 5.1's Set-Content -Encoding UTF8 emits a BOM, but dds-node's JSON
# parser (used by the MSI's CA_StampAgentPubkey custom action on every
# upgrade) and .NET's appsettings.json reader both prefer BOM-less
# UTF-8. Use [IO.File]::WriteAllText with UTF8Encoding($false) so a
# subsequent MSI re-install doesn't fail with
#   Format("parse appsettings.json: expected value at line 1 column 1")
$json = $cfg | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($AppSettings, $json, (New-Object Text.UTF8Encoding $false))
Write-Host "  Updated: $AppSettings"

# Also stamp HKLM\SOFTWARE\DDS\AuthBridge\DeviceUrn — the Auth Bridge
# (and the Credential Provider via the bridge IPC) read the device URN
# from the registry, NOT from appsettings.json. Without this, the
# Auth Bridge filters /v1/enrolled-users with the MSI's placeholder
# 'urn:dds:device:test-pc', the intersection with the real enrolled
# user is empty, and the logon-screen CP shows
# "DDS authenticator not connected" even with a key plugged in and an
# enrolled user.
$bridgeKey = 'HKLM:\SOFTWARE\DDS\AuthBridge'
if (Test-Path $bridgeKey) {
    Set-ItemProperty -Path $bridgeKey -Name DeviceUrn -Value $deviceUrn -Type String
    Write-Host "  Updated: HKLM\SOFTWARE\DDS\AuthBridge\DeviceUrn = $deviceUrn"
} else {
    Write-Host "  WARN: $bridgeKey missing — Auth Bridge config not updated. Reinstall the MSI." -ForegroundColor Yellow
}

# ── 9. start auth bridge + policy agent ────────────────────────────
Write-Host ""
Write-Host "[9/9] Starting DdsAuthBridge and DdsPolicyAgent..." -ForegroundColor Green
Write-DdsStep 9 "start-bridge-policyagent"
Write-BootstrapMarker 9 "start-bridge-policyagent"
# Same stale-config trap as step 6 above. AuthBridge auto-started
# at MSI install with empty HKLM\SOFTWARE\DDS\AuthBridge\DeviceUrn,
# and PolicyAgent crashed at install with "DeviceUrn is required".
# Force a fresh load of the appsettings.json + registry values
# step 8 just wrote.
foreach ($svc in @('DdsAuthBridge','DdsPolicyAgent')) {
    $s = Get-Service -Name $svc
    if ($s.Status -ne 'Stopped') {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    Start-Service -Name $svc
}

# ── Mark ready for first-admin bootstrap ───────────────────────────
# dds-node's C-2 security gate refuses every POST /v1/admin/setup call
# until this out-of-band sentinel exists (blocks a local unprivileged
# process from self-enrolling as admin). It's checked live on each
# request, not cached at node startup, so creating it here — after the
# service is already running — is sufficient; no restart needed.
# Consumed (deleted) automatically the moment admin_setup succeeds.
$BootstrapSentinel = Join-Path $NodeData ".bootstrap"
New-Item -ItemType File -Force -Path $BootstrapSentinel | Out-Null
Write-Host "  Bootstrap sentinel: $BootstrapSentinel"

# ── Bootstrap.env ──────────────────────────────────────────────────
@"
DOMAIN_NAME=$Name
DOMAIN_ID=$domainId
DOMAIN_PUBKEY=$domainPubkey
ORG_HASH=$OrgHash
DEVICE_URN=$deviceUrn
PEER_ID=$peerId
"@ | Set-Content -Path (Join-Path $DataRoot "bootstrap.env") -Encoding UTF8

# Clear the in-process passphrase env var now that provisioning is done.
# The service reads it from the DPAPI blob at start; it must not remain in
# the interactive shell environment.
Remove-Item Env:\DDS_NODE_PASSPHRASE -ErrorAction SilentlyContinue

# ── Summary ────────────────────────────────────────────────────────
Clear-BootstrapMarker

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DDS Domain Bootstrap Complete" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Domain:     $Name"
Write-Host "  Domain ID:  $domainId"
Write-Host "  Device URN: $deviceUrn"
Write-Host "  Peer ID:    $peerId"
Write-Host "              Write it down: it is needed to block this PC if it is lost."
Write-Host ""
Write-Host "  $(Get-DomainBackupText -NodeData $NodeData -SecurityKey $useFido2)" -ForegroundColor Yellow
Write-Host "  Sealed passphrase: $SealedBlobPath"
Write-Host "  Node identity: encrypted at rest (DPAPI machine scope)"
Write-Host "  Config:     $NodeToml"
Write-Host ""
Write-Host "  Provision bundle: $ProvisionBundle"
# **C-4** — this bundle was created (step 2, above) before any admin
# exists, so it permanently seeds joining nodes with an empty trust
# anchor (trusted_roots = []) unless re-created once an admin is
# established. bootstrap_admin_urn only ever lands in $NodeToml via a
# separate Admin Setup ceremony (tray icon menu, or DdsConsole's
# automatic post-bootstrap step) that runs AFTER this script has
# already written node.toml and exited its main flow -- it is not
# something this script performs itself. Check for it here anyway
# (idempotent, cheap) so any invocation path where it's already present
# gets the bundle regenerated automatically instead of silently shipping
# a stale one; create-provision-bundle now supports --config (reads
# bootstrap_admin_urn back out of node.toml), so the previously-required
# manual --bootstrap-admin-urn <urn> copy/paste is no longer needed
# either way.
$nodeTomlContent = [IO.File]::ReadAllText($NodeToml)
if ($nodeTomlContent -match '(?m)^\s*bootstrap_admin_urn\s*=\s*"[^"]+"') {
    Write-Host "  Admin already established -- regenerating bundle with the trust-anchor seed..." -ForegroundColor Green
    & $NodeBin create-provision-bundle --dir $NodeData --org $OrgHash --out $ProvisionBundle --config $NodeToml
    if ($LASTEXITCODE -ne 0) { throw "The provision bundle could not be renewed. $(Get-ScreenError)" }
    Write-Host "  Bundle re-created with the admin seed: $ProvisionBundle"
} else {
    Write-Host "  Do not use this bundle yet: PCs joined with it would not trust your"
    Write-Host "  administrator. Register the administrator first, then save the bundle"
    Write-Host "  with 'Save provision bundle...' in the DDS Console, which renews it."
    Write-Host "  Without the console, renew it with this one line:"
    Write-Host "    dds-node create-provision-bundle --dir `"$NodeData`" --org `"$OrgHash`" --out `"$ProvisionBundle`" --config `"$NodeToml`""
}
Remove-Item Env:\DDS_DOMAIN_PASSPHRASE -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "  Service status:"
Get-Service Dds* | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host
Write-Host "  Next: close this window and go back to the DDS Console. It registers"
Write-Host "        the first administrator. (Or: DDS tray icon > Admin Setup.)"
Write-Host ""
try { Stop-Transcript | Out-Null } catch { }
Read-Host "Press Enter to close"
