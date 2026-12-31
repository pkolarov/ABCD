<#
.SYNOPSIS
  Do this PC and the other machines of the domain share their data?

.DESCRIPTION
  Changes nothing by default and is safe to run while DDS works. With
  -EnrollTest it registers a test device in the domain and checks that it
  reaches another machine.

  Ends with one line, "Replication: OK" or "Replication: PROBLEM", and exit
  code 0 or 1. The same check as dds-verify-replication on Linux and macOS.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File Verify-DdsReplication.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File Verify-DdsReplication.ps1 -EnrollTest
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = 'C:\Program Files\DDS',
    [string]$DataRoot = 'C:\ProgramData\DDS',
    [string]$Pipe     = 'dds-api',
    [switch]$EnrollTest
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")

$NodeData      = Join-Path $DataRoot 'node-data'
$AdmissionCert = Join-Path $NodeData 'admission.cbor'

function Invoke-PipeHttp {
    param([string]$Method = 'GET', [string]$Path = '/v1/status', [string]$Body = $null)
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut)
    $client.Connect(8000)
    try {
        $bodyBytes = if ($Body) { [Text.Encoding]::UTF8.GetBytes($Body) } else { New-Object byte[] 0 }
        $req = "$Method $Path HTTP/1.0`r`nHost: dds`r`n"
        if ($Body) { $req += "Content-Type: application/json`r`nContent-Length: $($bodyBytes.Length)`r`n" }
        $req += "`r`n"
        $reqBytes = [Text.Encoding]::UTF8.GetBytes($req) + $bodyBytes
        $client.Write($reqBytes, 0, $reqBytes.Length); $client.Flush()
        $ms = New-Object System.IO.MemoryStream
        $buf = New-Object byte[] 65536
        while (($n = $client.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n) }
        $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $idx = $text.IndexOf("`r`n`r`n")
        if ($idx -ge 0) { return $text.Substring($idx + 4) } else { return $text }
    } finally { $client.Dispose() }
}

$script:problems = 0
function Write-Problem {
    param([string]$Text)
    Write-Host "  PROBLEM: $Text" -ForegroundColor Yellow
    $script:problems++
}

function Stop-Check {
    # The check itself could not be done.
    param([string]$Text)
    Write-Problem $Text
    Write-Host ''
    Write-Host (Get-ReplicationResult -Problems 1) -ForegroundColor Red
    exit 1
}

Write-Host "=== DDS node health ($env:COMPUTERNAME) ===" -ForegroundColor Cyan
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Without these rights the files of DDS look as if they were missing.
    Stop-Check "This check needs administrator rights. Open PowerShell as administrator and run it again."
}
if (-not (Test-Path "\\.\pipe\$Pipe")) {
    Stop-Check "DDS does not run on this PC. Start it with: Start-Service DdsNode. If it stops again, the reason is at the end of $DataRoot\logs\dds-node.log"
}
$status = $null
try { $status = Invoke-PipeHttp -Path '/v1/status' | ConvertFrom-Json } catch { Write-Host "  $($_.Exception.Message)" }
if (-not $status -or $null -eq $status.connected_peers) {
    Stop-Check "The DDS service did not answer. Restart it with: Restart-Service DdsNode -Force"
}
$nodeExe = Join-Path $InstallRoot 'bin\dds-node.exe'
if (Test-Path $nodeExe) {
    Write-Host ("  dds-node.exe   : {0}" -f (Get-Item $nodeExe).VersionInfo.ProductVersion)
}
Write-Host ("  peer ID        : {0}" -f $status.peer_id)
Write-Host ("  machines       : {0} connected, {1} of them admitted" -f $status.connected_peers, $status.admitted_peers)
Write-Host ("  trusted roots  : {0} (admins this PC trusts)" -f $status.trusted_roots)
Write-Host ("  tokens         : {0} in graph, {1} in store, {2} revoked" -f $status.trust_graph_tokens, $status.store_tokens, $status.store_revoked)

Write-Host "`n=== checks ===" -ForegroundColor Cyan
# Encrypted sync needs this node's own key in its admission certificate.
$hasAdmission = Test-Path $AdmissionCert
$hasKey = $hasAdmission -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($AdmissionCert)).Contains('pq_kem_pubkey')
if ($hasKey) { Write-Host "  encryption key in the admission certificate  [OK]" -ForegroundColor Green }

$syncErrors = @()
$log = Join-Path $DataRoot 'logs\dds-node.log'
if (Test-Path $log) {
    $lines      = @(Get-Content $log -Tail 4000 -Encoding UTF8)
    $lastSync   = @($lines | Where-Object { $_ -match 'reconciled stored tokens' }) | Select-Object -Last 1
    $syncErrors = @(Select-SyncErrors $lines | Select-Object -Last 3)
    if ($lastSync) { Write-Host "  last sync     : $($lastSync.Trim())" }
    if ($syncErrors.Count -eq 0) { Write-Host "  no failed syncs in the recent log  [OK]" -ForegroundColor Green }
    foreach ($line in $syncErrors) { Write-Host "    $($line.Trim())" -ForegroundColor Yellow }
}
$found = @(Get-ReplicationProblems -Status $status -HasDomainKey (Test-Path (Join-Path $NodeData 'domain_key.bin')) `
    -HasAdmission $hasAdmission -HasEncryptionKey $hasKey `
    -IsHybridDomain ([bool](Get-TomlString -Path (Join-Path $NodeData 'domain.toml') -Key 'pq_pubkey')) `
    -FailedSyncs $syncErrors.Count)
foreach ($text in $found) { Write-Problem $text }

if ($EnrollTest) {
    Write-Host "`n=== proof with a test device ===" -ForegroundColor Cyan
    if ($status.admitted_peers -lt 1) {
        Write-Problem "No other machine is connected, so there is nothing to test against."
    } else {
        $suffix = (Get-Random -Maximum 0xFFFFFF).ToString('x6')
        Write-Host "  This registers a device named repltest-$suffix in the domain. It has no rights, but it"
        Write-Host "  stays in the list of machines: a registration cannot be taken back."
        $body = '{"label":"repltest-' + $suffix + '","device_id":"repltest-' + $suffix + '","hostname":"' + $env:COMPUTERNAME + '","os":"windows","os_version":"11","tags":["replication-test"]}'
        $jti = (Invoke-PipeHttp -Method 'POST' -Path '/v1/enroll/device' -Body $body | ConvertFrom-Json).jti
        if (-not $jti) {
            Write-Problem "The test device could not be registered."
        } else {
            $answer = $null
            for ($i = 0; $i -lt 6; $i++) {
                Start-Sleep -Seconds 5
                $answer = Invoke-PipeHttp -Path "/v1/replication/confirm?jtis=$jti" | ConvertFrom-Json
                if ($answer.confirmed_jtis -contains $jti) { break }
                Write-Host "  not there yet, asking again..."
            }
            if ($answer.confirmed_jtis -contains $jti) {
                Write-Host "  The test device reached another machine  [OK]" -ForegroundColor Green
            } elseif (@($answer.results | Where-Object { $_ -and $_.error }).Count -gt 0) {
                Write-Problem "The machines are still exchanging keys. Run this again in a minute."
            } else {
                Write-Problem "The test device did not reach another machine within 30 seconds."
            }
        }
    }
}

Write-Host ''
if ($status.connected_peers -eq 0) {
    Write-Host "No other machine is connected right now. With one machine in the domain that is normal."
    Write-Host "Otherwise check, in this order:"
    Write-Host (Get-ConnectionSteps $InstallRoot)
    Write-Host ''
}
$result = Get-ReplicationResult -Problems $script:problems -Admitted $status.admitted_peers
if ($script:problems -gt 0) {
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host $result -ForegroundColor Green
exit 0
