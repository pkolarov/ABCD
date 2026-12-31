<#
.SYNOPSIS
    Tests for DdsSetup.Logic.ps1 and for the setup scripts that can run
    against a temporary folder: Reset-DdsBootstrap.ps1,
    Backup-DdsDomainKey.ps1 and Get-DdsOnboardingState.ps1. Of
    Uninstall-Dds.ps1 only "cancel" is run.

.DESCRIPTION
    Nothing outside the temporary folder is changed. Reset stops the DDS
    services of the PC and clears registry values, so it is only run where DDS
    is not installed. Reset and the key backup need an elevated window, as on
    the CI runner; without one those parts are skipped, and the output says so.
    On the CI runner a skipped part counts as a failure.

    Run:  powershell -NoProfile -ExecutionPolicy Bypass -File DdsSetup.Logic.Tests.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "Tests.Common.ps1")
. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")

$folder = New-TestFolder
$powershellExe = (Get-Process -Id $PID).Path

function Skip-Part {
    param([string]$Why)
    if ($env:GITHUB_ACTIONS) { Assert-True $false "this part must run in CI ($Why)" }
    else { $script:messages.Add("  [SKIP] $Why") }
}

function New-File {
    param([string]$Path, [string]$Text = 'x')
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
    [IO.File]::WriteAllText($Path, $Text)
}

function New-Pc {
    # Install and data folder as the MSI leaves them.
    $root = Join-Path $folder ([Guid]::NewGuid().ToString('N'))
    $pc = [pscustomobject]@{ Install = (Join-Path $root 'install'); Data = (Join-Path $root 'data'); Root = $root }
    New-File (Join-Path $pc.Install 'config\node.toml')      "[network]`r`nlisten_addr = `"x`"`r`n"
    New-File (Join-Path $pc.Install 'config\node.toml.dist') "[network]`r`nlisten_addr = `"template`"`r`n"
    [void][IO.Directory]::CreateDirectory($pc.Data)
    return $pc
}

function Add-Domain {
    param($Pc, [switch]$WithKey)
    New-File (Join-Path $Pc.Data 'node-data\domain.toml') "name = `"acme.corp`"`r`nid = `"dds-dom:abc`"`r`n"
    New-File (Join-Path $Pc.Data 'node-data\admission.cbor')
    New-File (Join-Path $Pc.Data 'node_key.bin')
    New-File (Join-Path $Pc.Data 'dds.toml')
    New-File (Join-Path $Pc.Install 'config\node.toml') "[domain]`r`nname = `"acme.corp`"`r`n"
    if ($WithKey) { New-File (Join-Path $Pc.Data 'node-data\domain_key.bin') 'secret key' }
}

try {

# -------------------------------------------------------------------------
Section "Arguments for other programs"
foreach ($case in @(
    @('--vouch',                '--vouch'),
    @('C:\DDS\',                'C:\DDS\'),
    @('',                       '""'),
    @('urn:vouchsafe:old pc.a', '"urn:vouchsafe:old pc.a"'),
    @('C:\Program Files\DDS\',  '"C:\Program Files\DDS\\"'),
    @('a"b',                    '"a\"b"'),
    @('a\"b',                   '"a\\\"b"'),
    @("a`tb",                   "`"a`tb`"")
)) {
    Assert-Equal $case[1] (ConvertTo-ProcessArgument $case[0]) "quoted: $($case[0])"
}
$evil = 'urn:vouchsafe:printer.evil" --purpose dds:admin --label z.abc'
$line = Join-ProcessArguments @('--vouch', '--subject-urn', $evil, '--purpose', 'dds:session')
Assert-Equal '--vouch --subject-urn "urn:vouchsafe:printer.evil\" --purpose dds:admin --label z.abc" --purpose dds:session' $line "an ID with a quote stays one argument"

if ($PSVersionTable.PSEdition -eq 'Desktop') {
    # The real splitter of Windows, called by a program that shows what it got.
    $show = Join-Path $folder 'show-arguments.exe'
    Add-Type -OutputAssembly $show -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Text;
public static class ShowArguments {
    public static void Main(string[] args) {
        foreach (string a in args) Console.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(a)));
    }
}
'@
    $values = @('--vouch', $evil, '', 'C:\Program Files\DDS\', 'a\"b', 'a\\', 'x\\" y\\', "t`tb", "Zo$([char]0xEB) `$x 'q'", '"')
    $out = Join-Path $folder 'arguments.txt'
    Start-Process -FilePath $show -ArgumentList (Join-ProcessArguments $values) -NoNewWindow -Wait -RedirectStandardOutput $out
    $got = @([IO.File]::ReadAllLines($out) | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) })
    Assert-Equal ($values -join '|') ($got -join '|') "another program reads exactly these arguments"
    Assert-Equal $values.Count $got.Count "and as many of them"
} else {
    $script:messages.Add('  [SKIP] arguments of a real program: needs Windows PowerShell 5.1')
}

Assert-Equal '' (Test-DomainText 'Acme Corp. Bratislava' 'The domain name') "a name with blanks can be used"
foreach ($bad in @('acme"', 'acme\corp', "ac`tme", "acme`n[network]", '-Force')) {
    Assert-Has (Test-DomainText $bad 'The org tag') 'The org tag cannot contain' "refused: $bad"
}

# -------------------------------------------------------------------------
Section "Do this PC and the others share their data?"
$ok = [pscustomobject]@{ trusted_roots = 1; connected_peers = 1; admitted_peers = 1 }
$good = @{ HasDomainKey = $false; HasAdmission = $true; HasEncryptionKey = $true; IsHybridDomain = $true; FailedSyncs = 0 }
Assert-Equal 0 @(Get-ReplicationProblems -Status $ok @good).Count "nothing wrong"
$noAdmin = [pscustomobject]@{ trusted_roots = 0; connected_peers = 0; admitted_peers = 0 }
$found = @(Get-ReplicationProblems -Status $noAdmin @good)
Assert-Equal 1 $found.Count "no admin known: one problem"
Assert-Has $found[0] 'It joined with a file from before the first admin.' "no admin known: joined too early"
$first = $good.Clone(); $first.HasDomainKey = $true
Assert-Has (@(Get-ReplicationProblems -Status $noAdmin @first)[0]) 'The domain has no admin yet.' "no admin known, on the first PC"
$stranger = [pscustomobject]@{ trusted_roots = 1; connected_peers = 3; admitted_peers = 1 }
Assert-Has (@(Get-ReplicationProblems -Status $stranger @good)[0]) '2 machine(s) are connected but not admitted.' "machines of another domain"
$bad = $good.Clone(); $bad.HasAdmission = $false; $bad.HasEncryptionKey = $false
Assert-Equal 'This PC has no admission certificate. Join the domain with the DDS Console.' (@(Get-ReplicationProblems -Status $ok @bad) -join '|') "no certificate: said once"
$bad.HasAdmission = $true
Assert-Has (@(Get-ReplicationProblems -Status $ok @bad)[0]) 'Restart-Service DdsNode -Force' "no encryption key: how to get it"
$bad.IsHybridDomain = $false
Assert-Equal 0 @(Get-ReplicationProblems -Status $ok @bad).Count "a domain without these keys needs none"
$bad = $good.Clone(); $bad.FailedSyncs = 2
Assert-Equal 1 @(Get-ReplicationProblems -Status $ok @bad).Count "failed syncs"

$twice  = '2026-12-01T08:00:00Z  WARN dds_node::node: sync: payload apply errors (first 3) peer=12D3 errors=["trust graph add: duplicate JTI rejected: vouch-1"]'
$twice2 = $twice.Replace(']', ', "trust graph add: duplicate JTI rejected: vouch-2"]')
$real   = $twice.Replace(']', ', "trust graph add: signature invalid"]')
function Get-SyncLine { param([int]$Count) "2026-12-01T08:00:00Z  INFO dds_node::node: sync: applied response peer=12D3 ops_merged=1 err_count=$Count" }
Assert-Equal 0 @(Select-SyncErrors @((Get-SyncLine 0), 'other')).Count "sync without errors"
Assert-Equal 0 @(Select-SyncErrors @((Get-SyncLine 1), 'other', $twice, (Get-SyncLine 2), $twice2)).Count "a token that arrived twice is no error"
Assert-Equal (Get-SyncLine 2) (@(Select-SyncErrors @((Get-SyncLine 2), $real)) -join '|') "another error next to it is one"
Assert-Equal (Get-SyncLine 4) (@(Select-SyncErrors @((Get-SyncLine 4), $twice2)) -join '|') "more errors than the log shows"
Assert-Equal (Get-SyncLine 12) (@(Select-SyncErrors @((Get-SyncLine 12), $twice)) -join '|') "twelve is not one"
Assert-Equal 2 @(Select-SyncErrors @((Get-SyncLine 1), (Get-SyncLine 1))).Count "errors without a reason"
Assert-Equal 0 @(Select-SyncErrors @()).Count "an empty log"

Assert-Equal 'Replication: PROBLEM (see above)' (Get-ReplicationResult -Problems 1 -Admitted 5) "last line: problem"
Assert-Equal 'Replication: OK (2 other machine(s) connected)' (Get-ReplicationResult -Problems 0 -Admitted 2) "last line: good"
Assert-Equal 'Replication: OK, but no other machine is connected right now.' (Get-ReplicationResult -Problems 0 -Admitted 0) "last line: alone"

$rules = @(Get-FirewallCommands 'C:\Program Files\DDS\')
Assert-Equal "New-NetFirewallRule -DisplayName 'DDS TCP 4001' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 4001 -Program 'C:\Program Files\DDS\bin\dds-node.exe' -Profile Private,Domain" $rules[0] "the command for the firewall"
Assert-Equal 2 $rules.Count "and one so that machines find each other"
foreach ($rule in $rules) {
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($rule, [ref]$null, [ref]$parseErrors)
    Assert-Equal 0 @($parseErrors).Count "PowerShell can read it"
    Assert-True ($rule -notmatch 'Public|Any') "not on public networks"
}
$steps = Get-ConnectionSteps 'C:\Program Files\DDS'
Assert-True ($steps.StartsWith('1. The Windows firewall blocks other machines') -and $steps.Contains($rules[0])) "nobody connected: the firewall is the first thing to check"
Assert-Has $steps 'C:\Program Files\DDS\config\node.toml' "nobody connected: where the address goes"

# The address from the join file.
$stub = "data_dir = 'x'`n`n[network]`napi_addr = 'pipe:dds-api'`n# bootstrap_peers = ['/ip4/192.168.1.10/tcp/4001/p2p/12D3KooW...']`n"
$joined = 'bootstrap_peers = ["/ip4/192.0.2.10/tcp/4001/p2p/12D3KooWabc"]'
$patched = Add-BootstrapPeers $stub "[network]`nlisten_addr = `"/ip4/0.0.0.0/tcp/4001`"`n$joined`n"
Assert-Has $patched "[network]`n$joined`n" "the service connects where the join file says"
Assert-Equal $stub (Add-BootstrapPeers $stub "[network]`nbootstrap_peers = []`n") "no address in the join file: nothing changes"
Assert-Equal $patched (Add-BootstrapPeers $patched "$joined`n") "an address that is there stays"

$verify = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Verify-DdsReplication.ps1'))
Assert-True ($verify -match "(?s)Write-Host \`$result -ForegroundColor Red\s+exit 1\s+\}\s+Write-Host \`$result -ForegroundColor Green\s+exit 0\s*\z") "the check ends with the result and exit code 1 or 0"

# -------------------------------------------------------------------------
Section "What to keep of a new domain"
$text = Get-DomainBackupText -NodeData 'C:\ProgramData\DDS\node-data' -SecurityKey $true
Assert-Has $text 'domain_key.bin and domain.toml in C:\ProgramData\DDS\node-data' "both files"
Assert-Has $text 'useless without the security key that you touched for the domain. There is no spare.' "and the security key"
Assert-Has (Get-DomainBackupText -NodeData 'C:\x' -SecurityKey $false) 'useless without the domain passphrase.' "or the passphrase"

# -------------------------------------------------------------------------
Section "What is already on this PC"
$pc = New-Pc
Assert-Equal 0 @(Get-ExistingDdsState -InstallRoot $pc.Install -DataRoot $pc.Data).Count "fresh install: the template node.toml is not 'existing state'"
Copy-Item (Join-Path $PSScriptRoot '..\config\node.toml') (Join-Path $pc.Install 'config\node.toml') -Force
Assert-Equal 0 @(Get-ExistingDdsState -InstallRoot $pc.Install -DataRoot $pc.Data).Count "the node.toml that the MSI installs is not 'existing state' either"
Add-Domain $pc -WithKey
$found = @(Get-ExistingDdsState -InstallRoot $pc.Install -DataRoot $pc.Data) -join '|'
Assert-Has $found 'domain signing key' "existing domain: the key is named"
Assert-Has $found 'config\node.toml' "existing domain: a configured node.toml counts"
Assert-Equal 'acme.corp' (Get-TomlString -Path (Join-Path $pc.Data 'node-data\domain.toml') -Key 'name') "TOML value"
Assert-Equal '' (Get-TomlString -Path (Join-Path $pc.Data 'node-data\domain.toml') -Key 'nam') "TOML: unknown key"
Assert-Equal '' (Get-TomlString -Path (Join-Path $pc.Data 'nothing.toml') -Key 'name') "TOML: no file"

# -------------------------------------------------------------------------
Section "Files that dds-node writes (UTF-8 without a mark)"
$school = [string][char]0x0160 + 'kola'
$toml   = Join-Path $pc.Install 'config\node.toml'
New-File $toml "[network.api_auth]`r`nx = 1`r`n`r`n[domain]`r`nname = `"$school`"`r`n"
Assert-Equal $school (Get-TomlString -Path $toml -Key 'name') "a name with an accent is read as it was typed"
Assert-True (Test-NodeTomlHasDomain -Path $toml) "[domain] is found"
Add-WindowsAdminSid -TomlPath $toml -Sid 'S-1-5-21-1'
Assert-Equal "[network.api_auth]|x = 1||windows_admin_sids = [`"S-1-5-21-1`"]|[domain]|name = `"$school`"" ([IO.File]::ReadAllLines($toml) -join '|') "the key is added to its section, the rest is unchanged"
Assert-Equal 0x5B ([IO.File]::ReadAllBytes($toml)[0]) "no byte-order mark is added"
Add-WindowsAdminSid -TomlPath $toml -Sid 'S-1-5-21-2'
Add-WindowsAdminSid -TomlPath $toml -Sid 'S-1-5-21-2'
Assert-Has ([IO.File]::ReadAllText($toml)) 'windows_admin_sids = ["S-1-5-21-1", "S-1-5-21-2"]' "a second account is added once"
New-File $toml "org_hash = `"a`"`r`n"
Add-WindowsAdminSid -TomlPath $toml -Sid 'S-1-5-21-1'
Assert-Equal 'org_hash = "a"||[network.api_auth]|windows_admin_sids = ["S-1-5-21-1"]' ([IO.File]::ReadAllLines($toml) -join '|') "the section is created"
New-File $toml "[network.api_auth]`r`nx = 1`r`n"
Add-WindowsAdminSid -TomlPath $toml -Sid 'S-1-5-21-1'
Assert-Equal '[network.api_auth]|x = 1|windows_admin_sids = ["S-1-5-21-1"]' ([IO.File]::ReadAllLines($toml) -join '|') "the section is the last one"

# -------------------------------------------------------------------------
Section "Why the service did not start"
$log = Join-Path $pc.Data 'logs\dds-node.log'
Assert-Equal '' (Get-NodeStopReason -LogPath $log) "no log yet"
$start  = '2026-10-02T08:00:01.123456Z  INFO dds_node: loading config path=C:\x\node.toml'
$failed = '2026-10-02T08:00:02.000001Z ERROR dds_node::win_service: dds-node stopped: Cannot read C:\x\node.toml: line 3: missing field `org_hash`'
New-File $log "$start`n$failed`n"
$why = 'Cannot read C:\x\node.toml: line 3: missing field `org_hash`'
Assert-Equal $why (Get-NodeStopReason -LogPath $log) "the reason is taken from the log"
$early = [datetime]::SpecifyKind([datetime]'2026-10-02T08:00:02', 'Utc')
Assert-Equal $why (Get-NodeStopReason -LogPath $log -Since $early) "a reason from this start"
Assert-Equal '' (Get-NodeStopReason -LogPath $log -Since $early.AddSeconds(1)) "a reason from before this start is not shown"
New-File $log "$start`n$failed`n$start`n2026-10-02T09:00:00.1Z  INFO dds_node::win_service: SCM Stop received`n"
Assert-Equal '' (Get-NodeStopReason -LogPath $log) "a later start that a person ended has no reason"
New-File $log "$start`n2026-10-02T09:00:00.1Z ERROR dds_node::win_service: dds-node service did not start: DPAPI unseal failed`n"
Assert-Equal 'DPAPI unseal failed' (Get-NodeStopReason -LogPath $log) "it failed before it read its configuration"

# A stand-in for the service: a function goes before the cmdlet of that name.
$service = [pscustomobject]@{ Status = 'Stopped' }
$pipe    = Join-Path $pc.Data 'pipe'
& {
    function Get-Service { param($Name) $service }
    function Start-Service {
        param($Name, $ErrorAction)
        New-File $log "$([DateTime]::UtcNow.ToString('s'))Z ERROR dds_node::win_service: dds-node stopped: no admission`n"
        throw 'Windows says no'
    }
    Assert-Throws { Restart-DdsNodeService -DataRoot $pc.Data -PipePath $pipe } 'did not start. no admission. Details are in ' "a failed start names the reason from the log"
    Remove-Item $log
    function Start-Service { param($Name, $ErrorAction) throw 'Windows says no.' }
    Assert-Throws { Restart-DdsNodeService -DataRoot $pc.Data -PipePath $pipe } 'did not start. Windows says no. Details are in ' "without a log: what Windows said"
    function Start-Service { param($Name, $ErrorAction) $service.Status = 'Running' }
    Assert-Throws { Restart-DdsNodeService -DataRoot $pc.Data -PipePath $pipe -TimeoutSeconds 1 } 'not ready within 1 seconds' "it runs but cannot be asked"
    $service.Status = 'Stopped'
    function Start-Service { param($Name, $ErrorAction) $service.Status = 'Running'; New-File $pipe }
    Restart-DdsNodeService -DataRoot $pc.Data -PipePath $pipe
    Assert-Equal 'Running' $service.Status "a good start returns"
}

# -------------------------------------------------------------------------
Section "Passphrase of a new domain"
Assert-Equal '' (Test-DomainPassphrase 'correct horse battery' 'correct horse battery') "good passphrase"
Assert-Has (Test-DomainPassphrase '' '') 'cannot be empty' "empty"
Assert-Has (Test-DomainPassphrase '            ' '            ') 'cannot be empty' "blanks only"
Assert-Has (Test-DomainPassphrase 'short' 'short') 'at least 12' "too short"
Assert-Has (Test-DomainPassphrase 'correct horse battery' 'Correct horse battery') 'do not match' "typed differently"

# -------------------------------------------------------------------------
Section "Removing the state"
$left = @(Remove-DdsState -Paths (Get-DdsStatePaths -InstallRoot $pc.Install -DataRoot $pc.Data))
Assert-Equal 0 $left.Count "everything is removed"
Assert-True (-not (Test-Path (Join-Path $pc.Data 'node-data'))) "node-data is gone"
Assert-True (-not (Test-Path (Join-Path $pc.Data 'dds.toml'))) "dds.toml is gone"
Assert-True (Restore-NodeTomlTemplate -InstallRoot $pc.Install) "the template is put back"
Assert-Has ([IO.File]::ReadAllText((Join-Path $pc.Install 'config\node.toml'))) 'template' "node.toml is the template, so this PC can join again"
Remove-Item (Join-Path $pc.Install 'config\node.toml.dist')
Assert-True (-not (Restore-NodeTomlTemplate -InstallRoot $pc.Install)) "a missing template is reported"

$locked = Join-Path $pc.Data 'node_key.bin'
New-File $locked
$hold = [IO.File]::Open($locked, 'Open', 'Read', 'None')
try     { $left = @(Remove-DdsState -Paths @($locked)) }
finally { $hold.Dispose() }
Assert-Equal $locked ($left -join '|') "a file in use is reported, not ignored"

# -------------------------------------------------------------------------
Section "Reading the second window"
$rows = @(
    'touch the key                 ',
    'Error: this bundle is for anot',
    'her domain.                   ',
    '                              ',
    'C:\>                          ')
Assert-Equal 'this bundle is for another domain.' (Select-ErrorFromRows $rows) "a wrapped error line is put together"
Assert-Equal '' (Select-ErrorFromRows @('ok        ')) "no error"
Assert-Equal '' (Select-ErrorFromRows @()) "empty screen"
Assert-Equal 'ab12cd34ef56ab12cd34' (Select-FingerprintFromRows @('Bundle fingerprint: ab12cd34ef56ab12cd34     ', '        ')) "fingerprint"
Assert-Equal '' (Select-FingerprintFromRows @('compare the fingerprint with the sender   ')) "a sentence is not a fingerprint"

Assert-Equal 'W. Already there.' (Get-ApiFailureText -What 'W.' -StatusLine 'HTTP/1.1 409 Conflict' -Body '{"error":"x","message":"Already there."}') "API refusal with a message"
Assert-Has (Get-ApiFailureText -What 'W.' -StatusLine 'HTTP/1.1 500 X' -Body 'oops') 'HTTP/1.1 500 X' "API refusal without one"
Assert-Has (Get-DomainKeyWarning 'acme') "in domain 'acme' again" "key warning names the domain"

# -------------------------------------------------------------------------
Section "Is this account set up? (encrypted vault)"
Add-Type -AssemblyName System.Security
$pc = New-Pc
Add-Domain $pc
$sid   = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$plain = [Text.Encoding]::Unicode.GetBytes("vault $sid end")
[IO.File]::WriteAllBytes((Join-Path $pc.Data 'vault.dat'), [Security.Cryptography.ProtectedData]::Protect($plain, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
$probe = Join-Path $PSScriptRoot 'Get-DdsOnboardingState.ps1'
$state = & $probe -InstallRoot $pc.Install -DataRoot $pc.Data
Assert-Equal $true $state.VaultHasCurrentUser "own SID is found"
Assert-Equal 'Health' $state.Branch "own SID: nothing left to set up"
$state = & $probe -InstallRoot $pc.Install -DataRoot $pc.Data -UserSid 'S-1-5-21-1-2-3-4'
Assert-Equal $false $state.VaultHasCurrentUser "another SID is not"
Assert-Equal 'EnrollUser' $state.Branch "another SID: sign-in is offered"
[IO.File]::WriteAllText((Join-Path $pc.Data 'vault.dat'), 'damaged')
$state = & $probe -InstallRoot $pc.Install -DataRoot $pc.Data
Assert-True ($null -eq $state.VaultHasCurrentUser) "an unreadable vault means unknown"

# -------------------------------------------------------------------------
$identity = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin  = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Section "Backup of the domain signing key"
if (-not $isAdmin) {
    Skip-Part 'needs an elevated window'
} else {
    $pc = New-Pc
    Assert-Equal '' (Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root) "no key, no backup"
    Add-Domain $pc -WithKey
    $saved = Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root
    Assert-Has $saved 'DDS-domain-key-acme.corp-' "the folder is named after the domain"
    Assert-Equal 'secret key' ([IO.File]::ReadAllText((Join-Path $saved 'domain_key.bin'))) "the key is copied"
    Assert-True (Test-Path (Join-Path $saved 'domain.toml')) "domain.toml is copied"
    $others = @((Get-Acl $saved).Access | Where-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18', 'S-1-5-32-544')
    })
    Assert-Equal 0 $others.Count "only SYSTEM and Administrators can open it"
    Assert-Equal $saved (Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root) "the same key is not saved twice"
    New-File (Join-Path $pc.Data 'node-data\domain_key.bin') 'another key'
    Assert-True ((Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root) -ne $saved) "another key gets its own folder"

    # What another user of the PC can put next to the key, and what else may
    # carry the name of a backup.
    $pc = New-Pc
    Add-Domain $pc -WithKey
    $node  = Join-Path $pc.Data 'node-data'
    $found = @{}
    foreach ($what in @('link', 'user', 'same', 'busy')) { $found[$what] = Join-Path $pc.Root "DDS-domain-key-acme.corp-$what" }
    [void](New-Item -ItemType Junction -Path $found.link -Value $node)
    New-File (Join-Path $found.user 'domain_key.bin') 'secret key'
    $acl = [IO.Directory]::GetAccessControl($found.user)
    $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
    [IO.Directory]::SetAccessControl($found.user, $acl)
    [void][IO.Directory]::CreateDirectory($found.same)
    [void](New-Item -ItemType HardLink -Path (Join-Path $found.same 'domain_key.bin') -Value (Join-Path $node 'domain_key.bin'))
    New-File (Join-Path $found.busy 'domain_key.bin') 'secret key'
    $hold = [IO.File]::Open((Join-Path $found.busy 'domain_key.bin'), 'Open', 'Read', 'None')
    try     { $saved = Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root }
    finally { $hold.Dispose() }
    Assert-True ($saved -ne $found.link) "a link that leads back to the original is no backup"
    Assert-True ($saved -ne $found.user) "a folder that belongs to an ordinary user is no backup"
    Assert-True ($saved -ne $found.same) "the original under a second name is no backup"
    Assert-True (Test-Path (Join-Path $saved 'domain_key.bin')) "a folder that cannot be read does not stop the backup"
    foreach ($what in @('link', 'user', 'same', 'busy')) {
        # Removes the junction itself, not what it leads to.
        if ($what -eq 'link') { [IO.Directory]::Delete($found.link) } else { Remove-Item -LiteralPath $found[$what] -Recurse -Force }
    }
    Assert-Equal $saved (Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root) "the copy made then is found again"

    # While the key is in use nobody can tell a copy from the original.
    $hold = [IO.File]::Open((Join-Path $node 'domain_key.bin'), 'Open', 'Read', 'Read')
    try     { $second = Backup-DomainKey -DataRoot $pc.Data -BackupRoot $pc.Root }
    finally { $hold.Dispose() }
    Assert-True ($second -ne $saved -and (Test-Path (Join-Path $second 'domain_key.bin'))) "a key in use is copied once more"
}

Section "Reset-DdsBootstrap.ps1"
if (-not $isAdmin) {
    Skip-Part 'needs an elevated window'
} elseif ((Get-Service -Name 'Dds*' -ErrorAction SilentlyContinue) -or (Test-Path 'HKLM:\SOFTWARE\DDS')) {
    Skip-Part 'DDS is installed on this PC'
} else {
    function Invoke-Reset {
        param($Pc, [string[]]$Switches)
        $out = & $powershellExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Reset-DdsBootstrap.ps1') `
            @Switches -InstallRoot $Pc.Install -DataRoot $Pc.Data
        return [pscustomobject]@{ Code = $LASTEXITCODE; Text = (@($out) -join "`n") }
    }
    $pc = New-Pc
    Add-Domain $pc -WithKey
    $key = Join-Path $pc.Data 'node-data\domain_key.bin'
    $r = Invoke-Reset $pc @('-Force')
    Assert-Equal 1 $r.Code "-Force alone does not wipe a domain key"
    Assert-Has $r.Text 'Nothing was wiped' "-Force alone: says so"
    Assert-True (Test-Path $key) "-Force alone: the key is still there"

    $hold = [IO.File]::Open((Join-Path $pc.Data 'node_key.bin'), 'Open', 'Read', 'None')
    try     { $r = Invoke-Reset $pc @('-Force', '-DeleteDomainKey') }
    finally { $hold.Dispose() }
    Assert-Equal 1 $r.Code "a file in use: not a success"
    Assert-Has $r.Text 'Error: Reset is NOT complete' "a file in use: says so"
    Assert-True (-not $r.Text.Contains('Reset complete')) "a file in use: no success message"

    $registry = 'HKLM:\SOFTWARE\DDS'
    try {
        [void](New-Item -Path "$registry\State" -Force)
        [void](New-ItemProperty -Path "$registry\State" -Name EnrolledSids -PropertyType MultiString -Value @('S-1-5-21-1'))
        [void](New-ItemProperty -Path "$registry\State" -Name Provisioned -PropertyType DWord -Value 1)
        [void](New-Item -Path "$registry\AuthBridge" -Force)
        [void](New-ItemProperty -Path "$registry\AuthBridge" -Name DeviceUrn -Value 'urn:vouchsafe:old')
        [void](New-ItemProperty -Path "$registry\AuthBridge" -Name HmacSecretPath -Value 'kept')
        $r = Invoke-Reset $pc @('-Force', '-DeleteDomainKey')
        Assert-True (-not (Test-Path "$registry\State")) "the registry no longer lists set-up accounts"
        Assert-Equal 'HmacSecretPath' (@((Get-Item "$registry\AuthBridge").Property) -join '|') "the old device is forgotten, the installer's values stay"
    } finally {
        # Only this test created the key: it runs only where there was none.
        Remove-Item -Path $registry -Recurse -Force -ErrorAction SilentlyContinue
    }
    Assert-Equal 0 $r.Code "second try: done"
    Assert-Has $r.Text 'Reset complete' "second try: says so"
    Assert-True (-not (Test-Path (Join-Path $pc.Data 'node-data'))) "node-data is gone"
    Assert-Has ([IO.File]::ReadAllText((Join-Path $pc.Install 'config\node.toml'))) 'template' "this PC can join again"
}

Section "Cancelling Reset-DdsBootstrap.ps1 and Uninstall-Dds.ps1"
if (-not $isAdmin) {
    Skip-Part 'needs an elevated window'
} elseif ((Get-Service -Name 'Dds*' -ErrorAction SilentlyContinue) -or (Test-Path 'HKLM:\SOFTWARE\DDS')) {
    Skip-Part 'DDS is installed on this PC'
} else {
    $pc = New-Pc
    Add-Domain $pc -WithKey
    foreach ($file in @('Reset-DdsBootstrap.ps1', 'Uninstall-Dds.ps1')) {
        $out = 'no' | & $powershellExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $file) -InstallRoot $pc.Install -DataRoot $pc.Data
        Assert-Equal 3 $LASTEXITCODE "${file}: exit code 3"
        Assert-Has (@($out) -join "`n") 'Cancelled. Nothing on this PC was changed.' "${file}: says so"
        Assert-True (Test-Path (Join-Path $pc.Data 'node-data\domain_key.bin')) "${file}: the key is still there"
    }
    Assert-Has (@($out) -join "`n") "$env:ProgramData\DDS-domain-key-..." "the uninstall names the folder that is kept"
}

} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Tests
