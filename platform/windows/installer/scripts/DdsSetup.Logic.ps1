<#
.SYNOPSIS
    Functions shared by the DDS setup scripts (Bootstrap, Enroll, Reset,
    Uninstall, Backup) and by DdsConsole.ps1.

.DESCRIPTION
    Dot-source this file; it does nothing on its own. Keep it free of side
    effects at load time so DdsSetup.Logic.Tests.ps1 can load it too.

    TOML files are read with [IO.File]: dds-node writes them as UTF-8 without a
    byte-order mark, which Get-Content of Windows PowerShell 5.1 takes for ANSI,
    so that names with accents come out garbled.
#>

function ConvertTo-ProcessArgument {
    # One argument of a Windows command line, quoted so that the other program
    # reads exactly $Value. The rules are those of CommandLineToArgvW and of the
    # C runtime: a quote needs a backslash in front of it, and backslashes count
    # double when a quote follows them, also the closing one.
    #
    # **Security**: Start-Process joins its arguments with blanks and quotes
    # nothing. Every value goes through here: an ID, a file name or a typed name
    # could otherwise end its quotes and add options of its own.
    param([string]$Value)
    if ($Value -and $Value -notmatch '[\s"]') { return $Value }
    $quoted = [Regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $quoted = [Regex]::Replace($quoted, '(\\+)\z', '$1$1')
    return '"' + $quoted + '"'
}

function Join-ProcessArguments {
    # The command line for Start-Process -ArgumentList and
    # ProcessStartInfo.Arguments.
    param([string[]]$Values)
    return (@($Values | ForEach-Object { ConvertTo-ProcessArgument $_ }) -join ' ')
}

function Test-DomainText {
    # '' when $Value can be a domain name or an org tag, otherwise the sentence
    # to show. Both are written into node.toml, and Windows PowerShell 5.1 does
    # not escape a quote in what it passes to dds-node.exe.
    param([string]$Value, [string]$What)
    if ($Value -match '[\p{Cc}"\\]' -or $Value.StartsWith('-')) {
        return "$What cannot contain a double quote, a backslash or a tab, and cannot begin with a minus sign."
    }
    return ''
}

function Get-TomlString {
    # Value of a `key = "value"` line, or '' when the file or the key is missing.
    param([string]$Path, [string]$Key)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $text = [IO.File]::ReadAllText($Path)
    if ($text -match ('(?m)^\s*' + [Regex]::Escape($Key) + '\s*=\s*"([^"]*)"')) { return $Matches[1] }
    return ''
}

function Test-NodeTomlHasDomain {
    # The MSI always installs a template node.toml, so the file being there
    # says nothing. Only a [domain] section means this PC belongs to a domain.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    return [IO.File]::ReadAllText($Path) -match '(?m)^\s*\[domain\]'
}

function Add-WindowsAdminSid {
    # Adds $Sid to [network.api_auth].windows_admin_sids of a TOML file, unless
    # it is there. Creates the key, and the section, when they are missing.
    param([Parameter(Mandatory)][string]$TomlPath, [Parameter(Mandatory)][string]$Sid)
    $out = New-Object 'System.Collections.Generic.List[string]'
    $inSection = $false
    $stamped   = $false
    foreach ($line in [IO.File]::ReadAllLines($TomlPath)) {
        if ($line -match '^\s*\[([^\]]+)\]') {
            if ($inSection -and -not $stamped) {
                $out.Add("windows_admin_sids = [`"$Sid`"]")
                $stamped = $true
            }
            $inSection = ($Matches[1] -eq 'network.api_auth')
        } elseif ($inSection -and $line -match '^\s*windows_admin_sids\s*=\s*\[([^\]]*)\]') {
            $current = $Matches[1]
            if ($current -notmatch [Regex]::Escape($Sid)) {
                $appended = if ($current.Trim()) { "$current, `"$Sid`"" } else { "`"$Sid`"" }
                $line = $line -replace 'windows_admin_sids\s*=\s*\[[^\]]*\]', "windows_admin_sids = [$appended]"
            }
            $stamped = $true
        }
        $out.Add($line)
    }
    if (-not $stamped) {
        if (-not $inSection) { $out.Add(''); $out.Add('[network.api_auth]') }
        $out.Add("windows_admin_sids = [`"$Sid`"]")
    }
    [IO.File]::WriteAllLines($TomlPath, $out.ToArray(), (New-Object Text.UTF8Encoding $false))
}

function Get-ExistingDdsState {
    # Lists what a new domain would overwrite. Empty on a fresh install.
    param([string]$InstallRoot, [string]$DataRoot)
    $nodeData = Join-Path $DataRoot 'node-data'
    $found = @()
    foreach ($item in @(
        @{ Path = (Join-Path $nodeData 'domain.toml');    Label = 'node-data\domain.toml' }
        @{ Path = (Join-Path $nodeData 'domain_key.bin'); Label = 'node-data\domain_key.bin (the domain signing key)' }
        @{ Path = (Join-Path $nodeData 'p2p_key.bin');    Label = 'node-data\p2p_key.bin' }
        @{ Path = (Join-Path $nodeData 'admission.cbor'); Label = 'node-data\admission.cbor' }
        @{ Path = (Join-Path $DataRoot 'node_key.bin');   Label = 'node_key.bin (this PC''s identity)' }
    )) {
        if (Test-Path -LiteralPath $item.Path) { $found += $item.Label }
    }
    if (Test-NodeTomlHasDomain -Path (Join-Path $InstallRoot 'config\node.toml')) { $found += 'config\node.toml' }
    return $found
}

function Test-DomainPassphrase {
    # '' when the passphrase can be used, otherwise the sentence to show.
    param([string]$First, [string]$Second)
    if ([string]::IsNullOrWhiteSpace($First)) { return 'The passphrase cannot be empty.' }
    if ($First.Length -lt 12) { return 'The passphrase is too short. Use at least 12 characters.' }
    if ($First -cne $Second) { return 'The two passphrases do not match. Try again.' }
    return ''
}

function Restore-NodeTomlTemplate {
    # Puts the unconfigured node.toml back so this PC can join a domain again
    # without reinstalling DDS. $false when the template is not installed.
    param([string]$InstallRoot)
    $template = Join-Path $InstallRoot 'config\node.toml.dist'
    if (-not (Test-Path -LiteralPath $template)) { return $false }
    Copy-Item -LiteralPath $template -Destination (Join-Path $InstallRoot 'config\node.toml') -Force
    return $true
}

function Get-DdsStatePaths {
    # Everything that ties this PC to a domain. dds.toml is what
    # `dds-node provision` writes; left behind, it would describe the old domain.
    param([string]$InstallRoot, [string]$DataRoot)
    return @(
        (Join-Path $DataRoot    'node-data'),
        (Join-Path $DataRoot    'node_key.bin'),
        (Join-Path $DataRoot    'node-passphrase.dpapi'),
        (Join-Path $DataRoot    'provision.dds'),
        (Join-Path $DataRoot    'dds.toml'),
        (Join-Path $InstallRoot 'config\node.toml'),
        (Join-Path $DataRoot    'bootstrap\.in-progress.json'),
        (Join-Path $DataRoot    'join.env'),
        (Join-Path $DataRoot    'bootstrap.env')
    )
}

function Remove-DdsState {
    # Deletes the paths and returns those that are still there afterwards.
    param([string[]]$Paths)
    foreach ($p in $Paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop }
        catch { Write-Host "  Could not remove ${p}: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    return @($Paths | Where-Object { Test-Path -LiteralPath $_ })
}

function Remove-DdsRegistryState {
    # What DDS noted in the registry about its domain: the device URN that the
    # sign-in screen asks for, and which accounts are set up (State). The bridge
    # writes State again when it starts. Returns what is still there afterwards.
    $bridge = 'HKLM:\SOFTWARE\DDS\AuthBridge'
    $state  = 'HKLM:\SOFTWARE\DDS\State'
    Remove-ItemProperty -Path $bridge -Name DeviceUrn -ErrorAction SilentlyContinue
    Remove-Item -Path $state -Recurse -Force -ErrorAction SilentlyContinue
    if ($null -ne (Get-ItemProperty -Path $bridge -Name DeviceUrn -ErrorAction SilentlyContinue)) { "$bridge\DeviceUrn" }
    if (Test-Path $state) { $state }
}

function Get-NodeStopReason {
    # Why the DdsNode service ended, in its own words, or ''. It writes the
    # reason at the end of its log. Every start begins with 'loading config', so
    # a reason above that line belongs to an earlier start; so does one from
    # before $Since.
    param([string]$LogPath, [datetime]$Since = [datetime]::MinValue)
    $from  = $Since.ToUniversalTime().ToString('s')
    $lines = @(Get-Content -LiteralPath $LogPath -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue)
    for ($i = $lines.Count - 1; $i -ge 0; $i--) {
        if ($lines[$i] -match '^(\S{19})\S*\s.*?dds-node (?:stopped|crashed|service did not start|service failed): (.+)$') {
            if ([string]::CompareOrdinal($Matches[1], $from) -lt 0) { return '' }
            return $Matches[2].Trim()
        }
        if ($lines[$i].Contains('loading config')) { return '' }
    }
    return ''
}

function Restart-DdsNodeService {
    # Starts DdsNode with the node.toml written just now and waits until it can
    # be asked. A service that runs already would keep its old configuration, so
    # it is stopped first. Throws with the reason that the service gave.
    param([string]$DataRoot, [int]$TimeoutSeconds = 15, [string]$PipePath = '\\.\pipe\dds-api')
    $svc = Get-Service -Name DdsNode
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name DdsNode -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    $since = Get-Date
    $why   = ''
    try { Start-Service -Name DdsNode -ErrorAction Stop } catch { $why = $_.Exception.Message }
    for ($i = 0; -not $why -and $i -lt 2 * $TimeoutSeconds; $i++) {
        if (Test-Path $PipePath) { return }
        if ((Get-Service -Name DdsNode).Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 500
    }
    $log    = Join-Path $DataRoot 'logs\dds-node.log'
    $reason = Get-NodeStopReason -LogPath $log -Since $since
    if ($reason) { $why = $reason }
    if (-not $why) { $why = "It was not ready within $TimeoutSeconds seconds." }
    throw "The DdsNode service did not start. $($why.TrimEnd('.', ' ')). Details are in $log. Correct the cause, then try again."
}

function Stop-DdsServices {
    # Stops the services and returns the names of those that are still running.
    param(
        [string[]]$Names = @('DdsPolicyAgent', 'DdsAuthBridge', 'DdsNode'),
        [int]$TimeoutSeconds = 30
    )
    $running = @()
    foreach ($name in $Names) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') { continue }
        Write-Host "  Stopping $name..."
        try {
            Stop-Service -Name $name -Force -ErrorAction Stop
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($TimeoutSeconds))
        } catch {
            Write-Host "  $name did not stop: $($_.Exception.Message)" -ForegroundColor Yellow
        }
        $svc.Refresh()
        if ($svc.Status -ne 'Stopped') { $running += $name }
    }
    return $running
}

function Get-DomainKeyWarning {
    param([string]$DomainName)
    $name = if ($DomainName) { "domain '$DomainName'" } else { 'this domain' }
    return "WARNING: this PC holds the domain signing key. If you wipe it without a backup, you can never add or revoke a PC in $name again."
}

function Find-DomainKeyBackup {
    # The folder that already holds a copy of $Key, or ''. Every user can
    # create folders in ProgramData, and the original is deleted because this
    # one is found: a link may lead back to the original, and a folder that
    # belongs to an ordinary user can lose its contents at any time.
    # dds-node uninstall-cleanup (uninstall.rs) looks for the same folders.
    param([string]$Key, [string]$BackupRoot, [string]$Filter)
    # Nothing else can open the original meanwhile, so whatever is read below
    # is another file. When it is in use, a new copy is made instead.
    try { $original = [IO.File]::Open($Key, 'Open', 'Read', 'None') } catch { return '' }
    try {
        $hash = (Get-FileHash -InputStream $original).Hash
        foreach ($folder in @(Get-ChildItem -LiteralPath $BackupRoot -Directory -Filter $Filter -ErrorAction SilentlyContinue)) {
            if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            try {
                $owner = [IO.Directory]::GetAccessControl($folder.FullName, 'Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value
                if ($owner -notin @('S-1-5-18', 'S-1-5-32-544')) { continue }   # SYSTEM, Administrators
                $copy = Join-Path $folder.FullName 'domain_key.bin'
                if ((Get-FileHash -LiteralPath $copy -ErrorAction Stop).Hash -eq $hash) { return $folder.FullName }
            } catch { }   # a folder that cannot be read is no backup
        }
        return ''
    } finally {
        $original.Dispose()
    }
}

function Backup-DomainKey {
    # Copies the domain signing key to a new folder that only Administrators
    # and SYSTEM can open. Returns the folder, or '' when there is no key here.
    # Throws when the copy cannot be proven good, so callers never delete the
    # original on the strength of a bad backup.
    param([string]$DataRoot, [string]$BackupRoot = $env:ProgramData)
    $nodeData = Join-Path $DataRoot 'node-data'
    $key      = Join-Path $nodeData 'domain_key.bin'
    if (-not (Test-Path -LiteralPath $key)) { return '' }

    $name = (Get-TomlString -Path (Join-Path $nodeData 'domain.toml') -Key 'name') -replace '[^A-Za-z0-9._-]', '_'
    if (-not $name) { $name = 'domain' }

    # Uninstall-Dds.ps1 and the MSI it starts both ask for a backup; one is
    # enough.
    $saved = Find-DomainKeyBackup -Key $key -BackupRoot $BackupRoot -Filter "DDS-domain-key-$name-*"
    if ($saved) { return $saved }

    $dest = Join-Path $BackupRoot ('DDS-domain-key-{0}-{1:yyyyMMdd-HHmmss}-{2}' -f $name, (Get-Date), (Get-Random -Maximum 10000))
    if (Test-Path -LiteralPath $dest) { throw "The backup folder $dest already exists." }

    # The folder is created with its final permissions in one step: ordinary
    # users may create files under ProgramData, so there must be no moment in
    # which they could put something into it.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm('O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [IO.Directory]::CreateDirectory($dest, $acl) | Out-Null

    foreach ($file in @('domain_key.bin', 'domain.toml')) {
        $source = Join-Path $nodeData $file
        if (-not (Test-Path -LiteralPath $source)) { continue }
        $copy = Join-Path $dest $file
        Copy-Item -LiteralPath $source -Destination $copy
        if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $copy).Hash) {
            throw "The copy of $file in $dest is damaged."
        }
    }
    return $dest
}

# -- Console window: read back what dds-node printed -----------------------
# dds-node needs a real console for the security-key touch and the passphrase
# prompt, so its output cannot be redirected. Read it off the screen instead.

function Join-WrappedRows {
    # One printed line, put back together from the screen rows it wrapped over.
    param([string[]]$Rows, [int]$Start)
    $line = $Rows[$Start]
    for ($i = $Start + 1; $i -lt $Rows.Count; $i++) {
        # One blank in the last column can be a wrapped space; two are the end.
        if ($Rows[$i - 1].EndsWith('  ') -or -not $Rows[$i].Trim()) { break }
        $line += $Rows[$i]
    }
    return $line.Trim()
}

function Select-ErrorFromRows {
    param([string[]]$Rows)
    if (-not $Rows) { return '' }
    for ($i = @($Rows).Count - 1; $i -ge 0; $i--) {
        if ($Rows[$i] -match '^\s*Error:\s*\S') {
            return ((Join-WrappedRows -Rows $Rows -Start $i) -replace '^Error:\s*', '')
        }
    }
    return ''
}

function Select-FingerprintFromRows {
    param([string[]]$Rows)
    if (-not $Rows) { return '' }
    for ($i = @($Rows).Count - 1; $i -ge 0; $i--) {
        if ($Rows[$i] -match 'fingerprint') {
            $line = Join-WrappedRows -Rows $Rows -Start $i
            if ($line -match 'fingerprint:\s*([0-9A-Fa-f][0-9A-Fa-f:\- ]{14,}[0-9A-Fa-f])') { return $Matches[1] }
        }
    }
    return ''
}

function Get-ConsoleRows {
    # The last rows on this console's screen, each padded to the full width.
    $ui   = $Host.UI.RawUI
    $last = $ui.CursorPosition.Y
    $top  = [Math]::Max(0, $last - 60)
    $area = New-Object System.Management.Automation.Host.Rectangle(0, $top, ($ui.BufferSize.Width - 1), $last)
    $cells = $ui.GetBufferContents($area)
    $rows = New-Object 'System.Collections.Generic.List[string]'
    for ($y = 0; $y -lt $cells.GetLength(0); $y++) {
        $row = New-Object Text.StringBuilder
        for ($x = 0; $x -lt $cells.GetLength(1); $x++) {
            # Not inside the call: there the comma would separate arguments.
            $cell = $cells[$y, $x]
            [void]$row.Append($cell.Character)
        }
        $rows.Add($row.ToString())
    }
    return $rows.ToArray()
}

function Save-ChildResult {
    # Called by the second window before it waits or closes. The exit code is
    # kept too: closing the window with X afterwards would replace it.
    param([string]$Path, [int]$ExitCode)
    $rows = @(Get-ConsoleRows)
    @{
        code        = $ExitCode
        error       = (Select-ErrorFromRows -Rows $rows)
        fingerprint = (Select-FingerprintFromRows -Rows $rows)
    } | ConvertTo-Json | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-ScreenError {
    # The last error on this console's screen, or '' when it cannot be read.
    try { return (Select-ErrorFromRows -Rows @(Get-ConsoleRows)) } catch { return '' }
}

# -- Do this PC and the others share their data? ----------------------------

function Get-FirewallCommands {
    # The MSI adds no firewall rule and a service gets no "Allow access?"
    # window, so Windows keeps other machines out until an administrator lets
    # them in. TCP 4001 carries the data; with UDP 5353 machines in one network
    # find each other. Not on public networks.
    param([string]$InstallRoot)
    $exe = ($InstallRoot.TrimEnd('\') + '\bin\dds-node.exe') -replace "'", "''"
    foreach ($port in @('TCP 4001', 'UDP 5353')) {
        $protocol, $number = $port -split ' '
        "New-NetFirewallRule -DisplayName 'DDS $port' -Direction Inbound -Action Allow -Protocol $protocol -LocalPort $number -Program '$exe' -Profile Private,Domain"
    }
}

function Select-SyncErrors {
    # The lines about a sync with errors in the log of dds-node. A token that
    # arrives twice, as news and by sync, is no error: it is there. The same
    # rule as sync_errors in dds-common.sh of Linux and macOS.
    param([string[]]$Lines)
    $held = ''
    foreach ($line in $Lines) {
        if ($line -match 'err_count=[1-9]') {
            if ($held) { $held }
            $held = $line
        } elseif ($held -and $line -match 'payload apply errors') {
            # The reasons follow in the next line of the same sync, three at most.
            $reasons = $line -replace '"trust graph add: duplicate JTI rejected: [^"]*"', ''
            if ($held -notmatch 'err_count=[1-3]\b' -or $reasons -notmatch 'errors=\[[, ]*\]') { $held }
            $held = ''
        }
    }
    if ($held) { $held }
}

function Get-ReplicationProblems {
    # What keeps this PC and the others from sharing their data, one sentence
    # each. $Status is the answer of /v1/status.
    param($Status, [bool]$HasDomainKey, [bool]$HasAdmission, [bool]$HasEncryptionKey, [bool]$IsHybridDomain, [int]$FailedSyncs)
    if ($Status.trusted_roots -eq 0) {
        if ($HasDomainKey) {
            "The domain has no admin yet. Create the first one: 'Admin Setup...' in the menu of the DDS tray icon."
        } else {
            "This PC trusts no admin, so nothing an admin approves counts here. It joined with a file from before the first admin. Leave the domain ('Leave domain...' in the DDS Console) and join again with a new file from the first machine."
        }
    }
    $strangers = $Status.connected_peers - $Status.admitted_peers
    if ($strangers -gt 0) {
        "$strangers machine(s) are connected but not admitted. Both must belong to the same domain."
    }
    if (-not $HasAdmission) {
        "This PC has no admission certificate. Join the domain with the DDS Console."
    } elseif ($IsHybridDomain -and -not $HasEncryptionKey) {
        "The admission certificate has no encryption key. Restart the service once; it adds the key: Restart-Service DdsNode -Force"
    }
    if ($FailedSyncs -gt 0) { "The log shows failed syncs, see the lines above." }
}

function Add-BootstrapPeers {
    # 'dds-node provision' writes the addresses of the join file into dds.toml.
    # The service reads node.toml, which needs the same line under [network].
    param([string]$NodeToml, [string]$Provisioned)
    if ($NodeToml -match '(?m)^\s*bootstrap_peers\s*=') { return $NodeToml }
    if ($Provisioned -notmatch '(?m)^(bootstrap_peers\s*=\s*\[[^\]\r\n]*"[^\]\r\n]*\])') { return $NodeToml }
    $line = $Matches[1].Replace('$', '$$')
    return ($NodeToml -replace '(?m)^\[network\][^\r\n]*', "`$0`n$line")
}

function Get-FirewallText {
    param([string]$InstallRoot)
    return @(
        "The Windows firewall blocks other machines until an administrator allows TCP port 4001 for dds-node.exe. The first machine needs this: the others connect to it. The second command lets machines in one network find each other. Run both in PowerShell as administrator, on the first machine at least:"
        @(Get-FirewallCommands $InstallRoot | ForEach-Object { "   $_" })
    ) -join "`r`n"
}

function Get-ConnectionSteps {
    # What to check when no other machine is connected, the firewall first.
    param([string]$InstallRoot)
    return @(
        "1. $(Get-FirewallText $InstallRoot)"
        "2. The other machines are switched on and DDS runs there."
        "3. Machines in different networks connect through the address in bootstrap_peers in $($InstallRoot.TrimEnd('\'))\config\node.toml; the join file brings the first machine's. If there is none, or that address has changed, write the address and the peer ID of a machine that is running there, for example"
        '   bootstrap_peers = ["/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW..."]'
        "   and restart DDS: Restart-Service DdsNode -Force"
    ) -join "`r`n"
}

function Get-ReplicationResult {
    # The last line of the replication check.
    param([int]$Problems, [int]$Admitted)
    if ($Problems -gt 0) { return 'Replication: PROBLEM (see above)' }
    if ($Admitted -eq 0) { return 'Replication: OK, but no other machine is connected right now.' }
    return "Replication: OK ($Admitted other machine(s) connected)"
}

# -- The domain key --------------------------------------------------------

function Get-DomainBackupText {
    # What has to be kept so that the domain can still be managed after this PC
    # is gone. $SecurityKey: a security key protects the domain key, otherwise a
    # passphrase does.
    param([string]$NodeData, [bool]$SecurityKey)
    $text = "Back up two files now: domain_key.bin and domain.toml in $NodeData. Without them no machine can ever be added to this domain, renewed or blocked, and they cannot be made again. "
    if ($SecurityKey) {
        return $text + "The backup is useless without the security key that you touched for the domain. There is no spare. Keep that key safe too, but not together with the files."
    }
    return $text + "The backup is useless without the domain passphrase. Write the passphrase down and keep it safe too, but not together with the files."
}

function Get-ApiFailureText {
    # A plain sentence for a call that the local DDS service refused.
    param([string]$What, [string]$StatusLine, [string]$Body)
    $why = ''
    try {
        $reply = $Body | ConvertFrom-Json -ErrorAction Stop
        $prop = $reply.PSObject.Properties['message']
        if ($null -ne $prop) { $why = [string]$prop.Value }
    } catch { $why = '' }
    if (-not $why) { $why = "The DDS service answered: $StatusLine $Body".Trim() }
    return "$What $why"
}
