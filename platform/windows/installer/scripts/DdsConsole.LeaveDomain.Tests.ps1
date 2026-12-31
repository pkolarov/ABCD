<#
.SYNOPSIS
    Plain-PowerShell (no external module) tests for the "Leave domain" flow
    and for every other way DDS deletes a domain key: DdsConsole.ps1,
    Reset-DdsBootstrap.ps1 and Bootstrap-DdsDomain.ps1.

.DESCRIPTION
    DdsConsole.ps1 self-elevates and builds its WPF window at load, so it can't
    be dot-sourced. This file parses it, takes the functions of the flow out of
    the AST, and RUNS them against temporary folders, with the window, the node
    and the child processes replaced by stand-ins. It covers:

      * the copy of the domain key: exact, outside everything DDS deletes, and
        required (with its own tick box) before anything is wiped;
      * the revocation: signed outside node-data\, checked, and never reported
        as delivered; a failed signing deletes nothing;
      * the wipe: honest result, a retry that doesn't ask for the key again;
      * Reset-DdsBootstrap.ps1: refuses the domain key on -Force alone, and
        returns an error when files are left behind;
      * "Start a new domain" and "Discard and start over": the same protection,
        in the console and in the wipe part of Bootstrap-DdsDomain.ps1.

    With -NodeBinary <dds-node.exe> it also signs with the real program and
    runs the import command that the page shows, so a wrong option can't
    come back unnoticed.

    The Reset-DdsBootstrap.ps1 runs need administrator rights and are skipped
    on a machine where DDS is installed: the script stops the real services.

    Run:  powershell -NoProfile -ExecutionPolicy Bypass -File DdsConsole.LeaveDomain.Tests.ps1
    Exit code is 0 iff every assertion passed.
#>
[CmdletBinding()]
param([string]$NodeBinary = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$consoleScript = Join-Path $PSScriptRoot "DdsConsole.ps1"
$resetSource   = Join-Path $PSScriptRoot "Reset-DdsBootstrap.ps1"
$bootSource    = Join-Path $PSScriptRoot "Bootstrap-DdsDomain.ps1"

# -- Tiny assertion harness (mirrors Watchdog-DdsNode.Tests.ps1) ----------
$script:passed   = 0
$script:failed   = 0
$script:messages = New-Object System.Collections.Generic.List[string]

function Assert-True {
    param([bool]$Condition, [Parameter(Mandatory)] [string]$Label)
    if ($Condition) {
        $script:passed++
        $script:messages.Add("  [PASS] $Label")
    } else {
        $script:failed++
        $script:messages.Add("  [FAIL] $Label  -- condition was false")
    }
}

function Assert-Equal {
    param($Expected, $Actual, [Parameter(Mandatory)] [string]$Label)
    if ($Expected -ceq $Actual) {
        $script:passed++
        $script:messages.Add("  [PASS] $Label  (=[$Actual])")
    } else {
        $script:failed++
        $script:messages.Add("  [FAIL] $Label  -- expected [$Expected], got [$Actual]")
    }
}

function Section { param([string]$Name) $script:messages.Add(""); $script:messages.Add($Name) }

# -- Parse the scripts under test ------------------------------------------
Section "Parsing"
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($consoleScript, [ref]$tokens, [ref]$errors)
Assert-True (@($errors).Count -eq 0) "DdsConsole.ps1 parses with no syntax errors"
$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($resetSource, [ref]$tokens, [ref]$errors)
Assert-True (@($errors).Count -eq 0) "Reset-DdsBootstrap.ps1 parses with no syntax errors"
$tokens = $null; $errors = $null
$bootAst = [System.Management.Automation.Language.Parser]::ParseFile($bootSource, [ref]$tokens, [ref]$errors)
Assert-True (@($errors).Count -eq 0) "Bootstrap-DdsDomain.ps1 parses with no syntax errors"

function Get-FunctionText {
    param([string]$Name)
    $fn = $ast.FindAll({
            param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
                      ($n.Name -eq $Name)
        }, $true) | Select-Object -First 1
    if ($null -eq $fn) { throw "function $Name not found in DdsConsole.ps1" }
    return $fn.Extent.Text
}

# The helpers that the console dot-sources (quoting among them).
. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")
. (Join-Path $PSScriptRoot "DdsConsole.Logic.ps1")

# Load the real functions of the flow. Set-DecomStatus, Set-DecomLock,
# Select-DomainKeyBackupFolder and Show-DdsQuestion need WPF / a person, so
# they are replaced.
foreach ($name in @('Test-PathInside', 'Test-SameContent',
        'Get-DomainKeyProtection', 'Get-DomainKeyProtectionText', 'Test-DomainKeyBackup',
        'Save-DomainKeyBackup', 'Get-DecomBlocker', 'Get-ResetArguments', 'Start-DdsPowerShell',
        'New-SelfRevocationPayload', 'Get-RevocationInstructions', 'Get-LocalPeerId',
        'Get-DecomReadiness', 'Update-DecomButton', 'Enter-DecomPage', 'Save-DecomKeyCopy', 'Save-SelfRevocation',
        'Invoke-LeaveDomain', 'Confirm-DomainKeyRemoval', 'Run-Bootstrap')) {
    . ([scriptblock]::Create((Get-FunctionText $name)))
}

# A folder name with a space, a quote and a dollar sign: all legal in Windows
# paths, and each breaks a different kind of careless quoting.
$root = Join-Path ([IO.Path]::GetTempPath()) ("dds leave o'test `$x " + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $root | Out-Null

function New-Dir { param([string]$Path) New-Item -ItemType Directory -Force -Path $Path | Out-Null; return $Path }
function Set-Bytes { param([string]$Path, [byte[]]$Bytes) [IO.File]::WriteAllBytes($Path, $Bytes) }

try {
    # ---------------------------------------------------------------------
    Section "Helpers"
    Assert-True (Test-PathInside -Path 'C:\ProgramData\DDS\x' -Parent 'C:\ProgramData\DDS')  "a subfolder is inside"
    Assert-True (Test-PathInside -Path 'c:\programdata\dds\'  -Parent 'C:\ProgramData\DDS')  "the folder itself is inside, whatever the case"
    Assert-True (-not (Test-PathInside -Path 'C:\ProgramData\DDS-copy' -Parent 'C:\ProgramData\DDS')) "a similar name next to it is not inside"
    Assert-True (Test-PathInside -Path 'C:\ProgramData\DDS\..\DDS\x' -Parent 'C:\ProgramData\DDS') "'..' does not get around the check"

    foreach ($q in @(0x27, 0x2018, 0x2019, 0x201A, 0x201B)) {
        $value  = 'E:\Peter' + [char]$q + 's keys ' + [char]$q + ';exit 7;' + [char]$q
        $result = & ([scriptblock]::Create("'" + (ConvertTo-SingleQuotedLiteral $value) + "'"))
        Assert-Equal $value $result ("a path with quote character U+{0:X4} stays one literal" -f $q)
    }

    $k = Join-Path $root 'v.bin'
    foreach ($case in @(@(1, 'none'), @(4, 'none'), @(2, 'passphrase'), @(5, 'passphrase'), @(3, 'securitykey'), @(9, 'unknown'))) {
        Set-Bytes $k ([byte[]](0xa8, 0x61, 0x76, $case[0], 0x64))
        Assert-Equal $case[1] (Get-DomainKeyProtection -Path $k) "domain key version $($case[0])"
    }
    Set-Bytes $k ([byte[]](1, 2))
    Assert-Equal 'unknown' (Get-DomainKeyProtection -Path $k) "a file that is not a domain key"
    Assert-Equal 'unknown' (Get-DomainKeyProtection -Path (Join-Path $root 'absent.bin')) "a missing domain key"

    Assert-Equal '' (Get-DecomBlocker -KeyHere $false -BackupOk $false -DeleteKeyTicked $false -WipeTicked $true) "no domain key here: one tick is enough"
    Assert-Equal '' (Get-DecomBlocker -KeyHere $true -BackupOk $true -DeleteKeyTicked $true -WipeTicked $true) "domain key here: copy and both ticks"
    Assert-True ((Get-DecomBlocker -KeyHere $true -BackupOk $false -DeleteKeyTicked $true -WipeTicked $true) -match 'copy') "domain key here, no copy: blocked"
    Assert-True ((Get-DecomBlocker -KeyHere $true -BackupOk $true -DeleteKeyTicked $false -WipeTicked $true) -ne '') "domain key here, not confirmed: blocked"
    Assert-True ((Get-DecomBlocker -KeyHere $false -BackupOk $false -DeleteKeyTicked $false -WipeTicked $false) -ne '') "wipe not confirmed: blocked"

    # ---------------------------------------------------------------------
    Section "Copy of the domain key"
    $src = New-Dir (Join-Path $root 'src')
    Set-Bytes (Join-Path $src 'domain_key.bin') ([byte[]](0xa8, 0x61, 0x76, 5, 1, 2, 3))
    Set-Content -LiteralPath (Join-Path $src 'domain.toml') -Value 'name = "t"'
    $usb = New-Dir (Join-Path $root 'usb')
    $dir = Save-DomainKeyBackup -SourceDir $src -TargetDir $usb -ForbiddenRoots @((Join-Path $root 'data'))
    Assert-True ($dir -is [string] -and (Test-PathInside -Path $dir -Parent $usb)) "the copy goes into a new folder under the chosen one"
    Assert-True (Test-DomainKeyBackup -SourceDir $src -BackupDir $dir) "the copy is recognised"
    Assert-True (-not (Test-DomainKeyBackup -SourceDir $src -BackupDir '')) "no folder is not a copy"
    Assert-True (-not (Test-DomainKeyBackup -SourceDir $src -BackupDir 'Q:\not\there')) "a drive that is gone is not a copy, and doesn't throw"
    Set-Bytes ([IO.Path]::Combine($dir, 'domain_key.bin')) ([byte[]](0xa8, 0x61, 0x76, 5, 1, 2, 4))
    Assert-True (-not (Test-DomainKeyBackup -SourceDir $src -BackupDir $dir)) "a copy with one wrong byte is refused"
    $msg = ''
    try { [void](Save-DomainKeyBackup -SourceDir $src -TargetDir $src -ForbiddenRoots @($src)) } catch { $msg = $_.Exception.Message }
    Assert-True ($msg -match 'somewhere else') "a folder that DDS deletes is refused as the place for the copy"
    $perUser = New-Dir (Join-Path $root 'u\AppData\Local\DDS\keys')
    $msg = ''
    try { [void](Save-DomainKeyBackup -SourceDir $src -TargetDir $perUser -ForbiddenRoots @()) } catch { $msg = $_.Exception.Message }
    Assert-True ($msg -match 'somewhere else') "so is the per-user folder that an uninstall deletes"
    Assert-True (@(Get-ChildItem -LiteralPath $perUser).Count -eq 0) "and nothing is written there"

    # ---------------------------------------------------------------------
    Section "Arguments"
    $ra = Get-ResetArguments -Script 'C:\Program Files\DDS\bin\r.ps1' -InstallDir 'C:\Program Files\DDS\' -DataDir 'C:\ProgramData\DDS'
    Assert-True ($ra -contains '"C:\Program Files\DDS\bin\r.ps1"') "the script path is quoted"
    Assert-True ($ra -contains '"C:\Program Files\DDS"') "the install folder is quoted, without a trailing backslash"
    Assert-True ($ra -notcontains '-DeleteDomainKey') "the domain key switch is not passed by default"
    $ra = Get-ResetArguments -Script 'r.ps1' -InstallDir 'i' -DataDir 'd' -DeleteDomainKey
    Assert-True ($ra -contains '-DeleteDomainKey') "the domain key switch is passed when asked for"

    $stubDir = New-Dir (Join-Path $root 'stub')
    $stub    = Join-Path $stubDir 'node.cmd'
    Set-Content -LiteralPath $stub -Encoding ASCII -Value @('@echo off', 'echo %* > "%~dp0args.txt"', 'exit /b 0')
    $out  = Join-Path $stubDir 'rev.cbor'
    $text = New-SelfRevocationPayload -NodeExe $stub -KeyFile 'C:\k\domain_key.bin' -DomainFile 'C:\k\domain.toml' -PeerId '12D3KooWTest' -OutFile $out -Protection 'none'
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    Assert-True (@($errors).Count -eq 0) "the signing script parses with awkward paths in it"
    Assert-True ($text -notmatch '__[A-Z]+__') "every placeholder is filled in"
    $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
    $code = Start-DdsPowerShell -OutFile (Join-Path $stubDir 'out.txt') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc)
    Assert-Equal 0 $code "the signing script returns the program's exit code"
    $seen = Get-Content -LiteralPath (Join-Path $stubDir 'args.txt') -Raw
    Assert-True ($seen -match '^revoke-admission ') "the program gets revoke-admission"
    Assert-True ($seen -match '--peer-id 12D3KooWTest') "the program gets the peer id"
    Assert-True ($seen.Contains("--out `"$out`"")) "the program gets the output path in one piece"
    $text = New-SelfRevocationPayload -NodeExe 'n' -KeyFile 'k' -DomainFile 'd' -PeerId 'p' -OutFile 'o' -Protection 'passphrase'
    Assert-True ($text -match 'if \(\$true\)' -and $text -match 'DDS_DOMAIN_PASSPHRASE') "a passphrase is asked for when the key has one"

    $how = Get-RevocationInstructions -Computer 'PC1' -PeerId '12D3KooWTest' -File 'E:\DDS\revocation-PC1.cbor'
    $imports = @($how | Where-Object { $_ -match 'import-revocation' })
    Assert-Equal 3 $imports.Count "import commands for Windows, Linux and macOS"
    foreach ($line in $imports) {
        Assert-True ($line -match ' --data-dir ' -and $line -match ' --config ' -and $line -match ' --in ' -and $line -notmatch ' --file ') "options of: $($line.Trim().Substring(0, 24))..."
    }
    Assert-True (($how -join "`n") -match 'Restart-Service DdsNode') "the restart is part of the instructions"

    # ---------------------------------------------------------------------
    if ($NodeBinary) {
        Section "With the real dds-node"
        $node = (Resolve-Path -LiteralPath $NodeBinary).Path
        $dom  = New-Dir (Join-Path $root 'real domain')
        Remove-Item Env:DDS_DOMAIN_PASSPHRASE -ErrorAction SilentlyContinue
        & $node init-domain --name leave.test --dir $dom | Out-Null
        Assert-Equal 0 $LASTEXITCODE "init-domain"
        Assert-Equal 'none' (Get-DomainKeyProtection -Path (Join-Path $dom 'domain_key.bin')) "a real key without passphrase is recognised"
        $env:DDS_DOMAIN_PASSPHRASE = 'leave-test'
        $dom2 = New-Dir (Join-Path $root 'real domain 2')
        & $node init-domain --name leave2.test --dir $dom2 | Out-Null
        Remove-Item Env:DDS_DOMAIN_PASSPHRASE
        Assert-Equal 'passphrase' (Get-DomainKeyProtection -Path (Join-Path $dom2 'domain_key.bin')) "a real key with a passphrase is recognised"

        $peer = '12D3KooWLpPDD9a1C9zRRuVG5tegEUHmHQFSQdFiNPLotcjNCMva'
        $rev  = Join-Path $root 'revocation-PC1.cbor'
        $text = New-SelfRevocationPayload -NodeExe $node -KeyFile (Join-Path $dom 'domain_key.bin') -DomainFile (Join-Path $dom 'domain.toml') -PeerId $peer -OutFile $rev -Protection 'none'
        $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
        $code = Start-DdsPowerShell -OutFile (Join-Path $root 'sign.txt') -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc)
        Assert-Equal 0 $code "revoke-admission signs"
        Assert-True (Test-Path -LiteralPath $rev) "the signed file is there"

        # Another member of the same domain, and the command the page shows.
        $member = New-Dir (Join-Path $root 'member')
        $values = @{}
        foreach ($line in (Get-Content -LiteralPath (Join-Path $dom 'domain.toml'))) {
            if ($line -match '^(name|id|pubkey|pq_pubkey)\s*=\s*"([^"]+)"') { $values[$Matches[1]] = $Matches[2] }
        }
        $quote = [string][char]39
        $data  = Join-Path ([IO.Path]::GetTempPath()) ("dds-member-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        [void](New-Dir $data)
        try {
            $toml = @("data_dir = $quote$data$quote", 'org_hash = "t"', '[network]', 'listen_addr = "/ip4/127.0.0.1/tcp/0"',
                '[domain]', "name = `"$($values['name'])`"", "id = `"$($values['id'])`"", "pubkey = `"$($values['pubkey'])`"")
            if ($values.ContainsKey('pq_pubkey')) { $toml += "pq_pubkey = `"$($values['pq_pubkey'])`"" }
            $toml += "admission_path = $quote$data\admission.cbor$quote"
            $cfg = Join-Path $member 'node.toml'
            [IO.File]::WriteAllLines($cfg, [string[]]$toml)
            $line = @(Get-RevocationInstructions -Computer 'PC1' -PeerId $peer -File $rev | Where-Object { $_ -match 'dds-node\.exe' })[0]
            $line = $line.Replace('"C:\Program Files\DDS\bin\dds-node.exe"', '$node')
            $line = $line.Replace('"C:\ProgramData\DDS\node-data"', '$data')
            $line = $line.Replace('"C:\Program Files\DDS\config\node.toml"', '$cfg')
            Push-Location -LiteralPath $root
            try { . ([scriptblock]::Create($line)) | Out-Null } finally { Pop-Location }
            Assert-Equal 0 $LASTEXITCODE "the import command shown on the page works"
            Assert-True (Test-Path -LiteralPath (Join-Path $data 'admission_revocations.cbor')) "the other member now has the revocation"
        } finally { Remove-Item -LiteralPath $data -Recurse -Force -ErrorAction SilentlyContinue }
    } else {
        $script:messages.Add("  [SKIP] real dds-node: no -NodeBinary given")
    }

    # ---------------------------------------------------------------------
    # The whole flow, with stand-ins for the window, the node and the child
    # processes. $script:calls lists what was started, in order.
    # ---------------------------------------------------------------------
    $InstallRoot = Join-Path $root 'Program Files\DDS'
    $NodeBin     = 'dds-node.exe'
    $leaverId    = '12D3KooWLeaving'

    function New-Box { param([hashtable]$P) return [pscustomobject]$P }
    function Append-Log { param($T, [string]$line) $script:log.Add($line) }
    function Set-DecomStatus { param([string]$Text, [string]$Color = '') $script:status = $Text }
    function Set-DecomLock { param([bool]$Locked) $script:decomRunning = $Locked; $script:locks.Add([string]$Locked) }
    function Write-Journal { param([string]$Flow, [hashtable]$State) $script:journal = 'open' }
    function Clear-Journal { param([string]$Flow) $script:journal = 'closed' }
    function Select-DomainKeyBackupFolder { return $script:pick }
    function Invoke-DdsNodeGet {
        param([string]$Path)
        if (-not $script:nodeUp) { throw 'pipe closed' }
        return "{`"peer_id`":`"$leaverId`"}"
    }
    function Start-DdsPowerShell {
        param([string[]]$Arguments, [string]$OutFile = '')
        $i = [Array]::IndexOf($Arguments, '-EncodedCommand')
        if ($i -ge 0) {
            $script:calls.Add('sign')
            $script:payload = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Arguments[$i + 1]))
            if ($script:signWrites) { Set-Bytes ([IO.Path]::Combine($script:decomBackupDir, "revocation-$env:COMPUTERNAME.cbor")) ([byte[]](1, 2, 3)) }
            if ($script:untick)     { $el[$script:untick].IsChecked = $false }
            $script:lockedWhileSigning = $script:decomRunning
            if ($script:loseCopy)   { Remove-Item -LiteralPath ([IO.Path]::Combine($script:decomBackupDir, 'domain_key.bin')) }
            return $script:signCode
        }
        $script:calls.Add('wipe')
        $script:wipeArgs = $Arguments
        Set-Content -LiteralPath $OutFile -Value 'output of the reset'
        if ($script:wipeCode -eq 0) { Remove-Item -LiteralPath $NodeData -Recurse -Force }
        return $script:wipeCode
    }

    function Reset-Scene {
        param([switch]$NoKey)
        $script:DataRoot = New-Dir (Join-Path $root ('data-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)))
        $script:NodeData = New-Dir (Join-Path $DataRoot 'node-data')
        $script:pick     = New-Dir (Join-Path $root ('stick-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)))
        $script:ResetScript = Join-Path $root 'reset.ps1'
        Set-Content -LiteralPath $ResetScript -Value '# stand-in'
        Set-Content -LiteralPath (Join-Path $NodeData 'domain.toml') -Value 'name = "t"'
        if (-not $NoKey) { Set-Bytes (Join-Path $NodeData 'domain_key.bin') ([byte[]](0xa8, 0x61, 0x76, 5, 7, 7)) }
        $script:decomBackupDir = ''; $script:decomRevocationFile = ''; $script:decomRevokedPeerId = ''
        $script:decomPeerId = ''; $script:decomRunning = $false; $script:lockedWhileSigning = $false; $script:untick = ''
        $script:locks = New-Object System.Collections.Generic.List[string]
        $script:calls = New-Object System.Collections.Generic.List[string]
        $script:log   = New-Object System.Collections.Generic.List[string]
        $script:status = ''; $script:journal = 'none'; $script:payload = ''; $script:wipeArgs = @()
        $script:nodeUp = $true; $script:signWrites = $true; $script:signCode = 0; $script:loseCopy = $false; $script:wipeCode = 0
        $logBox = New-Box @{ Text = '' }
        $logBox | Add-Member -MemberType ScriptMethod -Name Clear -Value { $script:log.Clear() }
        $script:el = @{
            PnlDecomKey       = New-Box @{ Visibility = 'Collapsed' }
            TbDecomKeyProtect = New-Box @{ Text = '' }
            TbDecomKeyStatus  = New-Box @{ Text = '' }
            TbDecomRevokeHelp = New-Box @{ Text = '' }
            CbDecomDeleteKey  = New-Box @{ IsChecked = $false; IsEnabled = $false }
            CbDecomRevoke     = New-Box @{ IsChecked = $false; IsEnabled = $true }
            CbDecomConfirm    = New-Box @{ IsChecked = $false }
            BtnDecomRun       = New-Box @{ IsEnabled = $false }
            TbDecomLog        = $logBox
        }
        Enter-DecomPage
    }
    # Everything a careful operator does before pressing the button.
    function Set-AllTicks {
        Save-DecomKeyCopy
        $el.CbDecomDeleteKey.IsChecked = $true
        $el.CbDecomRevoke.IsChecked    = $true
        $el.CbDecomConfirm.IsChecked   = $true
        Update-DecomButton
    }
    function Test-KeyStillHere { return (Test-Path -LiteralPath (Join-Path $NodeData 'domain_key.bin')) }
    function Get-Calls { return ($script:calls -join ',') }

    Section "Guard for the domain key"
    Reset-Scene
    Assert-Equal 'Visible' $el.PnlDecomKey.Visibility "the page shows the warning when the key is here"
    $el.CbDecomConfirm.IsChecked = $true; Update-DecomButton
    Assert-True (-not $el.BtnDecomRun.IsEnabled) "the button stays off without a copy"
    $el.CbDecomDeleteKey.IsChecked = $true
    Invoke-LeaveDomain
    Assert-Equal '' (Get-Calls) "without a copy nothing is started, even if the button is reached"
    Assert-True (Test-KeyStillHere) "without a copy the key stays"
    Assert-True ($status -match '^Nothing was deleted') "the page says that nothing was deleted"
    Save-DecomKeyCopy
    Assert-True ($el.CbDecomDeleteKey.IsEnabled -and -not $el.BtnDecomRun.IsEnabled) "a copy alone only unlocks the second tick box"
    Invoke-LeaveDomain
    Assert-Equal '' (Get-Calls) "with a copy but without its confirmation nothing is started"
    $el.CbDecomDeleteKey.IsChecked = $true; Update-DecomButton
    Assert-True $el.BtnDecomRun.IsEnabled "copy and both ticks switch the button on"
    $script:pick = $DataRoot
    $before = $script:decomBackupDir
    Save-DecomKeyCopy
    Assert-True ($el.TbDecomKeyStatus.Text -match '^Not saved' -and $script:decomBackupDir -eq $before) "a copy inside the DDS data folder is refused, the earlier one still counts"

    Section "Leaving with a revocation"
    Reset-Scene; Set-AllTicks
    $copy = $script:decomBackupDir
    Invoke-LeaveDomain
    Assert-Equal 'sign,wipe' (Get-Calls) "signs first, then wipes"
    Assert-True ($payload.Contains($leaverId)) "the revocation names this machine's peer id"
    Assert-True ($wipeArgs -contains '-DeleteDomainKey') "the reset is told that the key may go"
    Assert-True (Test-Path -LiteralPath ([IO.Path]::Combine($copy, "revocation-$env:COMPUTERNAME.cbor"))) "the signed file is still there after the wipe"
    Assert-True (-not (Test-PathInside -Path $copy -Parent $DataRoot)) "and lies outside the DDS data folder"
    Assert-True (Test-Path -LiteralPath ([IO.Path]::Combine($copy, 'domain_key.bin'))) "the copy of the key is still there after the wipe"
    Assert-True ((Get-Content -LiteralPath ([IO.Path]::Combine($copy, 'READ-ME-revocation.txt')) -Raw) -match 'import-revocation --data-dir') "the instructions lie next to it"
    Assert-True ($status -match 'One step is left' -and $status -match 'still trust') "the page says that the revocation is not delivered yet"
    Assert-True (($log -join "`n") -match 'import-revocation --data-dir') "the log shows the import command"
    Assert-True (($log -join "`n") -match 'output of the reset') "the log shows what the reset printed"
    Assert-Equal 'closed' $journal "the journal is closed"
    Assert-True $script:lockedWhileSigning "the window is locked while the key is asked for"
    Assert-Equal 'True,False' ($script:locks -join ',') "and unlocked once at the end"
    Assert-Equal '' $script:decomRevocationFile "nothing is carried over to a later join"

    Section "When something fails before the wipe"
    foreach ($case in @(
            @{ L = 'signing fails';                 Code = 1; Writes = $false; Up = $true;  Lose = $false; Calls = 'sign' },
            @{ L = 'signing reports 0, no file';    Code = 0; Writes = $false; Up = $true;  Lose = $false; Calls = 'sign' },
            @{ L = 'the node does not answer';      Code = 0; Writes = $true;  Up = $false; Lose = $false; Calls = '' },
            @{ L = 'the copy disappears meanwhile'; Code = 0; Writes = $true;  Up = $true;  Lose = $true;  Calls = 'sign' })) {
        Reset-Scene; Set-AllTicks
        $script:signCode = $case.Code; $script:signWrites = $case.Writes; $script:nodeUp = $case.Up; $script:loseCopy = $case.Lose
        Invoke-LeaveDomain
        Assert-Equal $case.Calls (Get-Calls) "$($case.L): no wipe"
        Assert-True (Test-KeyStillHere) "$($case.L): the key stays"
        Assert-True ($status -match '^Nothing was deleted') "$($case.L): the page says so"
        Assert-True (($log -join "`n") -notmatch 'DONE') "$($case.L): the log does not claim success"
        Assert-Equal 'closed' $journal "$($case.L): the journal is closed"
        Assert-Equal 'True,False' ($script:locks -join ',') "$($case.L): the window is unlocked again"
    }
    foreach ($box in @('CbDecomDeleteKey', 'CbDecomConfirm')) {
        Reset-Scene; Set-AllTicks
        $script:untick = $box
        Invoke-LeaveDomain
        Assert-Equal 'sign' (Get-Calls) "$box unticked during signing: no wipe"
        Assert-True (Test-KeyStillHere) "$box unticked during signing: the key stays"
    }
    Reset-Scene; Set-AllTicks
    $script:decomRunning = $true
    Invoke-LeaveDomain
    Assert-Equal '' (Get-Calls) "a second run can't start inside the first"
    Reset-Scene; Set-AllTicks
    Remove-Item -LiteralPath $ResetScript
    Invoke-LeaveDomain
    Assert-Equal '' (Get-Calls) "reset script missing: nothing is signed or wiped"

    Section "When the wipe fails"
    Reset-Scene; Set-AllTicks
    $script:wipeCode = 4
    Invoke-LeaveDomain
    Assert-True ($status -match 'did not finish \(exit 4\)') "the page says that the wipe did not finish"
    Assert-True (($log -join "`n") -notmatch 'DONE') "the log does not claim success"
    $script:wipeCode = 0; $script:nodeUp = $false     # the reset has stopped the node by now
    $first = $script:decomBackupDir
    $script:pick = New-Dir (Join-Path $root 'second stick')
    Save-DecomKeyCopy                                 # a second copy, somewhere else
    Invoke-LeaveDomain
    Assert-Equal 'sign,wipe,wipe' (Get-Calls) "a second try does not ask for the domain key again"
    Assert-True ($status -match 'One step is left') "and still reports the undelivered revocation"
    Assert-True (($log -join "`n") -match 'The copy is in ') "and says where the copy of the key is"
    Assert-True ($status.Contains([IO.Path]::Combine($first, 'READ-ME-revocation.txt'))) "and names the folder where the instructions really are"

    Reset-Scene -NoKey
    $el.CbDecomConfirm.IsChecked = $true; $script:wipeCode = 4
    Invoke-LeaveDomain
    $script:wipeCode = 0; $script:nodeUp = $false
    Invoke-LeaveDomain
    Assert-True (($log -join "`n") -match "--peer-id $leaverId") "without a revocation the peer id survives a failed first try"

    Reset-Scene -NoKey
    $el.CbDecomConfirm.IsChecked = $true; $script:nodeUp = $false
    Invoke-LeaveDomain
    Assert-True ($status -match 'peer id is not known' -and ($log -join "`n") -notmatch '--peer-id') "an unknown peer id is reported, not left blank in a command"

    Section "Without the domain key on this machine"
    Reset-Scene -NoKey
    Assert-Equal 'Collapsed' $el.PnlDecomKey.Visibility "no warning about a key that is not here"
    Assert-True (-not $el.CbDecomRevoke.IsEnabled) "the revocation can't be ticked"
    $el.CbDecomConfirm.IsChecked = $true; Update-DecomButton
    Assert-True $el.BtnDecomRun.IsEnabled "one tick is enough"
    Invoke-LeaveDomain
    Assert-Equal 'wipe' (Get-Calls) "only the wipe runs"
    Assert-True ($wipeArgs -notcontains '-DeleteDomainKey') "the reset is not told to delete a domain key"
    Assert-True ($status -match 'was not revoked') "the page says that the others keep trusting this machine"
    Assert-True (($log -join "`n") -match "--peer-id $leaverId") "the log keeps the peer id for the admin who has the key"

    # ---------------------------------------------------------------------
    Section "Page and other callers"
    $source = Get-Content -LiteralPath $consoleScript -Raw
    foreach ($name in @('PnlDecomKey', 'TbDecomKeyProtect', 'BtnDecomSaveKey', 'TbDecomKeyStatus', 'CbDecomDeleteKey',
            'CbDecomRevoke', 'TbDecomRevokeHelp', 'CbDecomConfirm', 'BtnDecomRun', 'TbDecomStatus', 'TbDecomLog')) {
        Assert-True ($source.Contains("x:Name=`"$name`"") -and $source.Contains("'$name'")) "$name is on the page and in the name list"
    }
    Assert-True ($source -match 'add_Closing\(\{[^}]*decomRunning[^}]*Cancel = \$true') "the window can't be closed while leaving runs"
    $restart = $source.Substring($source.IndexOf('$el.BtnResumeRestart.add_Click('))
    $restart = $restart.Substring(0, $restart.IndexOf('$el.BtnResumeNew.add_Click('))
    Assert-True ($restart.IndexOf('Confirm-DomainKeyRemoval') -gt 0 -and $restart.IndexOf('Confirm-DomainKeyRemoval') -lt $restart.IndexOf('Get-ResetArguments')) "'Discard and start over' asks before it deletes a domain key"

    # ---------------------------------------------------------------------
    Section "Start a new domain: the console"
    $kept = '^Nothing was changed'
    function Show-DdsQuestion {
        param([string]$Text, [string]$Title)
        $script:asked.Add($Text)
        if ($script:onAsk) { & $script:onAsk }
        $answer = $script:answers[0]
        $script:answers = @($script:answers | Select-Object -Skip 1)
        return $answer
    }
    function Set-Question {
        param([bool[]]$Answers)
        $script:answers = $Answers; $script:onAsk = $null
        $script:asked = New-Object System.Collections.Generic.List[string]
    }
    function Get-Copies { return @(Get-ChildItem -LiteralPath $script:pick -Recurse -Force | Where-Object { $_.Name -eq 'domain_key.bin' }).Count }

    Reset-Scene -NoKey; Set-Question @()
    Assert-Equal '' (Confirm-DomainKeyRemoval) "no domain key here: agreed"
    Assert-Equal 0 $asked.Count "and nothing is asked"

    Reset-Scene; Set-Question @($false)
    Assert-True ((Confirm-DomainKeyRemoval) -match $kept) "No to the copy: refused"
    Assert-Equal 0 (Get-Copies) "and nothing is written"

    Reset-Scene; Set-Question @($true, $true)
    Assert-Equal '' (Confirm-DomainKeyRemoval) "copy saved and confirmed: agreed"
    Assert-Equal 1 (Get-Copies) "the copy is there"
    Assert-True ($asked[1] -match 'passphrase') "the second question says what opens the copy"

    Reset-Scene; Set-Question @($true, $false)
    Assert-True ((Confirm-DomainKeyRemoval) -match $kept) "copy saved but not confirmed: refused"

    Reset-Scene; Set-Question @($true); $script:pick = ''
    Assert-True ((Confirm-DomainKeyRemoval) -match $kept) "no folder chosen: refused"

    Reset-Scene; Set-Question @($true); $script:pick = $DataRoot
    Assert-True ((Confirm-DomainKeyRemoval) -match 'somewhere else') "a folder that DDS deletes: refused"

    Reset-Scene; Set-Question @($true, $true)
    $script:onAsk = { if ($script:asked.Count -eq 2) { Get-ChildItem -LiteralPath $script:pick | Remove-Item -Recurse -Force } }
    Assert-True ((Confirm-DomainKeyRemoval) -match "can't be read") "the copy disappears during the question: refused"

    foreach ($answer in @($true, $false)) {
        Reset-Scene; Set-Question @($answer)
        [void](New-Dir (Join-Path $DataRoot 'bootstrap'))
        Set-Content -LiteralPath (Join-Path $DataRoot 'bootstrap\.in-progress.json') -Value '{}'
        $result = Confirm-DomainKeyRemoval
        Assert-True ((($result -ceq '') -eq $answer) -and $asked.Count -eq 1) "interrupted setup, answer ${answer}: one question decides"
    }

    # Run-Bootstrap itself, up to the point where it starts the script.
    function Show-Page { param([string]$Name, [switch]$NoStack) $script:shown = $Name }
    function Set-Error { param([string]$Message, [string]$Detail = '') throw $Message }
    function Set-Status { param([string]$msg, [string]$color = '') }
    function Stop-AdminSetupWait { }
    function Reset-Steps { }
    function Start-Process { param($FilePath, $ArgumentList, [switch]$PassThru) $script:started = @($ArgumentList); throw 'started' }
    $BootstrapScript = $bootSource
    $PowerShellExe   = 'powershell.exe'
    # Keep the argument list a list, so that the switches can be looked at.
    function Join-ProcessArguments { param([string[]]$Values) return $Values }
    function Invoke-NewDomain {
        param([bool]$Wipe)
        $script:started = $null; $script:shown = ''
        $script:el['TbName'] = New-Box @{ Text = 'new.test' }
        $script:el['TbOrg']  = New-Box @{ Text = 'new' }
        $script:el['TbIdentityWarn'] = New-Box @{ Text = '' }
        $script:el['TbLog']   = $script:el['TbDecomLog']
        $script:el['RbPass']  = New-Box @{ IsChecked = $false }
        $script:el['CbForce'] = New-Box @{ IsChecked = $Wipe }
        try { Run-Bootstrap } catch { if ($_.Exception.Message -ne 'started') { throw } }
    }
    Reset-Scene; Set-Question @($false)
    Invoke-NewDomain -Wipe $true
    Assert-True ($null -eq $started) "wipe ticked, refused: the setup does not start"
    Assert-True ($shown -eq 'PageNewDomain_Identity' -and $el.TbIdentityWarn.Text -match $kept) "and the page says why"
    Reset-Scene; Set-Question @($true, $true)
    Invoke-NewDomain -Wipe $true
    Assert-True ($started -contains '-Force' -and $started -contains '-DeleteDomainKey') "wipe ticked, agreed: the setup may delete the key"
    Reset-Scene -NoKey; Set-Question @()
    Invoke-NewDomain -Wipe $true
    Assert-True ($started -contains '-Force' -and $started -notcontains '-DeleteDomainKey') "wipe ticked, no key here: as before"
    Reset-Scene; Set-Question @()
    Invoke-NewDomain -Wipe $false
    Assert-True ($started -notcontains '-Force' -and $started -notcontains '-DeleteDomainKey') "wipe not ticked: the script asks by itself"
    Remove-Item Function:\Start-Process

    # ---------------------------------------------------------------------
    # The wipe part of the script, cut out of its source and run against
    # temporary folders. 'exit' would end this test, so it becomes a throw.
    Section "Start a new domain: Bootstrap-DdsDomain.ps1"
    $part = $bootAst.FindAll({
            param($n) ($n -is [System.Management.Automation.Language.IfStatementAst]) -and
                      $n.Extent.Text.StartsWith('if ($existing.Count -gt 0)')
        }, $true) | Select-Object -First 1
    Assert-True ($null -ne $part) "the wipe part is found in the script"
    $partText = [regex]::Replace($part.Extent.Text, '(?m)^(\s*)exit (\d+)', '$1throw "exit $2"')
    function Read-Host {
        param([string]$Prompt)
        if ($Prompt -match 'Press Enter') { return '' }
        $script:prompts++
        $reply = $script:typed[0]
        $script:typed = @($script:typed | Select-Object -Skip 1)
        return $reply
    }
    function Get-Service { param($Name, $ErrorAction) return $null }
    # Tested in DdsSetup.Logic.Tests.ps1. Here they must not reach the real
    # services, registry or ProgramData of the PC that runs this.
    function Stop-DdsServices { }
    function Remove-DdsRegistryState { }
    function Backup-DomainKey { param($DataRoot, $BackupRoot) $script:copies++; return 'a copy' }
    foreach ($case in @(
            @{ L = '-Force with a key';                       Key = $true;  Force = $true;  Del = $false; Typed = @();                    End = 'exit 3'; Asked = 0 },
            @{ L = '-Force -DeleteDomainKey with a key';      Key = $true;  Force = $true;  Del = $true;  Typed = @();                    End = 'wiped';  Asked = 0 },
            @{ L = '-Force without a key';                    Key = $false; Force = $true;  Del = $false; Typed = @();                    End = 'wiped';  Asked = 0 },
            @{ L = 'WIPE alone with a key';                   Key = $true;  Force = $false; Del = $false; Typed = @('WIPE', '');           End = 'exit 3'; Asked = 2 },
            @{ L = 'WIPE and DELETE KEY with a key';          Key = $true;  Force = $false; Del = $false; Typed = @('WIPE', 'DELETE KEY'); End = 'wiped';  Asked = 2 },
            @{ L = 'WIPE without a key';                      Key = $false; Force = $false; Del = $false; Typed = @('WIPE');               End = 'wiped';  Asked = 1 },
            @{ L = 'anything else at the first question';     Key = $true;  Force = $false; Del = $false; Typed = @('no');                 End = 'exit 3'; Asked = 1 })) {
        Reset-Scene -NoKey:(-not $case.Key)
        $NodeToml = Join-Path (New-Dir (Join-Path $InstallRoot 'config')) 'node.toml'
        Set-Content -LiteralPath $NodeToml -Value 'x'
        $script:copies = 0
        $Force = $case.Force; $DeleteDomainKey = $case.Del
        $existing = @('node-data\domain.toml')
        $script:typed = @($case.Typed); $script:prompts = 0
        $end = 'wiped'
        try { . ([scriptblock]::Create($partText)) | Out-Null } catch { $end = $_.Exception.Message }
        Assert-Equal $case.End $end "$($case.L): ends with"
        Assert-Equal $case.Asked $script:prompts "$($case.L): questions asked"
        Assert-Equal ($case.End -eq 'wiped') (-not (Test-Path -LiteralPath $NodeData)) "$($case.L): node-data gone"
        Assert-Equal ($case.End -eq 'wiped') (-not (Test-Path -LiteralPath $NodeToml)) "$($case.L): node.toml gone"
        Assert-Equal ([int]($case.End -eq 'wiped' -and $case.Key)) $script:copies "$($case.L): a key that is wiped is copied first"
    }
    Remove-Item Function:\Read-Host, Function:\Get-Service, Function:\Stop-DdsServices, Function:\Remove-DdsRegistryState, Function:\Backup-DomainKey
    Assert-True ($bootAst.Extent.Text -match 'if \(\$DeleteDomainKey\) \{ \$argList \+= "-DeleteDomainKey" \}') "the switch survives the restart as administrator"

    # ---------------------------------------------------------------------
    Section "Reset-DdsBootstrap.ps1"
    $me      = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    $isAdmin = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $hasDds  = (Test-Path 'HKLM:\SOFTWARE\DDS') -or
               [bool](Get-Service -Name 'DdsNode', 'DdsAuthBridge', 'DdsPolicyAgent' -ErrorAction SilentlyContinue)
    if (-not $isAdmin -or $hasDds) {
        $script:messages.Add("  [SKIP] needs administrator rights and a machine without DDS")
    } else {
        . ([scriptblock]::Create((Get-FunctionText 'Start-DdsPowerShell')))   # the real one again
        $inst = New-Dir (Join-Path $root 'inst')
        $data = New-Dir (Join-Path $root 'pd')
        $nd   = Join-Path $data 'node-data'
        $txt  = Join-Path $root 'reset.txt'
        function Reset-Disk {
            param([switch]$NoKey)
            [void](New-Dir $nd); [void](New-Dir (Join-Path $inst 'config'))
            Set-Content -LiteralPath (Join-Path $inst 'config\node.toml') -Value 'x'
            Set-Content -LiteralPath (Join-Path $nd 'domain.toml') -Value 'x'
            Set-Content -LiteralPath (Join-Path $data 'provision.dds') -Value 'x'
            if (-not $NoKey) { Set-Content -LiteralPath (Join-Path $nd 'domain_key.bin') -Value 'x' }
        }
        function Invoke-Reset {
            param([switch]$DeleteDomainKey)
            return (Start-DdsPowerShell -OutFile $txt -Arguments (Get-ResetArguments -Script $resetSource -InstallDir $inst -DataDir $data -DeleteDomainKey:$DeleteDomainKey))
        }
        Reset-Disk
        Assert-Equal 3 (Invoke-Reset) "-Force alone refuses while the domain key is here"
        Assert-True ((Test-Path -LiteralPath (Join-Path $nd 'domain_key.bin')) -and (Test-Path -LiteralPath (Join-Path $data 'provision.dds')) -and
                     (Test-Path -LiteralPath (Join-Path $inst 'config\node.toml'))) "a refusal changes nothing"
        Assert-True ((Get-Content -LiteralPath $txt -Raw) -match 'DeleteDomainKey') "a refusal names the switch"
        $lock = [IO.File]::Open((Join-Path $nd 'domain.toml'), 'Open', 'Read', 'None')
        try { Assert-Equal 4 (Invoke-Reset -DeleteDomainKey) "a file that can't be removed is an error" } finally { $lock.Dispose() }
        Assert-True ((Get-Content -LiteralPath $txt -Raw) -match 'NOT complete') "and is reported"
        Reset-Disk
        Assert-Equal 0 (Invoke-Reset -DeleteDomainKey) "with the switch it wipes"
        Assert-True (-not (Test-Path -LiteralPath $nd) -and -not (Test-Path -LiteralPath (Join-Path $inst 'config\node.toml'))) "node-data and node.toml are gone"
        Reset-Disk -NoKey
        Assert-Equal 0 (Invoke-Reset) "without a domain key -Force is enough, as before"
        Assert-True (-not (Test-Path -LiteralPath $nd)) "node-data is gone"
    }
} catch {
    $script:failed++
    $script:messages.Add("  [FAIL] stopped by an error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))")
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

# -- Report ----------------------------------------------------------------
$script:messages | ForEach-Object { Write-Host $_ }
Write-Host ""
Write-Host ("Result: {0} passed, {1} failed" -f $script:passed, $script:failed)
if ($script:failed -gt 0) { exit 1 } else { exit 0 }
