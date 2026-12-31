<#
.SYNOPSIS
    Tests for the flows of DdsConsole.ps1: which page follows, what the person
    is told, and that nothing destructive starts after a failed step.

.DESCRIPTION
    DdsConsole.ps1 elevates and opens a window, so it cannot be loaded here.
    Its functions are taken from the source with the PowerShell parser and run
    against stand-ins for the controls; processes, dialogs and the node are
    replaced by the stubs below.

    Run:  powershell -NoProfile -ExecutionPolicy Bypass -File DdsConsole.Flow.Tests.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "Tests.Common.ps1")
. (Join-Path $PSScriptRoot "DdsSetup.Logic.ps1")
. (Join-Path $PSScriptRoot "DdsConsole.Logic.ps1")

$consolePath = Join-Path $PSScriptRoot 'DdsConsole.ps1'
$source = [IO.File]::ReadAllText($consolePath)
$ast    = Get-ScriptAst $consolePath
$folder = New-TestFolder

# -- Stand-ins for the controls: one object per x:Name of the window -------
function New-Control {
    $c = [pscustomobject]@{
        Text = ''; Content = ''; Foreground = ''; Background = ''; BorderBrush = ''; Visibility = 'Collapsed'
        IsEnabled = $false; IsChecked = $false; SelectedItem = $null; SelectedIndex = -1
        Items = (New-Object System.Collections.ArrayList); ItemsSource = $null
    }
    $c | Add-Member -MemberType ScriptMethod -Name Clear       -Value { $this.Text = '' }
    $c | Add-Member -MemberType ScriptMethod -Name AppendText  -Value { param($t) $this.Text += $t }
    $c | Add-Member -MemberType ScriptMethod -Name ScrollToEnd -Value { }
    return $c
}
$el = @{}
foreach ($match in [regex]::Matches($source, 'x:Name="(\w+)"')) { $el[$match.Groups[1].Value] = New-Control }

# -- The real functions ----------------------------------------------------
. ([scriptblock]::Create((Get-AssignmentSource $ast '$AllPages')))
. ([scriptblock]::Create((Get-AssignmentSource $ast '$TransientPages')))
. ([scriptblock]::Create((Get-FunctionSource $ast @(
    'Show-Page', 'Pop-Page', 'Return-ToPage', 'Append-Log', 'Set-Error',
    'Stop-BootstrapTail', 'Read-BootstrapLog', 'Tick-BootstrapTail', 'Complete-Bootstrap',
    'Enter-JoinDomain', 'Complete-Join', 'Complete-EnrollUser', 'Show-EnrollLine', 'Tick-EnrollPoll',
    'Read-AdminSetupLog', 'Tick-AdminSetupWait', 'Stop-AdminSetupWait', 'Test-HasBootstrapAdmin',
    'Update-DonePage', 'Finish-NewDomainWizard', 'Start-HiddenScript',
    'Set-DdsServices', 'Refresh-Health', 'Update-NodeStatus', 'Update-ConnectionHint', 'Tick-DeviceEnroll', 'Invoke-DdsCli', 'Refresh-PublisherStatus', 'Get-ResetFailureText',
    'Load-ManageUsers', 'Load-ManageAdmins', 'Start-ManageCeremony', 'Complete-ManageCeremony',
    'Open-AdminRequest', 'Close-AdminRequest',
    'Start-EnrollNewPerson', 'Start-ApproveNewPerson', 'Start-AuthorizeMachine', 'Run-Bootstrap', 'Run-AdminSetupStep', 'Publish-ClaimAccount', 'Publish-PastedPolicy',
    'Enter-DecommissionPage', 'Set-DecomStatus', 'Update-DecomButton', 'Set-DecomBusy',
    'Complete-DecomRevoke', 'Complete-LeaveDomain'
))))

# -- Stubs -----------------------------------------------------------------
function Update-NavForPage    { param([string]$Name) }
function ConvertTo-Brush      { param([string]$Color) return $Color }
function Mark-Step            { param([int]$Idx, [string]$State) }
function Set-Status           { param([string]$msg, [string]$color) }
$runAdminSetupStep = ${function:Run-AdminSetupStep}
function Run-AdminSetupStep   { $script:called += 'admin-setup' }
function Resume-DeviceEnroll  { $script:called += 'device-enroll' }
function Run-JoinUnseal       { $script:called += 'join' }
function Start-EnrollPolling  { $script:called += 'poll' }
function Start-DecomWipe      { $script:called += 'wipe' }
function Get-CurrentJoinAction { return $script:joinAction }
function Get-ThisPeerId       { return '12D3KooTest' }
function Update-ManageButtons { }
function Write-Journal        { param([string]$Flow, [hashtable]$State) }
function Clear-Journal        { param([string]$Flow) }
function Read-DeviceEnrollLog { param([switch]$Final) }
function Invoke-DdsNodeGet    { param([string]$Path) if ($script:reply -is [scriptblock]) { return (& $script:reply) } return $script:reply }
function Get-CurrentPolicyJson { param([string]$Platform, [string]$PolicyId) return $script:reply }
function Publish-Policy {
    param([string]$Platform, [string]$Json, [switch]$AutoVersion)
    $script:published = [pscustomobject]@{ Platform = $Platform; Json = $Json; Auto = [bool]$AutoVersion }
    return $script:publishResult
}
$script:called = @()
$script:reply  = ''
$script:published = $null
$script:publishResult = $true
$script:joinAction = 'Provision'
$stepItems  = @([pscustomobject]@{ Idx = 1; Color = '#0078d4' })
$DomainTomlFile = Join-Path $folder 'node-data\domain.toml'
$DomainKeyFile  = Join-Path $folder 'node-data\domain_key.bin'
$AdmissionCert  = Join-Path $folder 'node-data\admission.cbor'
$InstallRoot    = Join-Path $folder 'install'
$DataRoot       = $folder
$NodeData       = Join-Path $folder 'node-data'
$NodeConfigFile = Join-Path $folder 'install\config\node.toml'
$ProvisionBundle = Join-Path $folder 'provision.dds'
$AuthBridgeLog  = Join-Path $folder 'authbridge.log'
$NodeLog        = Join-Path $folder 'dds-node.log'
$AppliedStateFile = Join-Path $folder 'applied-state.json'
$script:nodeStatus   = Get-NodeStatusModel ''
$script:nodeStatusAt = [DateTime]::MinValue
$script:appliedJson  = $null
$NodeUrl        = 'pipe:dds-api'
$PowerShellExe  = (Get-Process -Id $PID).Path
[void][IO.Directory]::CreateDirectory((Join-Path $folder 'node-data'))

function Open-Pages {
    # Walks through the pages as a person would.
    param([string[]]$Names)
    $script:pageStack = @(); $script:currentPage = $null; $script:called = @()
    foreach ($n in $Names) { Show-Page -Name $n }
}
$running = [pscustomobject]@{ HasExited = $false; ExitCode = $null }

try {

# -------------------------------------------------------------------------
Section "Back never returns to a page whose work is over"
Open-Pages @('PageWelcome', 'PageJoinDomain_Bundle', 'PageJoinDomain_Confirm', 'PageError')
Pop-Page
Assert-Equal 'PageJoinDomain_Bundle' $script:currentPage "error, Back: the page where the bundle is chosen"
Pop-Page
Assert-Equal 'PageWelcome' $script:currentPage "Back again: welcome"
Open-Pages @('PageWelcome', 'PageNewDomain_Identity', 'PageNewDomain_KeyProtection', 'PageNewDomain_Run')
Return-ToPage 'PageNewDomain_Identity'
Assert-Equal 'PageNewDomain_Identity' $script:currentPage "return: the page is shown"
Assert-Equal 'PageWelcome' ($script:pageStack -join '|') "return: only what came before it is behind Back"
Assert-Equal 'Visible' $el.PageNewDomain_Identity.Visibility "return: visible"
Assert-Equal 'Collapsed' $el.PageNewDomain_Run.Visibility "return: the other page is hidden"

# -------------------------------------------------------------------------
Section "New domain: how the bootstrap window ended"
function Start-FakeBootstrap {
    param([string]$LogText, $ExitCode)
    Open-Pages @('PageWelcome', 'PageNewDomain_Identity', 'PageNewDomain_KeyProtection', 'PageNewDomain_Run')
    $el.TbLog.Text = ''; $el.TbIdentityWarn.Text = ''; $el.TbErrorMsg.Text = ''
    $script:bootstrapSawComplete = $false
    $script:bootstrapTailPos = 0
    $script:bootstrapLogPath = Join-Path $folder ([Guid]::NewGuid().ToString('N') + '.log')
    if ($LogText) { [IO.File]::WriteAllText($script:bootstrapLogPath, $LogText) }
    $script:bootstrapProcess = [pscustomobject]@{ HasExited = $true; ExitCode = $ExitCode }
    $script:bootstrapTimer = [pscustomobject]@{ Name = 'timer' }
    $script:bootstrapTimer | Add-Member -MemberType ScriptMethod -Name Stop -Value { }
    Tick-BootstrapTail
}
Start-FakeBootstrap "[1/9] Creating`r`nBootstrap Complete`r`n" 0
Assert-Equal 'admin-setup' ($script:called -join '|') "finished: the administrator is next"
Start-FakeBootstrap "[1/9] Creating`r`nBootstrap Complete`r`n" -1073741510
Assert-Equal 'admin-setup' ($script:called -join '|') "finished, closed with X: the administrator is next"
Start-FakeBootstrap '' 3
Assert-Equal '' ($script:called -join '|') "cancelled: no administrator setup for a domain that was not created"
Assert-Equal 'PageNewDomain_Identity' $script:currentPage "cancelled: back to the form"
Assert-Equal 'Cancelled. Nothing on this PC was changed.' $el.TbIdentityWarn.Text "cancelled: says so"
Start-FakeBootstrap '' -1073741510
Assert-Equal 'PageError' $script:currentPage "closed before there was a log: not stuck on 'Working...'"
Assert-Has $el.TbErrorMsg.Text 'was closed before it was finished' "closed before there was a log: says so"
Start-FakeBootstrap "[1/9] Creating`r`nBootstrap FAILED`r`nError: No security key found." 1
Assert-Equal 'PageError' $script:currentPage "failed: error page"
Assert-Has $el.TbErrorMsg.Text 'The domain was not created. No security key found.' "failed: what and why"
Assert-Equal 'Visible' $el.BtnErrorRetry.Visibility "failed: can be tried again"
& $script:errorRetry
Assert-Equal 'PageNewDomain_Identity' $script:currentPage "Try again: back to the form"
Start-FakeBootstrap '' 1
$script:bootstrapTimer = [pscustomobject]@{ Name = 'timer' }
$script:bootstrapProcess = $running
Open-Pages @('PageNewDomain_Run')
Tick-BootstrapTail
Assert-Equal 'PageNewDomain_Run' $script:currentPage "still running: nothing changes"

# -------------------------------------------------------------------------
Section "New domain: the first administrator"
function End-AdminSetup {
    param([string[]]$Lines, $ExitCode)
    Open-Pages @('PageWelcome', 'PageNewDomain_Run')
    $script:adminReason = ''; $script:adminWarning = ''; $script:resealState = 'none'
    $script:adminSetupOk = $false; $script:adminSetupPos = 0
    $script:adminSetupLog = Join-Path $folder 'admin-setup.log'
    [IO.File]::WriteAllText($script:adminSetupLog, ($Lines -join "`r`n") + "`r`n")
    $script:adminSetupProc  = [pscustomobject]@{ HasExited = $true; ExitCode = $ExitCode }
    $script:adminSetupTimer = [pscustomobject]@{ Name = 'timer' }
    $script:adminSetupTimer | Add-Member -MemberType ScriptMethod -Name Stop -Value { }
    Tick-AdminSetupWait
}
$script:provisionBundleSeeded = $false
End-AdminSetup @('{"phase":"touch_prompt"}', '{"phase":"admin_created","urn":"u:adm"}') 0
Assert-Equal 'The first administrator is registered.' $el.TbDoneAdminStatus.Text "registered"
End-AdminSetup @('{"phase":"warning","at":"admin_key","message":"This PC could not remember the key."}', '{"phase":"admin_created","urn":"u:adm"}') 0
Assert-Equal 'This PC could not remember the key.' $el.TbDoneAdminStatus.Text "registered with a warning: the warning is on the page"
Assert-Equal 'Collapsed' $el.BtnDoneRetryAdmin.Visibility "registered with a warning: not registered a second time"
End-AdminSetup @('{"phase":"error","at":"touch","message":"Cancelled. Nothing was changed. Try again when you are ready."}') 3
Assert-Has $el.TbDoneAdminStatus.Text 'Reason: Cancelled. Nothing was changed.' "cancelled: says so"
Assert-Equal 'Visible' $el.BtnDoneRetryAdmin.Visibility "cancelled: can be tried again"

# -------------------------------------------------------------------------
Section "Join"
Open-Pages @('PageWelcome'); $script:joinAction = 'Provision'; Enter-JoinDomain
Assert-Equal 'PageJoinDomain_Bundle' $script:currentPage "fresh PC: choose a bundle"
Open-Pages @('PageWelcome'); $script:joinAction = 'DeviceEnrollOnly'; Enter-JoinDomain
Assert-Equal 'device-enroll' ($script:called -join '|') "half joined: the missing part is done"
Open-Pages @('PageWelcome'); $script:joinAction = 'Blocked'; Enter-JoinDomain
Assert-Has $el.TbErrorMsg.Text 'This PC already belongs to' "joined: says so before a bundle is chosen"
Assert-Equal 'Collapsed' $el.BtnErrorRetry.Visibility "joined: trying again would not help"
Open-Pages @('PageWelcome', 'PageJoinDomain_Bundle', 'PageJoinDomain_Confirm')
Complete-Join -Child ([pscustomobject]@{ Code = 1; Error = 'Wrong passphrase.'; Fingerprint = '' })
Assert-Has $el.TbErrorMsg.Text 'This PC has not joined the domain. Wrong passphrase.' "failed: the reason of dds-node"
& $script:errorRetry
Assert-Equal 'join' ($script:called -join '|') "Try again: joins again"
Complete-Join -Child ([pscustomobject]@{ Code = 0; Error = ''; Fingerprint = '' })
Assert-True (-not ($script:called -contains 'device-enroll')) "exit 0 without the files it writes is not a success"

# -------------------------------------------------------------------------
Section "Set up passwordless sign-in"
function End-Enroll {
    param([string]$Line, $ExitCode)
    Open-Pages @('PageWelcome', 'PageEnrollUser_Explainer', 'PageEnrollUser_Password', 'PageEnrollUser_Touch')
    $script:enrollReason = ''; $script:enrollUrn = $null; $el.TbErrorMsg.Text = ''
    if ($Line) { Show-EnrollLine $Line }
    Complete-EnrollUser -ExitCode $ExitCode
}
End-Enroll '{"phase":"enroll_posted","urn":"u:1"}' 0
Assert-Equal 'PageEnrollUser_AwaitingApproval' $script:currentPage "sent: waiting for approval"
Assert-Equal 'poll' ($script:called -join '|') "sent: the approval is watched"
End-Enroll '{"phase":"enroll_failed_local_only","message":"Connection to dds-node failed (2)"}' 1
Assert-Equal 'PageError' $script:currentPage "refused: not shown as success"
Assert-Has $el.TbErrorMsg.Text 'Your key was not registered. Could not reach DDS on this PC.' "refused: says so"
Assert-Has $el.TbErrorMsg.Text 'DdsNode service is running' "refused: what to do"
End-Enroll '{"phase":"cancelled"}' 3
Assert-Equal 'Cancelled. Your key was not registered.' $el.TbErrorMsg.Text "cancelled"
End-Enroll '{"phase":"error","at":"post","message":"already_enrolled"}' 2
Assert-Has $el.TbErrorMsg.Text 'already registered' "failed: the code became a sentence"
& $script:errorRetry
Assert-Equal 'PageEnrollUser_Password' $script:currentPage "Try again: the password page"

$script:enrollPollTimer = [pscustomobject]@{ Stopped = $false }
$script:enrollPollTimer | Add-Member -MemberType ScriptMethod -Name Stop -Value { $this.Stopped = $true }
$script:enrollUrn = 'u:1'
$script:reply = '{"error":"not_authorized"}'; Tick-EnrollPoll
Assert-Has $el.TbEnrollPollStatus.Text 'Could not check' "refused: not shown as 'waiting' only"
$script:reply = { throw 'no pipe' }; Tick-EnrollPoll
Assert-Has $el.TbEnrollPollStatus.Text 'Could not check' "no node: no crash"
$script:reply = '{"users":[{"subject_urn":"u:1","vouched":false}]}'; Tick-EnrollPoll
Assert-Has $el.TbEnrollPollStatus.Text 'Waiting for approval. Last checked' "waiting"
$script:reply = '{"users":[{"subject_urn":"u:1","vouched":true}]}'; Tick-EnrollPoll
Assert-Has $el.TbEnrollPollStatus.Text 'Approved by an administrator' "approved"
Assert-True $script:enrollPollTimer.Stopped "approved: no more questions to the node"

# -------------------------------------------------------------------------
Section "Services"
function Start-Service { param($Name) if ($Name -eq 'DdsNode') { throw 'no logon right' } }
$problems = @(Set-DdsServices -Change 'start')
Assert-Equal 'DdsNode did not start: no logon right' ($problems -join '|') "a service that does not start is named"
Remove-Item Function:\Start-Service

function Get-Service { param($Name, $ErrorAction) }
[IO.File]::WriteAllText($NodeLog, "2026-10-02T08:00:02.1Z ERROR dds_node::win_service: dds-node stopped: node.toml: line 3: no org_hash`n")
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $NodeConfigFile))
[IO.File]::WriteAllText($NodeConfigFile, "[network]`r`n")
& {
    # The pipe is open on a PC where DDS runs.
    function Test-Path { param($Path, $LiteralPath) return [bool]$LiteralPath }
    Refresh-Health
    Assert-Has $el.TbPipe.Text 'does not belong to a domain yet' "a new PC: no alarm about a service that has nothing to do"
    [IO.File]::WriteAllText($NodeConfigFile, "[domain]`r`nname = `"acme`"`r`n")
    Refresh-Health
}
Assert-Equal "DdsNode has stopped. node.toml: line 3: no org_hash (Log: $NodeLog)" $el.TbPipe.Text "a node that stopped: the page says why"

$script:asked = 0
$script:reply = { $script:asked++; return '{"connected_peers":1,"admitted_peers":1,"admission_expires_at":1830168000,"warnings":["A policy ends on 2027-01-05."]}' }
[IO.File]::WriteAllText($AppliedStateFile, '{"policies":{"p1":{"applied_at":1767096000,"status":"failed","last_error":"no such group"}},"software":{}}')
& {
    # The pipe is there, files are what they are.
    function Test-Path { param($Path, $LiteralPath) return ("$Path" -like '*pipe*' -or [IO.File]::Exists("$Path$LiteralPath")) }
    Refresh-Health -Now
    Assert-Has $el.TbNodeStatus.Text 'The certificate of this PC is valid until 2027-12-30.' "status: until when the certificate is valid"
    Assert-Equal 'Warning: A policy ends on 2027-01-05.' $el.TbNodeWarnings.Text "status: the warnings of the node"
    Assert-Equal 'p1|Failed|no such group' (@($el.DgApplied.ItemsSource | ForEach-Object { "$($_.Id)|$($_.Status)|$($_.Reason)" }) -join ',') "status: what became of a policy"
    Refresh-Health
    Assert-Equal 1 $script:asked "status: the node is not asked every two seconds"

    # The last pages.
    $script:reply = '{"connected_peers":0,"admitted_peers":0,"warnings":[]}'
    $InstallRoot = 'C:\Program Files\DDS'
    $rule = @(Get-FirewallCommands $InstallRoot)[0]
    $el.RbPass.IsChecked = $false
    Finish-NewDomainWizard
    Assert-Has $el.TbDoneBackup.Text 'There is no spare. Keep that key safe too' "new domain: the security key belongs to the backup"
    Assert-Has $el.TbDoneConnect.Text $rule "new domain: how to open the firewall"
    $el.RbPass.IsChecked = $true
    Finish-NewDomainWizard
    Assert-Has $el.TbDoneBackup.Text 'useless without the domain passphrase' "new domain: or the passphrase does"
    $script:deviceEnrollProcess = [pscustomobject]@{ HasExited = $true; ExitCode = 0 }
    $script:deviceEnrollTimer = [pscustomobject]@{ Name = 'timer' }
    $script:deviceEnrollTimer | Add-Member -MemberType ScriptMethod -Name Stop -Value { }
    $script:joinDeviceUrn = ''
    Tick-DeviceEnroll
    Assert-Equal 'PageJoinDomain_Done' $script:currentPage "joined"
    Assert-Has $el.TbJoinDoneConnect.Text $rule "joined, nobody connected: how to open the firewall"
    $script:reply = '{"connected_peers":1,"admitted_peers":1,"warnings":[]}'
    Update-ConnectionHint -Now
    Assert-Equal 'This PC is connected to the domain.|' "$($el.TbJoinDoneConnect.Text)|$($el.TbDoneConnect.Text)" "connected: no more advice"
}
$warning = $source.IndexOf('the domain cannot be managed any more. There is no spare key.')
Assert-True ($warning -gt 0 -and $warning -lt $source.IndexOf('x:Name="RbFido2"')) "new domain: what losing the key means is said before the choice"
Remove-Item Function:\Get-Service

# -------------------------------------------------------------------------
Section "Programs that the console starts"
$hidden = Start-HiddenScript -Script (Join-Path $folder 'missing.ps1') -LogPath (Join-Path $folder 'hidden.log')
[void]$hidden.WaitForExit(60000)
Assert-Equal 1 $hidden.ExitCode "a script that cannot be started is not a success"
$DdsBin = $PowerShellExe
$answer = Invoke-DdsCli @('-NoProfile', '-Command', '$s=[Console]::OpenStandardOutput();$s.Write([byte[]](0xC5,0xA0),0,2);exit(4)')
Assert-Equal ([string][char]0x0160) $answer.Out "the answer of dds.exe is read as UTF-8"
Assert-Equal 4 $answer.ExitCode "and its exit code is kept"

# -------------------------------------------------------------------------
Section "May this machine publish?"
function Invoke-DdsCli { param([string[]]$DdsArgs) $script:called += ($DdsArgs -join ' '); return $script:cliAnswer }
$script:pubInitDone = $false; $script:called = @(); $el.TbPolicyLog.Text = ''
$script:reply = '{"node_urn":"n:1","can_publish":false,"grant_command":"g"}'
$script:cliAnswer = [pscustomobject]@{ ExitCode = 1; Out = ''; Err = 'Error: The node is busy.' }
Refresh-PublisherStatus
Assert-Has $el.TbPolicyLog.Text 'Error: The node is busy.' "the machine could not be announced: says why"
$script:cliAnswer = [pscustomobject]@{ ExitCode = 0; Out = 'ok'; Err = '' }
Refresh-PublisherStatus; Refresh-PublisherStatus
$announce = '--node-url pipe:dds-api policy publisher-init'
Assert-Equal "$announce|$announce" ($script:called -join '|') "it is tried again until it worked, then not any more"

# -------------------------------------------------------------------------
Section "Manage people & admins"
$el.TbMgLog.Text = ''; $script:reply = '{"error":"not_authorized"}'
Load-ManageUsers; Load-ManageAdmins
Assert-Has $el.TbMgLog.Text '[people] The list of people could not be loaded. Your Windows account' "people: refused"
Assert-Has $el.TbMgLog.Text '[admins] The list of administrators could not be loaded. Your Windows account' "admins: refused"
$script:reply = '{"users":[{"subject_urn":"u:1","display_name":"Ann","vouched":true,"revoked":false}]}'
Load-ManageUsers
Assert-Equal 1 $script:mgUsers.Count "people: loaded"
$script:mgFlow = 'offboard'; $script:mgResult = $null; $script:mgReason = (ConvertTo-FriendlyDdsError 'permission_denied')
$script:mgProc = [pscustomobject]@{ HasExited = $true; ExitCode = 2 }
Complete-ManageCeremony
Assert-Has $el.TbMgReplStatus.Text 'This admin key is not allowed to do that.' "failed ceremony: the reason stays on the page"
$script:reply = '{"users":[{"subject_urn":"u:1","display_name":"Ann","vouched":true,"revoked":false},{"subject_urn":"u:2\" --purpose dds:admin","display_name":"Eve","vouched":true,"revoked":false}]}'
Load-ManageUsers
Assert-Equal 1 $script:mgUsers.Count "people: an ID with a quote is not shown"
Assert-Has $el.TbMgLog.Text '[people] 1 entry is not shown' "people: says that something was left out"
$makeAdmin = $source.IndexOf('x:Name="BtnMgMakeAdmin"')
$limit     = $source.IndexOf('Somebody who only registered a key to sign in cannot approve anybody', $makeAdmin)
Assert-True ($limit -gt $makeAdmin -and $limit - $makeAdmin -lt 600) "make admin: the limit is written under the button"

# -------------------------------------------------------------------------
Section "What an administrator signs"
$EnrollUserBin   = $consolePath   # these only have to exist
$BootstrapScript = $consolePath
$script:started  = @()
$script:apProc = $null; $script:npProc = $null; $script:authProc = $null; $script:mgProc = $null
function Start-Process {
    param($FilePath, $ArgumentList, $RedirectStandardOutput, [switch]$NoNewWindow, [switch]$PassThru)
    $script:started += [string]$ArgumentList
    throw 'not started in this test'
}
function Start-EverySignature {
    param([string]$Id)
    $script:started = @()
    $el.TbClaimSubject.Text = $Id; $el.TbApproveNpStatus.Text = ''
    Start-ApproveNewPerson
    $script:pubNodeUrn = $Id; $el.TbPubStatus.Text = ''
    Start-AuthorizeMachine
    foreach ($kind in @('offboard', 'make-admin', 'remove-admin')) {
        $el.TbMgReplStatus.Text = ''
        Start-ManageCeremony -Kind $kind -SubjectUrn $Id -Label 'Ann'
    }
}
Start-EverySignature 'urn:vouchsafe:old pc.a'
Assert-Equal (@(
    '--vouch --subject-urn "urn:vouchsafe:old pc.a" --purpose dds:session'
    '--vouch --subject-urn "urn:vouchsafe:old pc.a" --purpose dds:policy-publisher-windows'
    '--revoke-vouch --subject-urn "urn:vouchsafe:old pc.a"'
    '--vouch --subject-urn "urn:vouchsafe:old pc.a" --purpose dds:admin'
    '--revoke-vouch --subject-urn "urn:vouchsafe:old pc.a" --purpose dds:admin'
) -join "`n") ($script:started -join "`n") "an ID with a blank from 1.8.4 still works"
Start-EverySignature 'urn:vouchsafe:x.evil" --purpose dds:admin --label z.a'
Assert-Equal 0 $script:started.Count "an ID with a quote: nothing is started"
foreach ($name in @('TbApproveNpStatus', 'TbPubStatus', 'TbMgReplStatus')) {
    Assert-Equal (Get-UnsafeIdText) $el[$name].Text "an ID with a quote: $name says so"
}

$el.TbAcctUser.Text = 'jsmith'; $el.TbAcctFullName.Text = 'Jane "JJ" Smith\'
Start-EnrollNewPerson
Assert-Equal '--new-user --label jsmith --display-name "Jane \"JJ\" Smith\\"' $script:started[-1] "a new person keeps the name that was typed"
Open-Pages @('PageWelcome'); $script:adminSetupProc = $null
$el.TbAdminName.Text = ' Jane Smith '; & $runAdminSetupStep
Assert-Equal '--admin-setup --label "Jane Smith"' $script:started[-1] "the first administrator gets a name"
$el.TbAdminName.Text = ''; & $runAdminSetupStep
Assert-Equal '--admin-setup' $script:started[-1] "without a name too"

$script:started = @()
$el.TbName.Text = 'acme"'; $el.TbOrg.Text = 'acme'
Run-Bootstrap
Assert-Equal 'PageNewDomain_Identity' $script:currentPage "a domain name that cannot be used: back to the form"
Assert-Has $el.TbIdentityWarn.Text 'The domain name cannot contain a double quote' "says why"
Assert-Equal 0 $script:started.Count "and nothing is started"
Remove-Item Function:\Start-Process
$ask = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Extent.Text.StartsWith('$el.BtnMgMakeAdmin.add_Click') }, $true))[0].Extent.Text
Assert-True ($ask.IndexOf('Get-MakeAdminQuestion') -gt 0 -and $ask.IndexOf('Get-MakeAdminQuestion') -lt $ask.IndexOf('Start-ManageCeremony')) "make admin: the ID is compared before the signature"
Assert-Has $ask "'YesNo', 'Warning', 'No')" "make admin: Enter means No"

# -------------------------------------------------------------------------
Section "Another administrator for this PC"
$sentinel = Join-Path $NodeData '.bootstrap'
$script:mgSentinelMade = $false
Open-AdminRequest
Assert-True (Test-Path $sentinel) "the node is told that it may"
Close-AdminRequest
Assert-True (-not (Test-Path $sentinel)) "and not any more when nothing happened"
[IO.File]::WriteAllText($sentinel, '')
Open-AdminRequest; Close-AdminRequest
Assert-True (Test-Path $sentinel) "a file that was there stays: the first administrator may wait for it"
Remove-Item -Force $sentinel

function Start-Process {
    param($FilePath, $ArgumentList, $RedirectStandardOutput, [switch]$NoNewWindow, [switch]$PassThru)
    $script:started += [string]$ArgumentList
    throw 'not started in this test'
}
$script:started = @(); $script:mgProc = $null
Start-ManageCeremony -Kind 'request-admin' -SubjectUrn '' -Label 'Sam Second'
Assert-Equal '--admin-request --label "Sam Second"' ($script:started -join "`n") "what the helper is told"
$script:started = @(); $script:mgProc = $null
Start-ManageCeremony -Kind 'renew-admin' -SubjectUrn '' -Label ''
Assert-Equal '--admin-renew' ($script:started -join "`n") "renewing names nobody: it is the key of this PC"
Remove-Item Function:\Start-Process

$script:reply = '{"users":[],"roots":[]}'
$script:mgFlow = 'request-admin'; $script:mgLabel = 'Sam'
$script:mgResult = ConvertFrom-DdsJson '{"phase":"admin_created","urn":"urn:vouchsafe:admin.abc"}'
Complete-ManageCeremony
Assert-Equal 'urn:vouchsafe:admin.abc' $el.TbMgRequestedId.Text "the ID to compare is shown"
Assert-Equal 'Visible' $el.TbMgRequestedId.Visibility "and visible"
Assert-Equal (Get-AdminRequestedText -Name 'Sam') $el.TbMgReplStatus.Text "with the next step"

$script:mgFlow = 'request-admin'; $script:mgResult = $null; $script:mgReason = 'The DDS service refused.'
$script:mgProc = [pscustomobject]@{ HasExited = $true; ExitCode = 2 }
$script:mgSentinelMade = $false
Open-AdminRequest
Complete-ManageCeremony
Assert-Has $el.TbMgReplStatus.Text 'The DDS service refused.' "refused: the reason is shown"
Assert-True (-not (Test-Path $sentinel)) "refused: admin setup is closed again"

$script:mgFlow = 'renew-admin'; $script:mgReason = ''
$script:mgResult = ConvertFrom-DdsJson '{"registration_expires_at":1830168000,"can_approve_until":1830168000,"published":true,"peers_reached":1}'
Complete-ManageCeremony
Assert-Has $el.TbMgReplStatus.Text 'Renewed. Your registration is valid until 2027-12-30.' "renewed: said on the page"

# -------------------------------------------------------------------------
Section "Create an account"
$script:userNames   = @{ 'u:bob' = 'Bob Smith' }
$script:deviceNames = @{ 'd:1' = 'PC1'; 'd:2' = 'PC2' }
$live = '{"found":true,"version":1,"enforcement":"Enforce","document":{"scope":{"identity_urns":["d:1"]},"windows":{"local_accounts":[{"username":"alice","action":"Create","claim_subject_urn":"__WHO__","full_name":"Alice","groups":["Users"]}]}}}'
$who = @{ User = 'alice'; Subject = 'u:alice'; FullName = 'Alice'; Groups = @('Users'); DeviceUrn = 'd:2'; PwNeverExpires = $false }

$el.TbPolicyLog.Text = ''; $script:published = $null; $script:reply = $live.Replace('__WHO__', 'u:alice')
Publish-ClaimAccount @who
$doc = $script:published.Json | ConvertFrom-Json
Assert-Equal 'd:1,d:2' ($doc.scope.identity_urns -join ',') "second PC: the first one is still in the policy"
Assert-Equal 2 $doc.version "second PC: a new version"
Assert-Has $el.TbPolicyLog.Text "'alice' now applies to: PC1, PC2 (policy version 2)" "second PC: the result by name"

$el.TbPolicyLog.Text = ''; $script:published = $null; $script:reply = $live.Replace('__WHO__', 'u:bob')
Publish-ClaimAccount @who
Assert-True ($null -eq $script:published) "username of somebody else: nothing is published"
Assert-Has $el.TbPolicyLog.Text "The account name 'alice' is already assigned to Bob Smith on PC1." "username of somebody else: whose and where"

$el.TbPolicyLog.Text = ''; $script:published = $null; $script:reply = 'The DDS service did not answer.'
Publish-ClaimAccount @who
Assert-True ($null -eq $script:published) "node not reachable: nothing is published"

$el.TbPolicyLog.Text = ''; $script:publishResult = $false; $script:reply = '{"found":false}'
Publish-ClaimAccount @who
Assert-True (-not $el.TbPolicyLog.Text.Contains('now applies to')) "refused by the node: no success message"
$script:publishResult = $true

$el.TbPolicyLog.Text = ''; $script:published = $null
Publish-PastedPolicy -Platform 'linux' -Json '{"policy_id":"a/b","version":1}'
Assert-Equal 'linux|False' "$($script:published.Platform)|$($script:published.Auto)" "pasted policy, new: published as it is"
$script:published = $null
Publish-PastedPolicy -Platform 'linux' -Json '{"version":1}'
Publish-PastedPolicy -Platform 'linux' -Json '{ nonsense'
Assert-True ($null -eq $script:published) "pasted policy without an id, or no JSON: not published"
Assert-Has $el.TbPolicyLog.Text 'has no policy_id' "pasted policy without an id: says so"

# -------------------------------------------------------------------------
Section "Leave domain"
$script:pageStack = @('PageHealth')
$script:decomBusy = $false; $script:decomName = ''; $script:decomPeerId = '12D3KooTest'
$script:decomFile = Join-Path $folder 'revocation.cbor'
[IO.File]::WriteAllText($DomainTomlFile, 'name = "acme"')
[IO.File]::WriteAllText($AdmissionCert, 'x')
Enter-DecommissionPage
Assert-Equal 'Collapsed' $el.PanelDecomKey.Visibility "no domain key: no key warning"
Assert-True (-not $el.CbDecomRevoke.IsEnabled) "no domain key: cannot be revoked here"
Assert-Has $el.TbDecomRevokeNote.Text '--peer-id 12D3KooTest' "no domain key: the command for the other PC"
[IO.File]::WriteAllText($DomainKeyFile, 'x')
Enter-DecommissionPage
Assert-Equal 'Visible' $el.PanelDecomKey.Visibility "domain key: warning"
$el.CbDecomConfirm.IsChecked = $true; Update-DecomButton
Assert-True (-not $el.BtnDecomRun.IsEnabled) "domain key: the check box alone is not enough"
$el.TbDecomTyped.Text = 'acme'; Update-DecomButton
Assert-True $el.BtnDecomRun.IsEnabled "domain key: name typed"

$script:called = @(); $script:decomCancelled = $false
Complete-DecomRevoke -Child ([pscustomobject]@{ Code = 1; Error = 'No key was touched.'; Fingerprint = '' })
Assert-Equal '' ($script:called -join '|') "revocation failed: nothing is wiped"
Assert-Has $el.TbDecomStatus.Text 'nothing was wiped. No key was touched.' "revocation failed: says so"
Complete-DecomRevoke -Child ([pscustomobject]@{ Code = 0; Error = ''; Fingerprint = '' })
Assert-Equal '' ($script:called -join '|') "no revocation file: nothing is wiped"
[IO.File]::WriteAllText($script:decomFile, 'x')
$script:decomCancelled = $true
Complete-DecomRevoke -Child ([pscustomobject]@{ Code = 1; Error = ''; Fingerprint = '' })
Assert-Equal 'Cancelled. Nothing was wiped.' $el.TbDecomStatus.Text "cancelled: says so"
Assert-Equal '' ($script:called -join '|') "cancelled: nothing is wiped"
$script:decomCancelled = $false
Complete-DecomRevoke -Child ([pscustomobject]@{ Code = 0; Error = ''; Fingerprint = '' })
Assert-Equal 'wipe' ($script:called -join '|') "revoked: the wipe starts"

Complete-LeaveDomain -ExitCode 1 -Log 'Error: Reset is NOT complete.'
Assert-Equal "Reset is NOT complete. $(Get-RevocationHandoffText $script:decomFile)" $el.TbDecomStatus.Text "wipe failed: says so, and where the revocation is"
Complete-LeaveDomain -ExitCode 0 -Log ''
Assert-Has $el.TbDecomStatus.Text 'This PC has left the domain.' "left"
Assert-Equal 'True|PageWelcome' "$($el.BtnBack.IsEnabled)|$($script:pageStack -join ',')" "left: Back leads to joining or creating a domain"
Assert-Has $el.TbDecomStatus.Text 'Until then other nodes still trust this PC.' "left: what is still to do"
$script:decomFile = ''
Complete-LeaveDomain -ExitCode 0 -Log ''
Assert-Has $el.TbDecomStatus.Text '--peer-id 12D3KooTest' "left without revocation: how to do it elsewhere"
Assert-True ($source -match "Start-HiddenScript -Script \`$ResetScript -Switches '-Force -DeleteDomainKey'") "the wipe may delete the key only because the page asked for it"

# -------------------------------------------------------------------------
Section "Pages that work on their own have no live buttons"
. ([scriptblock]::Create((Get-FunctionSource $ast 'Update-NavForPage')))
foreach ($page in @('PageNewDomain_Run', 'PageJoinDomain_Confirm', 'PageJoinDomain_DeviceEnroll', 'PageEnrollUser_Touch')) {
    $script:pageStack = @('PageWelcome')
    Update-NavForPage -Name $page
    Assert-True (-not $el.BtnNext.IsEnabled -and -not $el.BtnBack.IsEnabled) "$page has no Next and no Back"
}

# -------------------------------------------------------------------------
Section "Rules for the whole console"
Assert-Has $source 'accounts are created automatically only on workgroup PCs' "account page: where accounts are created"
Assert-True (-not $source.Contains('workgroup or Entra-joined')) "account page: no promise for Entra-joined PCs"
$commandType = [System.Management.Automation.Language.CommandAst]
$commands = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))

Assert-True ($source.Contains('"-ForUser", $identity.User.Value')) "elevation passes on who started the console"

$waiting = @($commands | Where-Object {
    $_.GetCommandName() -eq 'Start-Process' -and
    @($_.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'Wait' }).Count -gt 0
})
Assert-Equal 0 $waiting.Count "nothing waits for a process on the window's thread"

$handlers = @($ast.FindAll({
    param($n) ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and ($n.Member.Extent.Text -like 'add_*')
}, $true))
Assert-True ($handlers.Count -gt 30) "the event handlers were found"
foreach ($h in $handlers) {
    $where = "$($h.Expression.Extent.Text).$($h.Member.Extent.Text)"
    if ($h.Extent.Text -match '\bStart-Sleep\b') { Assert-True $false "$where sleeps on the window's thread" }
    if ($h.Expression.Extent.Text -ne '$window' -and $h.Extent.Text -match 'catch\s*\{\s*\}') { Assert-True $false "$where hides an error" }
}

# Whatever asks for a key touch must not outlive the window; setup steps that
# would be left half done must.
$closed = @($handlers | Where-Object { $_.Member.Extent.Text -eq 'add_Closed' })[0].Extent.Text
$keepRunning = @('$script:bootstrapProcess', '$script:joinProcess', '$script:deviceEnrollProcess', '$script:resetProcess')
$assigned = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true) |
    ForEach-Object { $_.Left.Extent.Text })
$processes = @($assigned | Where-Object { $_ -match '^\$script:\w+(Proc|Process)$' } | Sort-Object -Unique)
Assert-True ($processes.Count -gt 8) "the process variables were found"
foreach ($v in $processes) {
    Assert-Equal ($keepRunning -notcontains $v) ($closed.Contains($v)) "closing the window: $v"
}
foreach ($m in [regex]::Matches($closed, '\$script:\w+')) {
    Assert-True ($assigned -contains $m.Value) "closing the window: $($m.Value) exists"
}

$runEnroll = Get-FunctionSource $ast @('Run-EnrollUser')
Assert-True ($runEnroll.Contains('Start-ProcessWithSecret')) "the Windows password goes through a pipe"
Assert-True ($runEnroll -notmatch 'WriteAllText|Set-Content|Out-File|\.tmp') "the Windows password is never written to a file"

$encoded = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
    Where-Object { $_.Extent.Text.Contains('-EncodedCommand') } | ForEach-Object { $_.Name } | Sort-Object)
Assert-Equal 'Start-HiddenScript|Start-PayloadWindow' ($encoded -join '|') "script texts are only started where their values are quoted"

$passOn = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) |
    ForEach-Object { $_.Value } | Where-Object { $_.Contains('$LASTEXITCODE') })
Assert-True ($passOn.Count -ge 4) "the script texts that pass on an exit code were found"
foreach ($text in $passOn) {
    $set = $text.IndexOf('$global:LASTEXITCODE = 1')
    Assert-True ($set -ge 0 -and $set -lt $text.IndexOf("& '__")) "a program that cannot be started counts as failed: $(($text -split "`n")[0])"
}

$windows = @($commands | Where-Object { $_.GetCommandName() -eq 'Start-PayloadWindow' })
Assert-True ($windows.Count -ge 4) "the script windows were found"
foreach ($w in $windows) {
    $template = [string](@($w.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.Value.Contains('__') })[0].Value)
    $table    = @($w.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.HashtableAst] })[0]
    $given    = @($table.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text } | Sort-Object) -join '|'
    $needed   = @([regex]::Matches($template, '__([A-Z]+)__') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) -join '|'
    Assert-Equal $needed $given "line $($w.Extent.StartLineNumber): every place in the script text gets its value"
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($template, [ref]$tokens, [ref]$errors)
    Assert-Equal 0 @($errors).Count "line $($w.Extent.StartLineNumber): the script text parses"
}

} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Tests
