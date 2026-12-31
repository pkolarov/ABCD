<#
.SYNOPSIS
    Unit tests for DdsConsole.Logic.ps1: what the DDS Console decides and says.

    Run:  powershell -NoProfile -ExecutionPolicy Bypass -File DdsConsole.Logic.Tests.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "Tests.Common.ps1")
. (Join-Path $PSScriptRoot "DdsConsole.Logic.ps1")

$folder = New-TestFolder
try {

# -------------------------------------------------------------------------
Section "Reading a log that is still being written"
$log  = Join-Path $folder 'a.log'
$utf8 = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText($log, "one`r`ntwo`r`nhal", $utf8)
$r = Read-NewLogLines -Path $log
Assert-Equal 'one|two' ($r.Lines -join '|') "complete lines are returned"
Assert-Equal 10 $r.Position "the half line is not consumed"
[IO.File]::AppendAllText($log, "f`r`n", $utf8)
$r = Read-NewLogLines -Path $log -Position $r.Position
Assert-Equal 'half' ($r.Lines -join '|') "the half line arrives in one piece"
$r = Read-NewLogLines -Path $log -Position $r.Position
Assert-Equal 0 @($r.Lines).Count "nothing new, nothing returned"
[IO.File]::AppendAllText($log, "last words", $utf8)
$r = Read-NewLogLines -Path $log -Position $r.Position -Final
Assert-Equal 'last words' ($r.Lines -join '|') "-Final returns a last line without a line end"
$r = Read-NewLogLines -Path (Join-Path $folder 'missing.log') -Position 7
Assert-Equal 7 $r.Position "a missing file is not an error"

$wide = Join-Path $folder 'wide.log'
[IO.File]::WriteAllText($wide, "Error: caf$([char]0xE9)`r`nx", [Text.Encoding]::Unicode)
$r = Read-NewLogLines -Path $wide -Encoding ([Text.Encoding]::Unicode)
Assert-Equal "Error: caf$([char]0xE9)" ($r.Lines -join '|') "UTF-16 with byte-order mark (Tee-Object of 5.1)"
$r = Read-NewLogLines -Path $wide -Position $r.Position -Encoding ([Text.Encoding]::Unicode) -Final
Assert-Equal 'x' ($r.Lines -join '|') "the UTF-16 position is right"

$nd = Join-Path $folder 'nd.log'
[IO.File]::WriteAllText($nd, "{""phase"":""start""}`nnoise`n{""phase"":""error"",""message"":""no""}", $utf8)
$r = Read-NdjsonLog -Path $nd
Assert-Equal 'start' (@($r.Events | ForEach-Object { $_.phase }) -join '|') "NDJSON: noise is skipped, an unfinished line waits"
$r = Read-NdjsonLog -Path $nd -Position $r.Position -Final
Assert-Equal 'no' $r.Events[0].message "NDJSON: the last line is read with -Final"

Assert-Equal 'second' (Get-LastErrorLine "Error: first`r`nok`r`n  Error: second `r`nbye") "the last Error: line counts"
Assert-Equal '' (Get-LastErrorLine "all fine") "no Error: line"

# -------------------------------------------------------------------------
Section "Server codes become sentences"
foreach ($code in @('not_authorized','permission_denied','auth_failed','invalid_input','subject_not_found',
                    'not_a_domain_admin','approval_right_missing','admin_key_not_on_this_machine','version_not_newer',
                    'challenge_expired','internal_error','publisher_not_authorized')) {
    foreach ($raw in @($code, "{""error"":""$code""}")) {
        $text = ConvertTo-FriendlyDdsError $raw
        Assert-True ($text -match '^[A-Z].*\.$' -and -not $text.Contains($code)) "$raw is a sentence without the code"
    }
}
Assert-Has (ConvertTo-FriendlyDdsError 'busy') 'Wait a few seconds' "busy says what to do"
Assert-Equal 'Use version 6.' (ConvertTo-FriendlyDdsError '{"error":"version_not_newer","message":"Use version 6."}') "the server's own message wins"
Assert-Has (ConvertTo-FriendlyDdsError '{"error":"brand_new_code"}') 'brand_new_code' "an unknown code is kept for support"
Assert-Has (ConvertTo-FriendlyDdsError 'not_authorized') 'windows_admin_sids' "not_authorized says what to change"
Assert-Equal 'No admin key on this machine.' (ConvertTo-FriendlyDdsError 'No admin key on this machine.') "free text stays as it is"
Assert-Has (ConvertTo-FriendlyDdsError 'Connection to dds-node failed (2)') 'Check that the DdsNode service is running' "no connection"
Assert-True ((ConvertTo-FriendlyDdsError '').Length -gt 0) "an empty reply still gives a sentence"

Assert-Has (Get-ReplicationConfirmedText 3) 'at least one of 3' "replication text claims only what is proven"
Assert-Has (Get-ChildFailureText -What 'W.' -ExitCode 1 -Reason 'R.' -Advice 'A.') 'W. R. A.' "failure text: what, why, what next"
Assert-Has (Get-ChildFailureText -What 'W.' -ExitCode -1073741510) 'was closed before it was finished' "window closed with X"
Assert-Equal 'W. R.' (Get-HelperFailureText -What 'W.' -ExitCode 2 -Reason 'R.') "helper failure with a reason"
Assert-Has (Get-HelperFailureText -What 'W.' -ExitCode 5) '(code 5)' "helper failure without a reason"

# -------------------------------------------------------------------------
Section "What a second window left behind"
$result = Join-Path $folder 'child.json'
[IO.File]::WriteAllText($result, '{"code":0,"error":"","fingerprint":"ab12"}', $utf8)
$c = Get-ChildOutcome -Process ([pscustomobject]@{ ExitCode = -1073741510 }) -Path $result
Assert-Equal 0 $c.Code "the saved code wins over closing the window"
Assert-Equal 'ab12' $c.Fingerprint "the fingerprint is kept"
Assert-True (-not (Test-Path $result)) "the result file is deleted"
$c = Get-ChildOutcome -Process ([pscustomobject]@{ ExitCode = 1 }) -Path $result
Assert-Equal 1 $c.Code "without a result the exit code counts"

# -------------------------------------------------------------------------
Section "Values never run as code (administrator window)"
$payload = "& 'x.exe' provision '__BUNDLE__'"
foreach ($evil in @(
    "C:\a'; Start-Process calc; '.dds",
    "C:\a$([char]0x2019); Start-Process calc; $([char]0x2018).dds",
    "C:\a$([char]0x201A)b$([char]0x201B).dds",
    'C:\$&$1$(calc)`"b.dds'
)) {
    $expanded = Expand-Payload -Template $payload -Values @{ BUNDLE = $evil }
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($expanded, [ref]$tokens, [ref]$errors)
    $commands = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    Assert-Equal 0 @($errors).Count "parses: $evil"
    Assert-Equal 1 $commands.Count "one command only: $evil"
    Assert-Equal $evil ([string]$commands[0].CommandElements[2].Value) "the value arrives unchanged: $evil"
}

# -------------------------------------------------------------------------
Section "New domain"
Assert-Equal 'Success'   (Get-BootstrapOutcome 0 $false) "exit 0"
Assert-Equal 'Success'   (Get-BootstrapOutcome -1073741510 $true) "finished window closed with X"
Assert-Equal 'Cancelled' (Get-BootstrapOutcome 3 $false) "exit 3 is a cancel, not a failure and not a success"
Assert-Equal 'Failed'    (Get-BootstrapOutcome 1 $false) "exit 1"
Assert-Equal 'Failed'    (Get-BootstrapOutcome -1073741510 $false) "unfinished window closed with X"

$m = Get-DonePageModel -Admin 'failed' -Reason 'No key.'
Assert-Equal 'Domain created, but it has no administrator yet' $m.Title "no admin: the title does not claim success"
Assert-True ($m.ShowRetry -and $m.CanRetry -and -not $m.CanSaveBundle) "no admin: retry yes, bundle no"
Assert-Has $m.AdminText 'Reason: No key.' "no admin: the reason is shown"
$m = Get-DonePageModel -Admin 'ok' -Reseal 'running'
Assert-True (-not $m.CanSaveBundle -and -not $m.ShowRetry) "bundle is being renewed: cannot be saved yet"
$m = Get-DonePageModel -Admin 'ok' -Reseal 'failed'
Assert-True $m.CanSaveBundle "bundle renewal failed: can be tried again"
Assert-Has $m.BundleText "Click 'Save provision bundle...'" "bundle renewal failed: says how"
Assert-Equal 'Domain bootstrap complete' (Get-DonePageModel -Admin 'ok' -Reseal 'ok').Title "all done"
$m = Get-DonePageModel -Admin 'ok' -Reseal 'ok' -Warning 'Open the DDS log.'
Assert-Equal 'Open the DDS log.|#B35C00|True' "$($m.AdminText)|$($m.Color)|$($m.CanSaveBundle)" "administrator with a warning: the warning is shown, the bundle can be saved"

Assert-Equal 'NoAdmin'       (Get-BundleExportAction $true $false $false $true $false) "bundle: never without an administrator"
Assert-Equal 'Busy'          (Get-BundleExportAction $true $true $false $true $true)   "bundle: already being renewed"
Assert-Equal 'Reseal'        (Get-BundleExportAction $true $true $false $true $false)  "bundle: renewed before it is saved"
Assert-Equal 'Save'          (Get-BundleExportAction $true $true $true $true $false)   "bundle: renewed already"
Assert-Equal 'Reseal'        (Get-BundleExportAction $false $true $true $true $false)  "bundle: file is gone but can be made"
Assert-Equal 'NoBundle'      (Get-BundleExportAction $false $true $false $false $false) "bundle: nothing here"
Assert-Equal 'SaveUnchecked' (Get-BundleExportAction $true $true $false $false $false) "bundle: key was moved away"
foreach ($a in @('Busy','NoAdmin','NoBundle')) { Assert-True ((Get-BundleExportText $a).EndsWith('.')) "bundle: '$a' has a text" }

# -------------------------------------------------------------------------
Section "Join"
Assert-Equal 'Provision'        (Get-JoinAction $false $false $false $false) "fresh PC"
Assert-Equal 'Blocked'          (Get-JoinAction $true $true $true $false)  "joined PC"
Assert-Equal 'Blocked'          (Get-JoinAction $true $true $false $true)  "founder PC"
Assert-Equal 'DeviceEnrollOnly' (Get-JoinAction $true $true $false $false) "bundle accepted, registration missing"
Assert-Has (Get-JoinBlockedText 'acme') "This PC already belongs to domain 'acme'." "blocked text names the domain"
Assert-Has (Get-JoinBlockedText '') 'Leave domain first' "blocked text says what to do"

# -------------------------------------------------------------------------
Section "Set up passwordless sign-in"
Assert-Equal 'Posted'    (Get-EnrollOutcome 0) "exit 0"
Assert-Equal 'Failed'    (Get-EnrollOutcome 1) "exit 1: DDS refused the key"
Assert-Equal 'Failed'    (Get-EnrollOutcome 2) "exit 2"
Assert-Equal 'Cancelled' (Get-EnrollOutcome 3) "exit 3"
$people = '{"users":[{"subject_urn":"u:1","vouched":false},{"subject_urn":"u:2","vouched":true}]}'
Assert-Equal 'Waiting'  (Get-EnrollmentApproval -Json $people -Urn 'u:1').State "not approved yet"
Assert-Equal 'Approved' (Get-EnrollmentApproval -Json $people -Urn 'u:2').State "approved"
Assert-Equal 'Waiting'  (Get-EnrollmentApproval -Json $people -Urn '').State "somebody else's approval does not count"
Assert-Equal 'Waiting'  (Get-EnrollmentApproval -Json '{"users":[]}' -Urn 'u:1').State "empty list"
Assert-Equal 'Unknown'  (Get-EnrollmentApproval -Json '{"error":"not_authorized"}' -Urn 'u:1').State "refused"
Assert-Equal 'Unknown'  (Get-EnrollmentApproval -Json '' -Urn 'u:1').State "no answer"

Assert-True (Test-ElevatedAsOtherUser 'S-1-5-21-1' 'S-1-5-21-2') "elevated with another account"
Assert-True (-not (Test-ElevatedAsOtherUser 'S-1-5-21-1' 'S-1-5-21-1')) "elevated as oneself"
Assert-True (-not (Test-ElevatedAsOtherUser '' 'S-1-5-21-1')) "started elevated"
Assert-Has (Get-OtherUserText 'bob' 'adam') 'You are now running as adam, not bob.' "says who is who"

# The helper gets exactly the password and a line feed: no byte-order mark,
# and the characters that a code page would change. The stand-in for
# dds-enroll-user.exe prints the bytes it receives; only the compiler of
# Windows PowerShell 5.1 can make one.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $echo = Join-Path $folder 'echo-input.exe'
    Add-Type -OutputAssembly $echo -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
public static class EchoInput {
    public static void Main() {
        MemoryStream all = new MemoryStream();
        Console.OpenStandardInput().CopyTo(all);
        Console.Out.Write(BitConverter.ToString(all.ToArray()));
    }
}
'@
    $secret = "p$([char]0xE4) `$x`"'"
    $p = Start-ProcessWithSecret -FilePath $echo -Arguments '--password-stdin' -Secret $secret
    $got = $p.StandardOutput.ReadToEnd().Trim()
    $p.WaitForExit()
    Assert-Equal ([BitConverter]::ToString($utf8.GetBytes($secret + "`n"))) $got "the password reaches the helper unchanged"
} else {
    $script:messages.Add('  [SKIP] password hand-over: needs Windows PowerShell 5.1')
}

# -------------------------------------------------------------------------
Section "Lists from the node"
$l = ConvertFrom-DdsList -Json $people -Name 'users'
Assert-Equal 2 @($l.Items).Count "two people"
Assert-Equal '' $l.Problem "no problem"
$l = ConvertFrom-DdsList -Json '{"users":[]}' -Name 'users'
Assert-Equal 0 @($l.Items).Count "an empty list is not a problem"
Assert-Equal '' $l.Problem "an empty list has no problem text"
$l = ConvertFrom-DdsList -Json '{"error":"not_authorized"}' -Name 'users'
Assert-Has $l.Problem 'may not manage DDS on this PC' "a refusal is explained"

# IDs that would fake a line or break out of a command line.
Assert-True (Test-DdsIdSafe 'urn:vouchsafe:old laptop.abc-1') "an ID with a blank from 1.8.4 still works"
Assert-True (Test-DdsIdSafe "urn:vouchsafe:Zo$([char]0xEB)'s PC.abc") "accents and apostrophes are fine"
foreach ($code in @(0x00, 0x09, 0x0A, 0x1F, 0x22, 0x7F, 0x85, 0x061C, 0x200E, 0x200F, 0x2028, 0x2029, 0x202A, 0x202E, 0x2066, 0x2069)) {
    Assert-True (-not (Test-DdsIdSafe "urn:a$([char]$code)b")) ('not a DDS ID: character {0:X4}' -f $code)
}
Assert-True (-not (Test-DdsIdSafe '')) "no ID"
$odd = '{"users":[{"subject_urn":"u:good one","display_name":"A"},{"subject_urn":"u:x\" --purpose dds:admin","display_name":"B"},{"subject_urn":"u:\u202ex"},{"display_name":"no id"}]}'
$l = ConvertFrom-DdsList -Json $odd -Name 'users' -IdField 'subject_urn'
Assert-Equal 'u:good one' (@($l.Items | ForEach-Object { $_.subject_urn }) -join '|') "only the good ID is shown"
Assert-Has $l.LeftOut '3 entries are not shown' "and how many were left out"
$l = ConvertFrom-DdsList -Json $people -Name 'users' -IdField 'subject_urn'
Assert-Equal '2|' "$(@($l.Items).Count)|$($l.LeftOut)" "nothing left out, nothing said"
Assert-Equal 0 @(ConvertTo-DeviceChoices '{"devices":[{"device_urn":"urn:d:a\tb","hostname":"PC1","os":"windows","enrolled_at":1}]}').Count "a computer with such an ID cannot be chosen"

$choices = @(ConvertTo-DeviceChoices '{"devices":[
  {"device_urn":"urn:d:aaaaaa","hostname":"PC2","os":"windows","enrolled_at":1700000000,"is_self":false},
  {"device_urn":"urn:d:bbbbbb","hostname":"PC1","os":"Windows 11","enrolled_at":1700000000,"is_self":true},
  {"device_urn":"urn:d:cccccc","hostname":"MAC","os":"macos","enrolled_at":1700000000,"is_self":false}]}')
Assert-Equal 'PC1 (Windows) - this PC|PC2 (Windows)' (@($choices | ForEach-Object { $_.Label }) -join '|') "Windows PCs by name"
Assert-Equal 'urn:d:bbbbbb' $choices[0].Urn "the choice carries the device URN"
Assert-Equal 0 @(ConvertTo-DeviceChoices '{"devices":[]}').Count "no devices"
Assert-Equal 0 @(ConvertTo-DeviceChoices '{"error":"not_authorized"}').Count "refused"
$twice = @(ConvertTo-DeviceChoices '{"devices":[
  {"device_urn":"urn:d:aaaaaa","hostname":"PC1","os":"windows","enrolled_at":1600000000},
  {"device_urn":"urn:d:bbbbbb","hostname":"PC1","os":"windows","enrolled_at":1700000000}]}')
Assert-Has $twice[0].Label '2023-11-14, ID ends in bbbbbb' "same name twice: newest first, told apart"
Assert-Has $twice[1].Label '2020-09-13, ID ends in aaaaaa' "same name twice: the older one"

# -------------------------------------------------------------------------
Section "Policy versions"
Assert-Equal 1 (Get-NextPolicyVersion '{"found":false}') "new policy"
Assert-Equal 8 (Get-NextPolicyVersion '{"found":true,"version":7}') "existing policy"
Assert-Equal 202612301201 (Get-NextPolicyVersion '{"found":true,"version":202612301200}') "a date as version number"
Assert-Equal 0 (Get-NextPolicyVersion 'The service did not answer.') "not known"
Assert-Equal 0 (Get-NextPolicyVersion '{"error":"not_authorized"}') "refused"
$q = Get-StaleVersionQuestion -Json '{"policy_id":"a/b","version":3}' -CurrentJson '{"found":true,"version":5}'
Assert-Has $q "Version 5 of 'a/b' is already published" "stale version: says so"
Assert-Has $q 'Publish it as version 6?' "stale version: offers the next one"
Assert-Equal '' (Get-StaleVersionQuestion -Json '{"policy_id":"a/b","version":6}' -CurrentJson '{"found":true,"version":5}') "newer version: no question"
Assert-Equal '' (Get-StaleVersionQuestion -Json '{"policy_id":"a/b","version":1}' -CurrentJson '{"found":false}') "new policy: no question"
Assert-Equal '' (Get-StaleVersionQuestion -Json '{"policy_id":"a/b","version":"x"}' -CurrentJson '{"found":true,"version":5}') "no number: left to the server"

# -------------------------------------------------------------------------
Section "One account, several computers"
function Current {
    param([string]$Scope, [string]$Owner = 'u:alice', [string]$Groups = '"Users"', [string]$Enforcement = 'Enforce')
    return "{""found"":true,""version"":4,""enforcement"":""$Enforcement"",""document"":{""scope"":$Scope,""windows"":{""local_accounts"":[" +
           "{""username"":""alice"",""action"":""Create"",""claim_subject_urn"":""$Owner"",""full_name"":""Alice"",""groups"":[$Groups]}]}}}"
}
function Plan {
    param([string]$Json, [string]$Device = '', [string[]]$Groups = @('Users'))
    return Resolve-ClaimPublish -Username 'alice' -Subject 'u:alice' -DeviceUrn $Device -CurrentJson $Json -Groups $Groups -FullName 'Alice' -PwNeverExpires $false
}
$p = Plan '{"found":false}' 'd:1'
Assert-Equal 'Publish' $p.Action "first account: publish"
Assert-Equal 1 $p.Version "first account: version 1"
Assert-Equal 'd:1' ($p.Scope.identity_urns -join ',') "first account: this PC only"
$p = Plan (Current '{"identity_urns":["d:1"]}') 'd:2'
Assert-Equal 'd:1,d:2' ($p.Scope.identity_urns -join ',') "second PC: the first one keeps the account"
Assert-Equal 5 $p.Version "second PC: next version"
Assert-True (-not $p.Changes) "second PC: same settings, no question"
$p = Plan (Current '{"identity_urns":["d:1"]}') 'd:1'
Assert-Equal 'd:1' ($p.Scope.identity_urns -join ',') "same PC again: not listed twice"
$p = Plan (Current '{"identity_urns":["d:1"]}') 'd:2' @('Administrators')
Assert-True $p.Changes "other groups: the change on the first PC is asked about"
Assert-Equal 'Users' ($p.CurrentGroups -join ',') "other groups: the old ones are known"
$p = Plan (Current '{"identity_urns":["d:1"]}') 'd:1' @('Administrators')
Assert-True (-not $p.Changes) "other groups on the only PC: no question"
$p = Plan (Current '{}') 'd:2'
Assert-True $p.AllComputers "account is everywhere: stays everywhere"
Assert-Equal 0 @($p.Scope.Keys).Count "account is everywhere: empty scope"
$p = Plan (Current '{"identity_urns":["d:1"]}')
Assert-Equal 0 @($p.Scope.Keys).Count "all computers chosen: empty scope"
$p = Plan (Current '{"device_tags":["lab"],"org_units":["sales"]}') 'd:2'
Assert-Equal 'lab|sales|d:2' ("$($p.Scope.device_tags)|$($p.Scope.org_units)|$($p.Scope.identity_urns)") "tags and units are kept"
$p = Plan (Current '{"identity_urns":["d:1"]}' 'u:other') 'd:2'
Assert-Equal 'Conflict' $p.Action "username of somebody else: refused"
Assert-Equal 'u:other|d:1' "$($p.OwnerUrn)|$($p.OwnerDevices)" "username of somebody else: whose and where"
$p = Plan (Current '{"identity_urns":["d:1"]}' 'u:other' '"Users"' 'Disabled') 'd:2'
Assert-Equal 'Publish' $p.Action "a disabled policy does not hold the name"
$p = Plan 'The DDS service did not answer.' 'd:2'
Assert-Equal 'Unknown' $p.Action "node not reachable: nothing is overwritten"
Assert-Has $p.Message 'so nothing was published' "node not reachable: says so"

$names = @{ 'd:1' = 'PC1'; 'd:2' = 'PC2' }
Assert-Equal 'PC1, PC2, d:3' (Format-ClaimReach -AllComputers $false -DeviceUrns @('d:1','d:2','d:3') -Names $names) "reach by name"
Assert-Equal 'all computers in the domain' (Format-ClaimReach -AllComputers $true) "reach: all"
Assert-Equal 'PC1, every PC tagged lab, every PC in sales' (Format-ClaimReach -AllComputers $false -DeviceUrns @('d:1') -Names $names -Tags @('lab') -OrgUnits @('sales')) "reach: tags and units"

$doc = New-ClaimPolicyJson -Username 'alice' -Subject 'u:alice' -FullName 'Alice' -Groups @('Users') -PwNeverExpires $true -Scope ([ordered]@{ identity_urns = @('d:1') }) -Version 5 | ConvertFrom-Json
Assert-Equal 'windows/claim/alice' $doc.policy_id "document: policy id"
Assert-Equal 5 $doc.version "document: version"
Assert-True ($doc.scope.identity_urns -is [array]) "document: one PC is still a list"
Assert-True ($doc.windows.local_accounts -is [array] -and $doc.windows.local_accounts[0].groups -is [array]) "document: one account and one group are still lists"
Assert-Equal 'u:alice' $doc.windows.local_accounts[0].claim_subject_urn "document: person"

# -------------------------------------------------------------------------
Section "Administrators"
$roots = ConvertFrom-DdsList -Name 'roots' -Json '{"roots":[{"urn":"u:1","is_bootstrap":true,"display_name":"Anna","has_active_admin_vouch":false,"expires_at":1804845600}]}'
$now   = New-Object DateTime(2026, 10, 1, 0, 0, 0, [DateTimeKind]::Utc)
$t = Get-AdminsText -Roots $roots.Items -Now $now
Assert-Has $t.Text 'Only one administrator can approve and remove people: Anna (until 2027-03-12).' "one administrator: who and until when"
Assert-Has $t.Text "'Renew my admin rights'" "one administrator: the date can be moved"
Assert-Has $t.Text (Get-SecondAdminText) "one administrator: the way to a second one"
Assert-True (-not $t.Soon) "five months left: not urgent"
Assert-True (Get-AdminsText -Roots $roots.Items -Now $now.AddDays(110)).Soon "less than 60 days left: urgent"
$roots = ConvertFrom-DdsList -Name 'roots' -Json '{"roots":[{"urn":"u:1","display_name":"Anna","expires_at":1804845600},{"urn":"u:2","display_name":null,"expires_at":null}]}'
$t = Get-AdminsText -Roots $roots.Items -Now $now
Assert-Has $t.Text 'Anna (until 2027-03-12), (unnamed) (no valid registration on this PC).' "two administrators: both are named"
Assert-Has $t.Text 'only registered a key to sign in and was then made an administrator cannot approve anybody' "two administrators: the second may be of no use"
Assert-Has $t.Text 'only while that one has it' "two administrators: the second depends on who approved them"
Assert-True $t.Soon "no valid registration: urgent"
Assert-Equal '' (Get-AdminsText -Roots @() -Now $now).Text "no list: no claim"

$text = Get-SecondAdminText
Assert-Has $text "on another PC of this domain" "where"
Assert-Has $text "'Make THIS PC able to approve'" "the button of the console"
Assert-Has (ConvertTo-FriendlyDdsError 'admin_exists') $text "admin setup on a second PC says so too"
$text = Get-AdminRequestQuestion -Name "Sam`r`nSecond"
Assert-Has $text 'Register SamSecond as another administrator' "asking: a name cannot break the question apart"
Assert-Has $text 'gives no rights yet' "asking: it needs the approval"
Assert-Has (Get-AdminRequestedText -Name 'Sam') "pick 'Sam (DDS Administrator)', click 'Make this person an admin'" "asked: the next step"
$id   = 'urn:vouchsafe:admin.abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst'
$text = Get-MakeAdminQuestion -Name 'Anna' -Urn $id
Assert-Equal $id @($text -split "`n")[3] "make admin: the whole ID, on a line of its own"
Assert-Has $text "Compare it, from the first to the last character, with the full ID on the new admin's own computer." "make admin: what to do with it"
Assert-Has $text 'cannot approve anybody' "make admin: says when it is of no use"
$text = Get-MakeAdminQuestion -Name "Anna'`n`nurn:vouchsafe:admin.good" -Urn $id
Assert-Equal $id @($text -split "`n")[3] "make admin: a name cannot put another ID in its place"

$waiting = ConvertFrom-DdsJson '{"subject_urn":"u:3","vouched":false,"revoked":false}'
$removed = ConvertFrom-DdsJson '{"subject_urn":"u:4","vouched":false,"revoked":true}'
$isAdmin = ConvertFrom-DdsJson '{"subject_urn":"u:1","vouched":true,"revoked":false}'
Assert-True (Test-CanMakeAdmin $waiting $roots.Items) "an admin made on another computer, not approved yet"
Assert-True (Test-CanMakeAdmin $waiting @()) "the list of administrators is empty"
Assert-True (-not (Test-CanMakeAdmin $removed $roots.Items)) "not somebody who was removed"
Assert-True (Test-CanMakeAdmin $isAdmin $roots.Items) "another administrator can be given another year"
Assert-True (Test-IsAdminAlready $isAdmin $roots.Items) "and is asked about as one"
Assert-True (-not (Test-IsAdminAlready $waiting $roots.Items)) "somebody new is not"
$first = ConvertFrom-DdsList -Name 'roots' -Json '{"roots":[{"urn":"u:1","is_bootstrap":true}]}'
Assert-True (-not (Test-CanMakeAdmin $isAdmin $first.Items)) "not the first administrator"
Assert-True (-not (Test-CanMakeAdmin $null $roots.Items)) "nobody selected"

Assert-Has (Get-AdminAgainQuestion -Name "Sam`r`n") "'Sam' is an administrator already." "again: a name cannot break the question apart"
Assert-Has (Get-RenewAdminQuestion) 'cannot be renewed' "renew: says until when"
$done = ConvertFrom-DdsJson '{"registration_expires_at":1830168000,"can_approve_until":1830168000,"approvals_to_repeat":[],"published":true,"peers_reached":2}'
$text = Get-AdminRenewedText -Result $done
Assert-Has $text 'valid until 2027-12-30' "renewed: the new end"
Assert-True ($text.IndexOf('only until') -lt 0 -and $text.IndexOf('shared') -lt 0) "renewed: nothing else to do"
$done = ConvertFrom-DdsJson '{"registration_expires_at":1830168000,"can_approve_until":1804845600,"approvals_to_repeat":[{"purpose":"dds:admin","approved_by":"urn:vouchsafe:ada.x","ends_at":1804845600}],"published":true,"peers_reached":0}'
$text = Get-AdminRenewedText -Result $done
Assert-Has $text 'you can approve only until 2027-03-12' "renewed: the approval ends first"
Assert-Has $text "'Make this person an admin' again" "renewed: what the other administrator does"
Assert-Has $text 'dds:admin from urn:vouchsafe:ada.x' "renewed: what to ask for"
Assert-Has $text 'No other machine is connected' "renewed: not shared yet"

# -------------------------------------------------------------------------
Section "Service status"
$noon = [DateTime]::SpecifyKind('2026-12-30T12:00:00', 'Utc')
$json = '{"peer_id":"12D3","connected_peers":3,"admitted_peers":2,"admission_expires_at":1830168000,"warnings":["A policy ends on 2027-01-05.","Two\nlines \u202e and \"quotes\""]}'
$m = Get-NodeStatusModel -Json $json -Now $noon
Assert-Equal 'Connected machines of this domain: 2. The certificate of this PC is valid until 2027-12-30.' $m.Text "machines and the end of the certificate"
Assert-Equal "Warning: A policy ends on 2027-01-05.`nWarning: Two lines   and `"quotes`"" $m.Warnings "every warning on a line of its own"
Assert-Has (Get-NodeStatusModel -Json $json -Now $noon.AddYears(2)).Text 'was valid until 2027-12-30' "a certificate that has ended"
$m = Get-NodeStatusModel -Json '{"admitted_peers":0,"admission_expires_at":null,"warnings":[]}'
Assert-Equal 'Connected machines of this domain: 0. The certificate of this PC has no end date.|' "$($m.Text)|$($m.Warnings)" "no end date, no warnings"
foreach ($none in @('', '{"error":"not_authorized"}', 'garbage')) {
    $m = Get-NodeStatusModel -Json $none
    Assert-Equal '-1||' "$($m.Connected)|$($m.Text)|$($m.Warnings)" "no answer, no claim: '$none'"
}
Assert-Equal '' (Format-UnixTime 1.8e19 'yyyy-MM-dd') "a time out of range"

Assert-Has (Get-JoinConnectionText -Connected 0 -Steps '1. firewall') "check, in this order:`r`n1. firewall" "joined, nobody connected: what to check"
Assert-Equal 'This PC is connected to the domain.' (Get-JoinConnectionText -Connected 1 -Steps 'x') "joined and connected"
Assert-Equal 'Looking for the other machines...' (Get-JoinConnectionText -Connected -1 -Steps 'x') "joined, DDS still starts"

$applied = '{"policies":{"p-old":{"version":"1","applied_at":1767096000,"status":"ok","last_error":null},"p-bad":{"version":"3","applied_at":1767090000,"status":"failed","last_error":"registry:\nAccess is denied."},"p-new":{"version":"2","applied_at":1767182400,"status":"audit"}},"software":{"7zip":{"version":"1","applied_at":1767100000,"status":"skipped","last_error":"wrong hash"}},"managed_items":{}}'
$m = Get-AppliedStateModel $applied
Assert-Equal 'p-bad|p-new|7zip|p-old' (@($m.Rows | ForEach-Object { $_.Id }) -join '|') "problems first, then the newest"
Assert-Equal 'Failed|Audit only, nothing changed|Skipped|Applied' (@($m.Rows | ForEach-Object { $_.Status }) -join '|') "in words"
Assert-Equal 'Policy|registry: Access is denied.' "$($m.Rows[0].Kind)|$($m.Rows[0].Reason)" "with the reason"
Assert-Equal 'Software|wrong hash' "$($m.Rows[2].Kind)|$($m.Rows[2].Reason)" "software too"
Assert-Equal '1 of 4 failed. DDS tries again by itself.' $m.Text "how many failed"
foreach ($none in @('', '{"policies":{},"software":{},"managed_items":{}}')) {
    $m = Get-AppliedStateModel $none
    Assert-Equal 'No policy and no software has been applied on this PC yet.|0' "$($m.Text)|$(@($m.Rows).Count)" "nothing applied: '$none'"
}
Assert-Has (Get-AppliedStateModel '{"policies":').Text 'could not be read' "a damaged file is not 'nothing applied'"

# -------------------------------------------------------------------------
Section "Leave domain"
Assert-True (-not (Test-LeaveDomainReady $false $false 'acme' '' $false)) "not confirmed"
Assert-True (Test-LeaveDomainReady $true $false 'acme' '' $false) "no domain key: the check box is enough"
Assert-True (-not (Test-LeaveDomainReady $true $true 'acme' '' $false)) "domain key: the name must be typed"
Assert-True (-not (Test-LeaveDomainReady $true $true 'acme' 'acm' $false)) "domain key: wrong name"
Assert-True (Test-LeaveDomainReady $true $true 'acme' ' acme ' $false) "domain key: right name"
Assert-True (Test-LeaveDomainReady $true $true '' 'WIPE' $false) "domain key without a readable name"
Assert-True (-not (Test-LeaveDomainReady $true $true '' '' $false)) "domain key without a readable name, nothing typed"
Assert-True (-not (Test-LeaveDomainReady $true $false 'acme' '' $true)) "already running"
Assert-True (Test-PathInside 'C:\ProgramData\DDS\x.cbor' 'C:\ProgramData\DDS') "inside the folder that is wiped"
Assert-True (Test-PathInside 'c:\programdata\dds\a\x.cbor' 'C:\ProgramData\DDS\') "inside, other case"
Assert-True (-not (Test-PathInside 'C:\ProgramData\DDS-backup\x.cbor' 'C:\ProgramData\DDS')) "a folder with a longer name is outside"
$t = Get-RevocationHandoffText 'D:\r.cbor'
Assert-Has $t 'Revocation saved to D:\r.cbor.' "handoff: where the file is"
Assert-Has $t '--data-dir' "handoff: the command has --data-dir"
Assert-Has $t '--config' "handoff: the command has --config"
Assert-Has $t 'Until then other nodes still trust this PC.' "handoff: what is not done yet"
Assert-Has (Get-RevokeElsewhereText '12D3Koo') '--peer-id 12D3Koo' "no domain key: the peer id is in the command"

} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Tests
