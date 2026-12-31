<#
.SYNOPSIS
    The decisions and texts of DdsConsole.ps1, without the window.

.DESCRIPTION
    Dot-sourced by DdsConsole.ps1, by the second console windows it opens and
    by DdsConsole.Logic.Tests.ps1. Nothing here touches a WPF control or a
    service, so all of it can be tested headless.
#>

# -- Small helpers ---------------------------------------------------------

function Get-DdsProp {
    # Strict-mode-safe property read: $Default when the property is absent.
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) { return $Default }
    return $prop.Value
}

function ConvertFrom-DdsJson {
    # Parsed JSON object, or $null for anything that is not one.
    param([string]$Text)
    if (-not ([string]$Text).Trim().StartsWith('{')) { return $null }
    try { return ($Text | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}

function Read-NewLogLines {
    # Complete lines added to $Path since $Position, plus the new position.
    # A line that is still being written stays unread until its end arrives,
    # unless -Final says the writer is gone. Never throws.
    param(
        [string]$Path,
        [long]$Position = 0,
        [Text.Encoding]$Encoding = [Text.Encoding]::UTF8,
        [switch]$Final
    )
    $result = [pscustomobject]@{ Lines = @(); Position = $Position }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $result }
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')   # the writer may also replace the file
        try {
            $count = [int]($fs.Length - $Position)
            if ($count -le 0) { return $result }
            [void]$fs.Seek($Position, 'Begin')
            $buffer = New-Object byte[] $count
            $have = 0
            while ($have -lt $count) {
                $n = $fs.Read($buffer, $have, $count - $have)
                if ($n -le 0) { break }
                $have += $n
            }
        } finally { $fs.Dispose() }
    } catch { return $result }

    # Tee-Object on Windows PowerShell 5.1 writes UTF-16, two bytes a character.
    $unit = if ($Encoding.CodePage -eq 1200) { 2 } else { 1 }
    $take = $have - ($have % $unit)
    if (-not $Final) {
        for ($i = $take - $unit; $i -ge 0; $i -= $unit) {
            if ($buffer[$i] -eq 10 -and ($unit -eq 1 -or $buffer[$i + 1] -eq 0)) { break }
        }
        $take = [Math]::Max(0, $i + $unit)
    }
    if ($take -le 0) { return $result }
    $text = $Encoding.GetString($buffer, 0, $take).TrimStart([char]0xFEFF)
    $lines = @($text -split "`r?`n")
    if ($lines[-1] -eq '') { $lines = @($lines | Select-Object -First ($lines.Count - 1)) }
    $result.Lines = $lines
    $result.Position = $Position + $take
    return $result
}

function Read-NdjsonLog {
    # New status objects of dds-enroll-user.exe since $Position.
    param([string]$Path, [long]$Position = 0, [switch]$Final)
    $new = Read-NewLogLines -Path $Path -Position $Position -Final:$Final
    return [pscustomobject]@{
        Position = $new.Position
        Events   = @($new.Lines | ForEach-Object { ConvertFrom-DdsJson $_ } | Where-Object { $_ })
    }
}

function Get-LastErrorLine {
    # The text of the last "Error: ..." line of a log, or ''.
    param([string]$Text)
    $found = ''
    foreach ($line in ([string]$Text -split "`r?`n")) {
        if ($line -match '^\s*Error:\s*(\S.*)$') { $found = $Matches[1].Trim() }
    }
    return $found
}

# -- Messages --------------------------------------------------------------

function ConvertTo-FriendlyDdsError {
    # A sentence a person can act on. $Raw is a reply body of the node, the
    # bare code an older helper passes on, or free text (returned unchanged).
    param(
        [string]$Raw,
        [string]$Fallback = 'DDS could not do that. Try again. If it keeps failing, look at the Output box and the DdsNode log.'
    )
    $byCode = @{
        'not_authorized'                = 'Your Windows account may not manage DDS on this PC.'
        'permission_denied'             = 'This admin key is not allowed to do that. Only the founding admin, or an admin who was given that right, can.'
        'auth_failed'                   = 'The security key was not accepted. Use the ADMIN key and try again within a minute.'
        'invalid_input'                 = 'DDS did not recognise this person or request. Refresh the list and try again.'
        'invalid_request'               = 'DDS did not understand this request. Refresh the list and try again.'
        'subject_not_found'             = 'DDS does not know this person or computer. Refresh the list. If they were just registered on another PC, wait a minute first.'
        'not_a_domain_admin'            = 'This security key does not belong to an administrator of this domain. Use the ADMIN key.'
        'approval_right_missing'        = 'This administrator has not been given the right to do that. Ask the founding admin.'
        'admin_key_not_on_this_machine' = 'The security key is right, but its admin signing key is not on this PC. Do this on the PC where the administrator was set up.'
        'nothing_to_revoke'             = 'There is nothing to remove: this administrator has no active approval for this person. If another admin approved them, that admin must remove it.'
        'pin_required'                  = 'The security key must check a PIN or a fingerprint. Try again and enter the PIN or use an enrolled finger.'
        'admin_exists'                  = 'This domain already has an administrator. ' + (Get-SecondAdminText)
        'setup_not_opened'              = 'Registering the first administrator is not open on this PC. It opens when a new domain is created here.'
        'setup_not_saved'               = 'The administrator could not be saved, so nothing was changed. Check that the disk is not full, then try again.'
        'unknown_purpose'               = 'DDS does not know this kind of approval. Update DDS on this PC and try again.'
        'invalid_label'                 = 'This name cannot be used. Use letters, digits, dots, dashes or underscores.'
        'already_enrolled'              = 'This security key is already registered. Pick the person from the list instead of registering them again.'
        'not_approved'                  = 'This person is registered but not approved yet. Approve them first.'
        'challenge_expired'             = 'That took too long, so the request expired. Try again and touch the key within a minute.'
        'no_account_policy'             = 'No account is assigned to this person on this computer. Create one under Users & Policy.'
        'account_policy_conflict'       = 'More than one account is assigned to this person on this computer. Keep one and remove the others under Users & Policy.'
        'publisher_not_authorized'      = 'This PC is not allowed to publish policy yet. Click "Authorize this machine" first.'
        'unknown_field'                 = 'The policy contains a field DDS does not know. Check the spelling.'
        'empty_policy'                  = 'The policy has no policy_id, or nothing in it for this platform.'
        'version_not_newer'             = 'A newer version of this policy is already published. Use a higher version number.'
        'publish_failed'                = 'The change could not be sent. Try again.'
        'publish_timeout'               = 'DDS did not answer in time. Check the list to see whether the change was made, then try again.'
        'network_part_down'             = 'The network part of DDS is not running. Restart the DdsNode service and try again.'
        'response_too_large'            = 'The answer was too large. Narrow the request and try again.'
        'busy'                          = 'DDS is busy. Wait a few seconds and try again.'
        'internal_error'                = 'DDS ran into an internal problem. Try again; the DdsNode log has the details.'
    }
    $text    = ([string]$Raw).Trim()
    $code    = ''
    $message = ''
    $obj = ConvertFrom-DdsJson $text
    if ($obj) {
        $code    = [string](Get-DdsProp $obj 'error' '')
        $message = [string](Get-DdsProp $obj 'message' '')
    } elseif ($text -cmatch '^[a-z][a-z0-9]*(_[a-z0-9]+)*$') {
        $code = $text
    } elseif (-not $text.StartsWith('{')) {
        $message = $text
    }

    if ($message -match 'Connection to dds-node failed') {
        return 'Could not reach DDS on this PC. Check that the DdsNode service is running, then try again.'
    }
    $said = if ($message)                   { $message }
            elseif ($byCode.ContainsKey($code)) { $byCode[$code] }
            elseif ($code)                  { "$Fallback ($code)" }
            else                            { $Fallback }
    if ($code -eq 'not_authorized') {
        # The console always runs elevated, so "use an elevated window" alone
        # would send the person in a circle.
        $said += ' If this window already runs as administrator, sign in with the Windows account that set DDS up, or add your SID to windows_admin_sids in node.toml and restart the DdsNode service.'
    }
    return $said
}

function Get-ReplicationConfirmedText {
    # The node only proves that at least one peer has the change.
    param([int]$Peers)
    return ('Confirmed: at least one of {0} connected node(s) has the change. The others normally follow within about a minute.' -f $Peers)
}

function Get-ChildFailureText {
    # Why a second console window did not finish.
    param([string]$What, $ExitCode, [string]$Reason, [string]$Advice)
    $why = if ($Reason)                      { $Reason }
           elseif ($ExitCode -eq -1073741510) { 'The second window was closed before it was finished.' }
           else                              { "The second window reported a problem (code $ExitCode)." }
    return "$What $why $Advice".Trim()
}

function Get-HelperFailureText {
    # The same for dds-enroll-user.exe, which has no window of its own. It
    # only exits without a reason when it crashed or was ended.
    param([string]$What, $ExitCode, [string]$Reason)
    $why = if ($Reason) { $Reason } else { "The helper program stopped unexpectedly (code $ExitCode). Try again." }
    return "$What $why"
}

# -- Second console window: what it left behind (see Save-ChildResult) -----

function Read-ChildResult {
    # What Save-ChildResult kept; empty texts when the window left nothing.
    param([string]$Path)
    $obj = $null
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $obj = ConvertFrom-DdsJson ([string](Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue))
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    }
    return [pscustomobject]@{
        Code        = (Get-DdsProp $obj 'code')
        Error       = [string](Get-DdsProp $obj 'error' '')
        Fingerprint = [string](Get-DdsProp $obj 'fingerprint' '')
    }
}

function Get-ChildOutcome {
    param($Process, [string]$Path)
    $result = Read-ChildResult -Path $Path
    if ($null -eq $result.Code) { $result.Code = $Process.ExitCode }
    return $result
}

# **CRITICAL (security review)** - several flows of DdsConsole.ps1 splice
# values into single-quoted PowerShell literals and run the result as a new
# powershell.exe process with administrator rights. An unescaped quote in a
# value ends the literal, and whatever follows is RUN as code: an org tag, or
# the name of a *.dds file somebody sent, would be enough. PowerShell also
# accepts the typographic quotes U+2018 to U+201B as single quotes, so those
# are doubled as well. Nothing else is special inside such a literal.
function ConvertTo-SingleQuotedLiteral {
    param([string]$Value)
    return $Value -replace "([\u0027\u2018-\u201B])", '$1$1'
}

function Expand-Payload {
    # Fills the '__NAME__' places of a script text. Every value goes through
    # ConvertTo-SingleQuotedLiteral, and String.Replace is used because
    # -replace would interpret a "$" in the value.
    param([string]$Template, [hashtable]$Values)
    foreach ($name in $Values.Keys) {
        $Template = $Template.Replace("__${name}__", (ConvertTo-SingleQuotedLiteral ([string]$Values[$name])))
    }
    return $Template
}

# -- New domain ------------------------------------------------------------

function Get-BootstrapOutcome {
    # $SawComplete: the log reached "Bootstrap Complete". Closing the finished
    # window with X gives a failure code although everything was done.
    param($ExitCode, [bool]$SawComplete)
    if ($ExitCode -eq 0 -or $SawComplete) { return 'Success' }
    if ($ExitCode -eq 3) { return 'Cancelled' }
    return 'Failed'
}

function Get-DonePageModel {
    # $Admin:  ok | failed | working
    # $Reseal: none | running | ok | failed   (renewing the provision bundle)
    # $Warning: the administrator exists, but something still has to be done.
    param([string]$Admin, [string]$Reason, [string]$Reseal = 'none', [string]$Warning = '')
    $m = [pscustomobject]@{
        Title = 'Domain bootstrap complete'; Color = '#107C10'
        AdminText = 'The first administrator is registered.'
        ShowRetry = $false; CanRetry = $false; CanSaveBundle = $true; BundleText = ''
    }
    if ($Admin -ne 'ok') {
        $m.Title = 'Domain created, but it has no administrator yet'
        $m.Color = '#B35C00'
        $m.ShowRetry = $true
        $m.CanSaveBundle = $false
        if ($Admin -eq 'working') {
            $m.AdminText = "Registering the administrator. Touch the admin's security key when Windows asks for it..."
        } else {
            $why = if ($Reason) { " Reason: $Reason" } else { '' }
            $m.CanRetry = $true
            $m.AdminText = "Nobody can be approved until an admin key is registered.$why Insert the admin's security key and click 'Register admin key'."
        }
        $m.BundleText = 'Available after the administrator is registered.'
        return $m
    }
    if ($Warning) {
        $m.Color = '#B35C00'
        $m.AdminText = $Warning
    }
    switch ($Reseal) {
        'running' {
            $m.CanSaveBundle = $false
            $m.BundleText = 'Adding the administrator to the provision bundle. Touch the domain security key (or type the domain passphrase) in the new window...'
        }
        'ok'      { $m.BundleText = 'The provision bundle is ready.' }
        'failed'  { $m.BundleText = "The administrator could not be added to the provision bundle. Click 'Save provision bundle...' to try again." }
    }
    return $m
}

function Get-BundleExportAction {
    param([bool]$HasBundle, [bool]$HasAdmin, [bool]$Seeded, [bool]$HasDomainKey, [bool]$ReseedRunning)
    if ($ReseedRunning)     { return 'Busy' }
    if (-not $HasAdmin)     { return 'NoAdmin' }
    if (-not $HasBundle -and -not $HasDomainKey) { return 'NoBundle' }
    if ($Seeded -and $HasBundle) { return 'Save' }
    if ($HasDomainKey)      { return 'Reseal' }
    # The key was moved off this PC, so the bundle cannot be renewed here.
    return 'SaveUnchecked'
}

function Get-BundleExportText {
    param([string]$Action)
    switch ($Action) {
        'Busy'     { return 'The provision bundle is being updated. Finish that in the other window first.' }
        'NoAdmin'  { return 'No administrator is registered yet. A PC joined with this bundle would not trust any admin. Register the admin key first.' }
        'NoBundle' { return 'There is no provision bundle on this PC. Save it on the PC where the domain was created.' }
    }
    return ''
}

# -- Join ------------------------------------------------------------------

function Get-JoinAction {
    # $IsFounder: this PC created a domain itself (or started to), so the
    # missing join.env does not mean that a join stopped half way.
    param([bool]$HasAdmission, [bool]$HasDomainToml, [bool]$HasJoinEnv, [bool]$IsFounder)
    if (-not ($HasAdmission -and $HasDomainToml)) { return 'Provision' }
    if ($HasJoinEnv -or $IsFounder) { return 'Blocked' }
    return 'DeviceEnrollOnly'
}

function Get-JoinBlockedText {
    param([string]$DomainName)
    $name = if ($DomainName) { "domain '$DomainName'" } else { 'a domain' }
    return "This PC already belongs to $name. To join a different one, open Service status > Leave domain first."
}

# -- Set up passwordless sign-in -------------------------------------------

function Get-EnrollOutcome {
    # Exit codes of dds-enroll-user.exe --password-stdin.
    param($ExitCode)
    switch ($ExitCode) {
        0 { return 'Posted' }
        3 { return 'Cancelled' }
    }
    return 'Failed'
}

function Get-EnrollmentApproval {
    # State: Approved | Waiting | Unknown (then Message says why).
    param([string]$Json, [string]$Urn)
    $obj = ConvertFrom-DdsJson $Json
    if (-not $obj -or $null -eq $obj.PSObject.Properties['users']) {
        return [pscustomobject]@{ State = 'Unknown'; Message = (ConvertTo-FriendlyDdsError $Json) }
    }
    $mine = @($obj.users | Where-Object { $_ -and (Get-DdsProp $_ 'subject_urn' '') -eq $Urn })
    $approved = $Urn -and @($mine | Where-Object { (Get-DdsProp $_ 'vouched' $false) -eq $true }).Count -gt 0
    $state = if ($approved) { 'Approved' } else { 'Waiting' }
    return [pscustomobject]@{ State = $state; Message = '' }
}

function Test-ElevatedAsOtherUser {
    # A standard user gets past UAC with an administrator's password, and the
    # wizard then runs as that administrator.
    param([string]$OriginalSid, [string]$CurrentSid)
    return [bool]($OriginalSid -and $CurrentSid -and $OriginalSid -ne $CurrentSid)
}

function Get-OtherUserText {
    param([string]$OriginalName, [string]$CurrentName)
    return "You are now running as $CurrentName, not $OriginalName. ${OriginalName}'s key would be linked to ${CurrentName}'s account, so this cannot be done here. An administrator can set $OriginalName up instead: 'Users & Policy' > 'Create a Windows account for a person'."
}

function Start-ProcessWithSecret {
    # Starts a helper and hands it one line on stdin through a pipe, so the
    # secret never exists as a file. Returns the process; stdout is redirected.
    param([string]$FilePath, [string]$Arguments, [string]$Secret)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8

    # .NET Framework starts a redirected stdin with the byte-order mark of the
    # console's encoding. On a UTF-8 console it would become part of the secret.
    $previous = $null
    try {
        $previous = [Console]::InputEncoding
        [Console]::InputEncoding = New-Object Text.UTF8Encoding($false)
    } catch { $previous = $null }   # no console: no byte-order mark either
    try {
        $process = [System.Diagnostics.Process]::Start($psi)
    } finally {
        if ($previous) { try { [Console]::InputEncoding = $previous } catch { $previous = $null } }
    }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Secret + "`n")
    try {
        $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $process.StandardInput.BaseStream.Flush()
        $process.StandardInput.Close()
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
    return $process
}

# -- Accounts and policy ---------------------------------------------------

# Characters that no DDS ID has: control characters (a tab is one), line and
# paragraph separators, marks that turn the writing direction, and the double
# quote. The node refuses them in new IDs, but an ID from an older machine may
# carry them to fake a line in a list or to break out of a command line. Blanks
# are allowed: version 1.8.4 registered names with blanks.
# HasUnsafeIdCharacter in native\DdsCommon\UserListRules.h has the same list.
$UnsafeIdCharacters   = '[\p{Cc}"\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069]'
$UnsafeTextCharacters = $UnsafeIdCharacters.Replace('"', '')

function Test-DdsIdSafe {
    param([string]$Id)
    return ([bool]$Id -and $Id -notmatch $UnsafeIdCharacters)
}

function Get-UnsafeIdText {
    return 'This ID contains characters that no DDS ID has, so nothing was done with it.'
}

function ConvertFrom-DdsList {
    # The list $Name of a reply. Problem says why there is none. Entries whose
    # ID (the field $IdField) is not safe are left out; LeftOut says how many.
    param([string]$Json, [string]$Name, [string]$IdField)
    $obj = ConvertFrom-DdsJson $Json
    if (-not $obj -or $null -eq $obj.PSObject.Properties[$Name]) {
        return [pscustomobject]@{ Items = @(); Problem = (ConvertTo-FriendlyDdsError $Json); LeftOut = '' }
    }
    $all   = @($obj.$Name | Where-Object { $_ })
    $items = @($all | Where-Object { -not $IdField -or (Test-DdsIdSafe (Get-DdsProp $_ $IdField '')) })
    $count = $all.Count - $items.Count
    $leftOut = ''
    if ($count -eq 1)     { $leftOut = '1 entry is not shown, because its ID contains characters that no DDS ID has.' }
    elseif ($count -gt 1) { $leftOut = "$count entries are not shown, because their ID contains characters that no DDS ID has." }
    return [pscustomobject]@{ Items = $items; Problem = ''; LeftOut = $leftOut }
}

function ConvertTo-DeviceChoices {
    # Rows for the "which computer" list, from GET /v1/devices. Only Windows
    # PCs: the account it is used for is a Windows account.
    param([string]$Json)
    $obj = ConvertFrom-DdsJson $Json
    $devices = @(Get-DdsProp $obj 'devices' @() | Where-Object {
        $_ -and (Test-DdsIdSafe (Get-DdsProp $_ 'device_urn' '')) -and ([string](Get-DdsProp $_ 'os' '')) -match '^\s*windows'
    } | Sort-Object @{ Expression = { [string](Get-DdsProp $_ 'hostname' '') } },
                    @{ Expression = { [long](Get-DdsProp $_ 'enrolled_at' 0) }; Descending = $true })
    foreach ($d in $devices) {
        $urn  = [string]$d.device_urn
        $name = [string](Get-DdsProp $d 'hostname' '')
        if (-not $name) { $name = $urn }
        $label = "$name (Windows)"
        if ((Get-DdsProp $d 'is_self' $false) -eq $true) { $label += ' - this PC' }
        # A PC that was set up again keeps its name but is a new device.
        $same = @($devices | Where-Object { [string](Get-DdsProp $_ 'hostname' '') -eq $name })
        if ($same.Count -gt 1) {
            $when = (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddSeconds([double](Get-DdsProp $d 'enrolled_at' 0))
            $label += (' - set up {0:yyyy-MM-dd}, ID ends in {1}' -f $when, $urn.Substring([Math]::Max(0, $urn.Length - 6)))
        }
        [pscustomobject]@{ Label = $label; Name = $name; Urn = $urn }
    }
}

function Get-NextPolicyVersion {
    # Version to publish next, from GET /v1/policy/current. 0 = not known.
    param([string]$CurrentJson)
    $obj = ConvertFrom-DdsJson $CurrentJson
    $found = Get-DdsProp $obj 'found'
    if ($null -eq $found) { return 0 }
    if (-not $found) { return 1 }
    return [long](Get-DdsProp $obj 'version' 0) + 1
}

function Get-StaleVersionQuestion {
    # The question to ask when a pasted policy has a version that is already
    # taken; '' when it can be published as it is. $Json is valid JSON.
    param([string]$Json, [string]$CurrentJson)
    $doc  = $Json | ConvertFrom-Json
    $next = Get-NextPolicyVersion $CurrentJson
    $mine = (Get-DdsProp $doc 'version' 0) -as [long]
    # Something that is no number is for the publish command to explain.
    if ($null -eq $mine -or $next -le 1 -or $mine -ge $next) { return '' }
    return "Version $($next - 1) of '$(Get-DdsProp $doc 'policy_id' '')' is already published, so version $mine would be refused. Publish it as version $next?"
}

function Resolve-ClaimPublish {
    # What to publish so that $Subject gets the Windows account $Username on
    # $DeviceUrn ('' = all computers).
    #
    # A policy id has one live version. A new version whose scope leaves out a
    # PC takes the account away there, so the PCs that already have it are kept.
    #   Action   Publish | Conflict | Unknown
    #   Scope    scope of the new version;  Version  its number
    #   Changes  $true when settings differ from the version now in force and
    #            that version also applies to other computers
    param(
        [string]$Username, [string]$Subject, [string]$DeviceUrn, [string]$CurrentJson,
        [string[]]$Groups, [string]$FullName, [bool]$PwNeverExpires
    )
    $plan = [pscustomobject]@{
        Action = 'Publish'; Scope = [ordered]@{}; Version = (Get-NextPolicyVersion $CurrentJson)
        AllComputers = (-not $DeviceUrn); DeviceUrns = @(); Tags = @(); OrgUnits = @(); Changes = $false
        CurrentGroups = @(); OwnerUrn = ''; OwnerDevices = @(); OwnerEverywhere = $false; Message = ''
    }
    if ($DeviceUrn) {
        $plan.Scope = [ordered]@{ identity_urns = @($DeviceUrn) }
        $plan.DeviceUrns = @($DeviceUrn)
    }
    if ($plan.Version -lt 1) {
        $plan.Action  = 'Unknown'
        $plan.Message = "Could not check whether '$Username' is already in use, so nothing was published. " + (ConvertTo-FriendlyDdsError $CurrentJson)
        return $plan
    }

    $current = ConvertFrom-DdsJson $CurrentJson
    $doc     = Get-DdsProp $current 'document'
    $live    = ([string](Get-DdsProp $current 'enforcement' (Get-DdsProp $doc 'enforcement' 'Enforce'))) -ne 'Disabled'
    $claim   = @(Get-DdsProp (Get-DdsProp $doc 'windows') 'local_accounts' @() |
        Where-Object { $_ -and (Get-DdsProp $_ 'claim_subject_urn' '') }) | Select-Object -First 1
    if (-not $live -or -not $claim) { return $plan }

    $scope   = Get-DdsProp $doc 'scope'
    $devices = @(Get-DdsProp $scope 'identity_urns' @())
    $tags    = @(Get-DdsProp $scope 'device_tags' @())
    $units   = @(Get-DdsProp $scope 'org_units' @())
    $everywhere = ($devices.Count + $tags.Count + $units.Count) -eq 0

    $owner = [string]$claim.claim_subject_urn
    if ($owner -ne $Subject) {
        $plan.Action = 'Conflict'
        $plan.OwnerUrn = $owner
        $plan.OwnerDevices = $devices
        $plan.OwnerEverywhere = $everywhere
        return $plan
    }

    $others = $everywhere -or $tags.Count -gt 0 -or $units.Count -gt 0 -or
              @($devices | Where-Object { $_ -ne $DeviceUrn }).Count -gt 0
    $plan.CurrentGroups = @(Get-DdsProp $claim 'groups' @())
    $was = (@($plan.CurrentGroups | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object) -join ',')
    $now = (@($Groups | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object) -join ',')
    $plan.Changes = $others -and (
        $was -ne $now -or
        [string](Get-DdsProp $claim 'full_name' '') -ne [string]$FullName -or
        [bool](Get-DdsProp $claim 'password_never_expires' $false) -ne $PwNeverExpires)

    if ($everywhere -or -not $DeviceUrn) {
        $plan.AllComputers = $true
        $plan.Scope = [ordered]@{}
        $plan.DeviceUrns = @()
        return $plan
    }
    # The three scope lists are alternatives: a PC matches when any one names it.
    $plan.DeviceUrns = @(@($devices) + @($DeviceUrn) | Select-Object -Unique)
    $plan.Scope = [ordered]@{ identity_urns = $plan.DeviceUrns }
    if ($tags.Count)  { $plan.Scope.device_tags = $tags; $plan.Tags = $tags }
    if ($units.Count) { $plan.Scope.org_units = $units; $plan.OrgUnits = $units }
    return $plan
}

function Format-ClaimReach {
    # "PC1, PC2" or "all computers"; $Names maps device URN to host name.
    param([bool]$AllComputers, [string[]]$DeviceUrns, [hashtable]$Names = @{}, [string[]]$Tags, [string[]]$OrgUnits)
    if ($AllComputers) { return 'all computers in the domain' }
    $parts = @($DeviceUrns | Where-Object { $_ } | ForEach-Object { if ($Names.ContainsKey($_)) { $Names[$_] } else { $_ } })
    if ($Tags)     { $parts += "every PC tagged $($Tags -join ' or ')" }
    if ($OrgUnits) { $parts += "every PC in $($OrgUnits -join ' or ')" }
    return ($parts -join ', ')
}

function New-ClaimPolicyJson {
    # WindowsPolicyDocument for an account that belongs to one person. The
    # policy agent creates it; the first sign-in with the key takes it over.
    param(
        [string]$Username, [string]$Subject, [string]$FullName,
        [string[]]$Groups, [bool]$PwNeverExpires, $Scope, [long]$Version = 1
    )
    $acct = [ordered]@{
        username          = $Username
        action            = 'Create'
        claim_subject_urn = $Subject
    }
    if ($FullName)                  { $acct.full_name = $FullName }
    if ($Groups -and $Groups.Count) { $acct.groups = @($Groups) }
    if ($PwNeverExpires)            { $acct.password_never_expires = $true }
    if ($null -eq $Scope)           { $Scope = [ordered]@{} }

    $doc = [ordered]@{
        policy_id    = "windows/claim/$Username"
        display_name = "New account: $Username"
        version      = $Version
        scope        = $Scope
        settings     = @()
        enforcement  = 'Enforce'
        windows      = [ordered]@{ local_accounts = @($acct) }
    }
    return ($doc | ConvertTo-Json -Depth 12)
}

# -- Administrators --------------------------------------------------------

function Get-SecondAdminText {
    # An approval is signed with a key that stays on the computer where it was
    # made, so another administrator is another computer.
    return "To get another administrator who can approve: on another PC of this domain, open 'Manage people & admins', type their name and click 'Make THIS PC able to approve'. It shows an ID. Then, on your own PC, pick that name here and click 'Make this person an admin'."
}

function Get-AdminRequestQuestion {
    param([string]$Name)
    return "Register $($Name -replace $UnsafeIdCharacters, '') as another administrator who approves on THIS PC? Their security key or Windows Hello is used now.`n`n" +
           "This gives no rights yet. An administrator of the domain has to approve the ID on their own PC."
}

function Get-AdminRequestedText {
    param([string]$Name)
    return "Registered. $($Name -replace $UnsafeIdCharacters, '') cannot approve yet. On the PC of an administrator: open 'Manage people & admins', pick '$($Name -replace $UnsafeIdCharacters, '') (DDS Administrator)', click 'Make this person an admin' and compare the ID with the one shown here."
}

function Test-CanMakeAdmin {
    # Also for somebody who still waits for approval: that is how an admin that
    # was made on another computer appears in the list. And for an admin whose
    # right another one gave: it ends after a year. Not for the first one.
    param($Person, [object[]]$Admins)
    if ($null -eq $Person -or (Get-DdsProp $Person 'revoked' $false)) { return $false }
    return @($Admins | Where-Object { $_ -and $_.urn -eq $Person.subject_urn -and (Get-DdsProp $_ 'is_bootstrap' $false) }).Count -eq 0
}

function Test-IsAdminAlready {
    param($Person, [object[]]$Admins)
    if ($null -eq $Person) { return $false }
    return @($Admins | Where-Object { $_ -and $_.urn -eq $Person.subject_urn }).Count -gt 0
}

function Get-AdminAgainQuestion {
    param([string]$Name)
    return "'$($Name -replace $UnsafeIdCharacters, '')' is an administrator already. The right ends a year after it was given. Give it for another year?"
}

function Get-RenewAdminQuestion {
    return "Renew the registration of the administrator of THIS PC for another year? Their security key or Windows Hello is used now, with its PIN.`n`nDo it before the old registration ends: afterwards it cannot be renewed."
}

function Get-MakeAdminQuestion {
    # The name is free text, and the end of an ID can be forged in a day. Only
    # the whole ID says who becomes an administrator.
    param([string]$Name, [string]$Urn)
    return "Give '$($Name -replace $UnsafeIdCharacters, '')' admin rights? An admin can approve and remove everybody.`n`n" +
           "The ID you are about to sign:`n$Urn`n`n" +
           "Compare it, from the first to the last character, with the full ID on the new admin's own computer. The name and the end of the ID are not enough: both can be forged. Is it the same ID?`n`n" +
           "This works for an ID that was made for approving: on a Windows PC with 'Make THIS PC able to approve', on a Mac or Linux computer with 'sudo dds-user', 'Make THIS machine able to approve things'. They can then approve people on that computer.`n`n" +
           'Somebody who only registered a key to sign in is then listed as an administrator, but cannot approve anybody: no computer holds an admin signing key for them.'
}

function Get-AdminsText {
    # Until when people can still be approved, and what to do before that.
    # $Roots: the entries of GET /v1/admin/roots.
    param([object[]]$Roots, [DateTime]$Now = [DateTime]::UtcNow)
    $result = [pscustomobject]@{ Text = ''; Soon = $false }
    $epoch  = New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $admins = @(foreach ($r in @($Roots | Where-Object { $_ })) {
        $name = [string](Get-DdsProp $r 'display_name' '')
        $exp  = [double](Get-DdsProp $r 'expires_at' 0)
        $when = 'no valid registration on this PC'
        if ($exp -gt 0) {
            $day  = $epoch.AddSeconds($exp)
            $when = 'until {0:yyyy-MM-dd}' -f $day
            if ($day -le $Now.AddDays(60)) { $result.Soon = $true }
        } else { $result.Soon = $true }
        '{0} ({1})' -f $(if ($name) { $name } else { '(unnamed)' }), $when
    })
    if ($admins.Count -eq 0) { return $result }
    $who = if ($admins.Count -eq 1) { "Only one administrator can approve and remove people: $($admins[0])." }
           else                     { "Administrators: $($admins -join ', '). Somebody who only registered a key to sign in and was then made an administrator cannot approve anybody." }
    $result.Text = "$who Before that date, the administrator of a PC clicks 'Renew my admin rights' on it. Somebody who was made an administrator by another one keeps the right for one year at most, and only while that one has it: the other one then clicks 'Make this person an admin' again. When nobody is left who can approve, nobody can be approved, removed or made an administrator any more, so get another administrator too.`n" + (Get-SecondAdminText)
    return $result
}

function Get-AdminRenewedText {
    # What the node answered to a renewal, and what somebody else has to do.
    param($Result)
    $end     = [double](Get-DdsProp $Result 'registration_expires_at' 0)
    $approve = [double](Get-DdsProp $Result 'can_approve_until' 0)
    $text = "Renewed. Your registration is valid until $(Format-UnixTime $end 'yyyy-MM-dd')."
    if ($approve -gt 0 -and $approve -lt $end) {
        $text += " But you can approve only until $(Format-UnixTime $approve 'yyyy-MM-dd'), when the approval that made you an administrator ends. Before then another administrator has to pick your name and click 'Make this person an admin' again."
    }
    $again = @(Get-DdsProp $Result 'approvals_to_repeat' @() | Where-Object { $_ })
    if ($again.Count -gt 0) {
        $list = @($again | ForEach-Object {
            '{0} from {1}' -f (([string](Get-DdsProp $_ 'purpose' '')) -replace $UnsafeTextCharacters, ''), (([string](Get-DdsProp $_ 'approved_by' '')) -replace $UnsafeIdCharacters, '')
        })
        $text += " Your old registration had approvals that the new one does not: $($list -join ', '). Ask for them again."
    }
    if (-not (Get-DdsProp $Result 'published' $true)) {
        $text += ' It is saved on this PC, but could not be shared with other machines.'
    } elseif ((Get-DdsProp $Result 'peers_reached' -1) -eq 0) {
        $text += ' It is saved on this PC. No other machine is connected right now; they get it when they reconnect.'
    }
    return $text
}

# -- Service status --------------------------------------------------------

function Format-UnixTime {
    # Local time, or '' for a time that is missing or out of range.
    param([double]$Seconds, [string]$Format)
    if ($Seconds -le 0 -or $Seconds -gt 253000000000) { return '' }
    $utc = (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddSeconds($Seconds)
    return $utc.ToLocalTime().ToString($Format, [Globalization.CultureInfo]::InvariantCulture)
}

function Get-NodeStatusModel {
    # What /v1/status says about this PC. Connected is -1 without an answer.
    param([string]$Json, [DateTime]$Now = [DateTime]::UtcNow)
    $s = ConvertFrom-DdsJson $Json
    $model = [pscustomobject]@{ Connected = [int](Get-DdsProp $s 'admitted_peers' -1); Text = ''; Warnings = '' }
    if ($model.Connected -lt 0) { return $model }
    $model.Text = "Connected machines of this domain: $($model.Connected)."
    $expires = [double](Get-DdsProp $s 'admission_expires_at' 0)
    $day = Format-UnixTime $expires 'yyyy-MM-dd'
    if ($day) {
        $isPast = $expires -lt ($Now - (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc))).TotalSeconds
        $model.Text += " The certificate of this PC $(if ($isPast) { 'was' } else { 'is' }) valid until $day."
    } else {
        $model.Text += ' The certificate of this PC has no end date.'
    }
    $model.Warnings = @(Get-DdsProp $s 'warnings' @() | Where-Object { $_ } |
        ForEach-Object { 'Warning: ' + ([string]$_ -replace $UnsafeTextCharacters, ' ') }) -join "`n"
    return $model
}

function Get-JoinConnectionText {
    # The last page of a join. $Steps: what to check when nobody is connected.
    param([int]$Connected, [string]$Steps)
    if ($Connected -gt 0) { return 'This PC is connected to the domain.' }
    if ($Connected -lt 0) { return 'Looking for the other machines...' }
    return "No other machine is connected yet. Until one is, this PC does not know the people and policies. In one network it can take a minute. If it stays like this, check, in this order:`r`n$Steps"
}

function Get-AppliedStateModel {
    # What applied-state.json of the policy agent says about every policy and
    # program: problems first, then the newest.
    param([string]$Json)
    $model = [pscustomobject]@{ Rows = @(); Text = 'No policy and no software has been applied on this PC yet.' }
    if (-not $Json) { return $model }
    $state = ConvertFrom-DdsJson $Json
    if ($null -eq $state) { $model.Text = 'The list of the policy agent (applied-state.json) could not be read.'; return $model }
    $words = @{ ok = 'Applied'; failed = 'Failed'; skipped = 'Skipped'; audit = 'Audit only, nothing changed' }
    $rows = @(foreach ($kind in @('policies', 'software')) {
        $entries = Get-DdsProp $state $kind
        if ($null -eq $entries) { continue }
        foreach ($entry in $entries.PSObject.Properties) {
            $status = [string](Get-DdsProp $entry.Value 'status' '')
            $at     = [double](Get-DdsProp $entry.Value 'applied_at' 0)
            [pscustomobject]@{
                Kind   = if ($kind -eq 'policies') { 'Policy' } else { 'Software' }
                Id     = $entry.Name -replace $UnsafeTextCharacters, ' '
                Status = if ($words.ContainsKey($status)) { $words[$status] } else { $status }
                Time   = Format-UnixTime $at 'yyyy-MM-dd HH:mm'
                Reason = [string](Get-DdsProp $entry.Value 'last_error' '') -replace $UnsafeTextCharacters, ' '
                Failed = $status -eq 'failed'
                At     = $at
            }
        }
    })
    if ($rows.Count -eq 0) { return $model }
    $model.Rows = @($rows | Sort-Object @{ Expression = 'Failed'; Descending = $true }, @{ Expression = 'At'; Descending = $true })
    $failed = @($rows | Where-Object { $_.Failed }).Count
    $model.Text = if ($failed) { "$failed of $($rows.Count) failed. DDS tries again by itself." } else { "$($rows.Count) in the list, none failed." }
    return $model
}

# -- Leave domain ----------------------------------------------------------

function Test-PathInside {
    # Is $Path in $Folder or below it? Both are full paths.
    param([string]$Path, [string]$Folder)
    return $Path.StartsWith($Folder.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Test-LeaveDomainReady {
    # With the domain key on this PC the person must type the domain name;
    # a tick box is not enough for something that cannot be undone.
    param([bool]$Confirmed, [bool]$HasDomainKey, [string]$DomainName, [string]$Typed, [bool]$Busy)
    if ($Busy -or -not $Confirmed) { return $false }
    if (-not $HasDomainKey) { return $true }
    $expected = if ($DomainName) { $DomainName } else { 'WIPE' }
    return ([string]$Typed).Trim() -eq $expected
}

function Get-RevocationHandoffText {
    # A node refuses to start once it knows that it was revoked itself, so the
    # file has to be imported on another node.
    param([string]$Path)
    return "Revocation saved to $Path. Copy it to another node and run there: " +
           'dds-node import-revocation --data-dir "C:\ProgramData\DDS\node-data" --in <file> --config "C:\Program Files\DDS\config\node.toml", ' +
           'then restart that node. Until then other nodes still trust this PC.'
}

function Get-RevokeElsewhereText {
    param([string]$PeerId)
    $id = if ($PeerId) { $PeerId } else { '<peer id of this PC>' }
    return "The domain key is not on this PC, so it cannot be revoked from here. Without revocation, other nodes keep trusting this PC until its admission expires. On the PC that holds the domain key, run: dds-node revoke-admission --domain-key <domain_key.bin> --domain <domain.toml> --peer-id $id --out <file>"
}
