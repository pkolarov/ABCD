<#
.SYNOPSIS
    Checks that the setup scripts fit the programs and files they rely on.

.DESCRIPTION
      * Every dds-node command that a script runs, or tells a person to run,
        exists in dds-node\src with the options that are used.
      * Every file that a script starts or loads from its own folder is
        installed by DdsBundle.wxs.
      * The MSI saves the domain key before it deletes the data, and keeps the
        data when Uninstall-Dds.ps1 -KeepData asks for that.
      * The console says when an account appears as the policy agent does it.
      * The way to a second administrator uses menu words that exist.

    Reads source files only. Run it from a full checkout:
      powershell -NoProfile -ExecutionPolicy Bypass -File CliContract.Tests.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "Tests.Common.ps1")

$repo    = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
$scripts = @(Get-ChildItem -Path $PSScriptRoot -Filter '*.ps1' -File | Where-Object { $_.Name -notlike '*Tests*' })
Assert-True ($scripts.Count -gt 5) "the scripts were found"

# -- dds-node: the text of every function, and which one runs a command ----
$functions = @{}
$commands  = @{}
foreach ($file in @(Get-ChildItem -Path (Join-Path $repo 'dds-node\src') -Filter '*.rs' -File)) {
    $rust   = [IO.File]::ReadAllText($file.FullName)
    $starts = @([regex]::Matches($rust, '(?m)^(?:pub(?:\([a-z]+\))? )?(?:async )?fn (\w+)'))
    for ($i = 0; $i -lt $starts.Count; $i++) {
        $end  = if ($i + 1 -lt $starts.Count) { $starts[$i + 1].Index } else { $rust.Length }
        $name = $starts[$i].Groups[1].Value
        $functions[$name] = [string]$functions[$name] + $rust.Substring($starts[$i].Index, $end - $starts[$i].Index)
    }
    foreach ($m in [regex]::Matches($rust, '(?m)^\s+"([a-z][a-z-]+)" => (?:\w+::)*(cmd_\w+)\(')) {
        $commands[$m.Groups[1].Value] = $m.Groups[2].Value
    }
}
Assert-True ($commands.ContainsKey('provision') -and $commands.ContainsKey('import-revocation')) "the dds-node commands were found"

function Test-DdsNodeOption {
    # The option is read by the command itself, by a function it names, or
    # by one that such a function names.
    param([string]$Command, [string]$Option)
    $quoted = '"' + $Option + '"'
    $names  = @($commands[$Command])
    foreach ($depth in 1..3) {
        $next = @()
        foreach ($name in $names) {
            $body = [string]$functions[$name]
            if ($body.Contains($quoted)) { return $true }
            foreach ($m in [regex]::Matches($body, '(\w+)\(')) {
                if ($functions.ContainsKey($m.Groups[1].Value)) { $next += $m.Groups[1].Value }
            }
        }
        $names = @($next | Sort-Object -Unique)
    }
    return $false
}

function Assert-DdsNodeCall {
    param([string]$Where, [string]$Command, [string[]]$Options)
    if (-not $commands.ContainsKey($Command)) { Assert-True $false "$Where dds-node has a command '$Command'"; return }
    foreach ($o in $Options) { Assert-True (Test-DdsNodeOption $Command $o) "$Where dds-node $Command $o" }
}

# -------------------------------------------------------------------------
Section "dds-node commands and options"
$seen = 0
foreach ($script in $scripts) {
    $text = [IO.File]::ReadAllText($script.FullName)
    # Written as one line: & $NodeBin admit --peer-id ..., also inside texts.
    foreach ($m in [regex]::Matches($text, "(?:dds-node(?:\.exe)?|\`$NodeBin|'__NODEBIN__')[ ]+([a-z][a-z-]+)([^\r\n]*)")) {
        $options = @([regex]::Matches($m.Groups[2].Value, '(?<![\w-])--[a-z][a-z-]*') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        # "dds-node refuses to ..." is a sentence, not a command.
        if ($options.Count -eq 0 -and -not $commands.ContainsKey($m.Groups[1].Value)) { continue }
        $seen++
        Assert-DdsNodeCall "$($script.Name):" $m.Groups[1].Value $options
    }
    # Written as a list: @('admit', '--peer-id', ...).
    $lists = @((Get-ScriptAst $script.FullName).FindAll({ param($n) $n -is [System.Management.Automation.Language.ArrayLiteralAst] }, $true))
    foreach ($list in $lists) {
        $words = @($list.Elements | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } | ForEach-Object { $_.Value })
        if ($words.Count -eq 0 -or -not $commands.ContainsKey($words[0])) { continue }
        $seen++
        Assert-DdsNodeCall "$($script.Name):" $words[0] @($words | Where-Object { $_ -like '--*' })
    }
}
Assert-True ($seen -ge 10) "the calls were found ($seen)"

# -------------------------------------------------------------------------
Section "Errors of other programs"
$merged = @($scripts | ForEach-Object { [IO.File]::ReadAllLines($_.FullName) } | Where-Object { $_ -match '^[^#]*[\w''"] [2*]>&1' })
Assert-True ($merged.Count -ge 2) "the calls that read both outputs were found"
foreach ($line in $merged) {
    # Otherwise 5.1 shows 'dds-node.exe : Error: ...' and the reason is not found.
    Assert-Has $line '>&1 | ForEach-Object { "$_" }' "read as plain text: $($line.Trim())"
}

# -------------------------------------------------------------------------
Section "Elevation"
$elevating = @($scripts | Where-Object { [IO.File]::ReadAllText($_.FullName).Contains('-Verb RunAs') })
Assert-True ($elevating.Count -ge 5) "the scripts that elevate themselves were found"
foreach ($script in $elevating) {
    # Otherwise 'Reset -DataRoot D:\test' would wipe the real data folder.
    $text = [IO.File]::ReadAllText($script.FullName)
    Assert-True ($text.Contains('"-InstallRoot", $InstallRoot') -and $text.Contains('"-DataRoot", $DataRoot')) "$($script.Name) keeps its folders when it elevates"
}

# -------------------------------------------------------------------------
Section "Command lines"
# Start-Process quotes nothing. An ID from another machine that was put between
# quotes by hand could add options to what an administrator signs.
$found = 0
foreach ($script in $scripts) {
    foreach ($line in [IO.File]::ReadAllLines($script.FullName)) {
        if ($line -notmatch '-ArgumentList\s|\.Arguments\s*=' -or $line -match '^\s*#') { continue }
        $found++
        Assert-True ($line -match '-ArgumentList \(Join-ProcessArguments |\.Arguments = (Join-ProcessArguments |\$Arguments$)') "$($script.Name) quotes: $($line.Trim())"
    }
}
Assert-True ($found -ge 15) "the command lines were found ($found)"
$logic = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'DdsConsole.ps1'))
Assert-Equal 1 ([regex]::Matches($logic, 'Start-ProcessWithSecret ')).Count "Start-ProcessWithSecret is used in one place"
Assert-Has $logic "-Arguments '--password-stdin' -Secret" "with a constant"

# -------------------------------------------------------------------------
Section "The log of the service"
$service = [IO.File]::ReadAllText((Join-Path $repo 'dds-node\src\win_service.rs'))
Assert-Has $service 'join("DDS").join("logs")' "dds-node writes to the logs folder"
Assert-Has $service 'join("dds-node.log")' "and calls the file dds-node.log"
foreach ($start in @('dds-node stopped: {e}', 'dds-node crashed: {e}', 'dds-node service did not start: {e}', 'dds-node service failed: {e}')) {
    Assert-Has $service "`"$start`"" "Get-NodeStopReason knows: $start"
}
Assert-Has ([IO.File]::ReadAllText((Join-Path $repo 'dds-node\src\main.rs'))) '"loading config"' "every start begins with 'loading config'"
foreach ($name in @('DdsConsole.ps1', 'DdsSetup.Logic.ps1', 'Verify-DdsReplication.ps1')) {
    Assert-Has ([IO.File]::ReadAllText((Join-Path $PSScriptRoot $name))) 'logs\dds-node.log' "$name reads that file"
}

# -------------------------------------------------------------------------
Section "Installed files"
$wxs = [IO.File]::ReadAllText((Join-Path $repo 'platform\windows\installer\DdsBundle.wxs'))
foreach ($script in $scripts) {
    if ($script.Name -eq 'Tests.Common.ps1') { continue }
    $text = [IO.File]::ReadAllText($script.FullName)
    foreach ($m in [regex]::Matches($text, 'Join-Path \$(?:PSScriptRoot|BinDir)\s+"([^"$]+\.(?:ps1|exe))"')) {
        Assert-Has $wxs "\$($m.Groups[1].Value)`"" "$($script.Name) needs $($m.Groups[1].Value), which the MSI installs"
    }
    Assert-Has $wxs "\$($script.Name)`"" "$($script.Name) is installed by the MSI"
}
Assert-Has $wxs 'Name="node.toml.dist"' "the node.toml template is installed"
# The other scripts can be left out of an installation, these are needed always.
$always = [regex]::Match($wxs, '(?s)<ComponentGroup Id="CG_Watchdog".*?</ComponentGroup>').Value
foreach ($name in @('Watchdog-DdsNode.ps1', 'DdsSetup.Logic.ps1', 'Backup-DdsDomainKey.ps1')) {
    Assert-Has $always "\$name`"" "$name is installed together with dds-node"
}

# -------------------------------------------------------------------------
Section "Uninstall"
$sequence = @{}
foreach ($m in [regex]::Matches($wxs, '<Custom Action="(\w+)"\s+(?:Before|After)="(\w+)"\s+Condition=''([^'']*)''')) {
    $sequence[$m.Groups[1].Value] = [pscustomobject]@{ Next = $m.Groups[2].Value; Condition = $m.Groups[3].Value }
}
Assert-Equal 'CA_UninstallCleanup' $sequence['CA_BackupDomainKey'].Next "the domain key is saved before the data is deleted"
foreach ($action in @('CA_BackupDomainKey', 'CA_UninstallCleanup', 'CA_UninstallRemoveInstallDir')) {
    Assert-Has $sequence[$action].Condition 'NOT KEEPDATA' "$action respects KEEPDATA"
}
Assert-Has ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Uninstall-Dds.ps1'))) "'KEEPDATA=1'" "Uninstall-Dds.ps1 -KeepData passes it on"

# -------------------------------------------------------------------------
Section "When an account appears"
$console = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'DdsConsole.ps1'))
$agent   = [IO.File]::ReadAllText((Join-Path $repo 'platform\windows\DdsPolicyAgent\appsettings.json'))
Assert-True ($agent -match '"PollIntervalSeconds":\s*60\b') "the policy agent asks for policies every minute"
Assert-Has $console 'normally within two minutes' "step 5 says so before publishing"
Assert-Has $console 'is created there within about two minutes' "and after publishing"
Assert-True (-not ($console -match 'created[^."]*\bfirst (time|sign)')) "no text says that the first sign-in creates it"

# -------------------------------------------------------------------------
Section "A second administrator"
. (Join-Path $PSScriptRoot 'DdsConsole.Logic.ps1')
$words = @([regex]::Matches((Get-SecondAdminText), "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
Assert-Equal 'Manage people & admins|Make THIS PC able to approve|Make this person an admin' ($words -join '|') "the words were found"
foreach ($button in $words) { Assert-Has $console ('Content="' + $button.Replace('&', '&amp;')) "the console has the button '$button'" }
# An ID made on a Mac or Linux computer can be made an administrator, too.
Assert-Has $console "'sudo dds-user'" "the console names the tool of a Mac or Linux computer"
foreach ($file in @('platform\linux\packaging\scripts\dds-user.sh', 'platform\macos\packaging\dds-user.sh')) {
    Assert-Has ([IO.File]::ReadAllText((Join-Path $repo $file))) 'Make THIS machine able to approve things' "$file has this menu entry"
}
Assert-Has $console 'Test-CanMakeAdmin -Person $u' "the button follows the tested rule"
Assert-Has $console 'x:Name="TbMgAdminNote"' "the list of administrators has a place for the text"

Complete-Tests
