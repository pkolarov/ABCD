<#
.SYNOPSIS
    Shared helpers of the *.Tests.ps1 files next to it. Not installed.

.DESCRIPTION
    Plain PowerShell, no external module. Dot-source it, call Assert-True and
    Assert-Equal, and end the file with Complete-Tests, which prints the
    result and exits with 0 only if everything passed.
#>

$script:passed   = 0
$script:failed   = 0
$script:messages = New-Object System.Collections.Generic.List[string]

function Assert-Equal {
    param($Expected, $Actual, [Parameter(Mandatory)] [string]$Label)
    if ($Expected -ceq $Actual) {
        $script:passed++
        $script:messages.Add("  [PASS] $Label")
    } else {
        $script:failed++
        $script:messages.Add("  [FAIL] $Label  -- expected [$Expected], got [$Actual]")
    }
}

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

function Assert-Has {
    # $Text contains $Part, literally.
    param([string]$Text, [string]$Part, [Parameter(Mandatory)] [string]$Label)
    if ($Text.Contains($Part)) {
        $script:passed++
        $script:messages.Add("  [PASS] $Label")
    } else {
        $script:failed++
        $script:messages.Add("  [FAIL] $Label  -- [$Part] is not in [$Text]")
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Part, [Parameter(Mandatory)] [string]$Label)
    $said = ''
    try { & $Action | Out-Null } catch { $said = $_.Exception.Message }
    if ($said) { Assert-Has $said $Part $Label } else { Assert-True $false "$Label (nothing was thrown)" }
}

function Section { param([string]$Name) $script:messages.Add(""); $script:messages.Add($Name) }

function New-TestFolder {
    $path = Join-Path ([IO.Path]::GetTempPath()) ("dds-tests-" + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($path)
    return $path
}

function Get-ScriptAst {
    # Parses a script that cannot be loaded, because it elevates or opens a
    # window, so that single functions of it can be tested.
    param([string]$Path)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    Assert-Equal 0 @($errors).Count "$(Split-Path -Leaf $Path) parses with no syntax errors"
    return $ast
}

function Get-FunctionSource {
    # The real text of the functions; dot-source it as a scriptblock.
    param($Ast, [string[]]$Name)
    $text = foreach ($wanted in $Name) {
        $fn = $Ast.FindAll({
            param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -eq $wanted)
        }, $true) | Select-Object -First 1
        if ($null -eq $fn) { throw "Function $wanted not found in the script under test." }
        $fn.Extent.Text
    }
    return ($text -join "`r`n")
}

function Get-AssignmentSource {
    # The text of the first "$Name = ..." of the script.
    param($Ast, [string]$Name)
    $found = $Ast.FindAll({
        param($n) ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($n.Left.Extent.Text -eq $Name)
    }, $true) | Select-Object -First 1
    if ($null -eq $found) { throw "Assignment to $Name not found in the script under test." }
    return $found.Extent.Text
}

function Complete-Tests {
    $script:messages | ForEach-Object { Write-Host $_ }
    Write-Host ""
    Write-Host ("Result: {0} passed, {1} failed" -f $script:passed, $script:failed)
    if ($script:failed -gt 0) { exit 1 }
    exit 0
}
