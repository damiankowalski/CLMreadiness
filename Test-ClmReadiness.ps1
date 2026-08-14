<#
=====================================================================================
 Test-ClmReadiness.ps1
=====================================================================================
 Static (AST-based) triage of a PowerShell package repository for Constrained
 Language Mode (CLM) compatibility.

 Given that packages are UNSIGNED, once WDAC/AppLocker script enforcement is turned on
 they will run in ConstrainedLanguage. A script then survives ONLY if it uses no
 CLM-forbidden constructs. This tool flags the scripts that will NOT survive, so you
 can fix or sign them BEFORE enforcement.

 IMPORTANT - this is an ESTIMATE, not a certification:
   * Uses the PowerShell AST parser (not regex), so comments/strings don't false-positive.
   * Cannot catch obfuscation (e.g. & ('Add'+'-Type')) or forbidden behavior reached
     indirectly via a cmdlet -> possible false negatives.
   * The only definitive test is runtime under real CLM (WDAC audit mode + PowerShell
     transcription). Use this to PRIORITIZE, then confirm with an audit-mode pass.

 A file that is (or will be) signed by a trusted publisher, or that lives in a
 WDAC-allowed path, runs in FullLanguage regardless of content - such files are exempt.

 USAGE:
   .\Test-ClmReadiness.ps1 -RepositoryPath \\server\share\Packages
   .\Test-ClmReadiness.ps1 -RepositoryPath \\server\share\Packages -ReportPath C:\temp\clm.csv
=====================================================================================
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryPath,
    [string]$ReportPath = ".\CLM-Readiness-Report.csv",
    [string[]]$Include  = @('*.ps1', '*.psm1'),
    [switch]$Quiet
)

# High-risk .NET namespaces (blocked when instantiated/loaded under CLM).
$HighTypePattern = '^(System\.Windows|System\.Windows\.Forms|System\.Drawing|System\.Reflection|System\.Runtime\.InteropServices|System\.Management\.Automation\.PSReference|PresentationFramework|PresentationCore|WindowsBase|Microsoft\.VisualBasic)'
# Type accelerators blocked in CLM.
$HighAccelerators = @('wmi', 'wmiclass', 'wmisearcher', 'adsi', 'adsisearcher')

function Get-ClmFindings {
    param([string]$Path)

    $findings = New-Object System.Collections.Generic.List[object]
    $tokens = $null; $errors = $null

    try {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    } catch {
        $findings.Add([pscustomobject]@{ Severity = 'ParseError'; Construct = $_.Exception.Message; Line = 0 })
        return $findings
    }
    if ($errors -and $errors.Count -gt 0) {
        foreach ($e in $errors) {
            $findings.Add([pscustomobject]@{ Severity = 'ParseError'; Construct = ($e.Message -replace '\s+', ' '); Line = $e.Extent.StartLineNumber })
        }
    }
    if (-not $ast) { return $findings }

    # 1) Commands: Add-Type, New-Object (+ -ComObject), Invoke-Expression, dynamic invocation.
    foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $line = $c.Extent.StartLineNumber
        $name = $null; try { $name = $c.GetCommandName() } catch {}
        if ($name) {
            switch -Regex ($name) {
                '^Add-Type$' {
                    $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = 'Add-Type'; Line = $line })
                }
                '^(Invoke-Expression|iex)$' {
                    $findings.Add([pscustomobject]@{ Severity = 'Medium'; Construct = $name; Line = $line })
                }
                '^New-Object$' {
                    if ($c.Extent.Text -match '(?i)\s-Com(Object)?\b') {
                        $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = 'New-Object -ComObject'; Line = $line })
                    } else {
                        $findings.Add([pscustomobject]@{ Severity = 'Medium'; Construct = 'New-Object (arbitrary type)'; Line = $line })
                    }
                }
            }
        } elseif ($c.InvocationOperator -in @('Ampersand', 'Dot')) {
            # & $var / . $var - dynamic invocation, opaque to static analysis.
            $first = $c.CommandElements[0]
            if ($first -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $findings.Add([pscustomobject]@{ Severity = 'Medium'; Construct = "Dynamic invocation ($($c.InvocationOperator))"; Line = $line })
            }
        }
    }

    # 2) Type references (casts, param types, [Type] literals, New-Object -TypeName, static targets).
    foreach ($t in $ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.TypeExpressionAst] -or
                $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)) {
        $full = $t.TypeName.FullName
        $line = $t.Extent.StartLineNumber
        if ($full -match $HighTypePattern) {
            $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = "[$full]"; Line = $line })
        } elseif ($HighAccelerators -contains $full.ToLower()) {
            $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = "[$full] accelerator"; Line = $line })
        }
    }

    # 3) Static member calls: [*.Assembly]::Load*, [scriptblock]::Create.
    foreach ($m in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
        $line   = $m.Extent.StartLineNumber
        $member = "$($m.Member)"
        $expr   = $m.Expression.Extent.Text
        if ($member -match '^(Load|LoadFrom|LoadFile|LoadWithPartialName)$' -and $expr -match '(?i)Assembly') {
            $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = "[$expr]::$member"; Line = $line })
        }
        if ($member -eq 'Create' -and $expr -match '(?i)scriptblock') {
            $findings.Add([pscustomobject]@{ Severity = 'High'; Construct = '[scriptblock]::Create'; Line = $line })
        }
    }

    return $findings
}

function Get-Verdict {
    param($Findings)
    if (@($Findings | Where-Object Severity -eq 'ParseError').Count -gt 0 -and @($Findings | Where-Object Severity -in 'High', 'Medium').Count -eq 0) { return 'ParseError' }
    if (@($Findings | Where-Object Severity -eq 'High').Count   -gt 0) { return 'WillBreak' }
    if (@($Findings | Where-Object Severity -eq 'Medium').Count -gt 0) { return 'Review' }
    return 'ClmSafe'
}

# ---------------------------------------------------------------------------
if (-not (Test-Path $RepositoryPath)) { throw "RepositoryPath not found: $RepositoryPath" }

Write-Host "Scanning '$RepositoryPath' for CLM readiness..." -ForegroundColor Cyan
$files = Get-ChildItem -Path $RepositoryPath -Recurse -Include $Include -File -ErrorAction SilentlyContinue
Write-Host ("Found {0} script file(s)." -f $files.Count)

$rows = foreach ($f in $files) {
    $findings = Get-ClmFindings -Path $f.FullName
    $sig = $null; try { $sig = Get-AuthenticodeSignature -FilePath $f.FullName -ErrorAction Stop } catch {}
    [pscustomobject]@{
        File        = $f.FullName
        Signature   = if ($sig) { $sig.Status } else { 'Unknown' }
        Verdict     = Get-Verdict $findings
        HighCount   = @($findings | Where-Object Severity -eq 'High').Count
        MediumCount = @($findings | Where-Object Severity -eq 'Medium').Count
        Findings    = (($findings | Where-Object Severity -in 'High', 'Medium' |
                        ForEach-Object { "$($_.Construct)@L$($_.Line)" }) -join '; ')
    }
}

$order = @{ 'WillBreak' = 0; 'Review' = 1; 'ParseError' = 2; 'ClmSafe' = 3 }
$rows = $rows | Sort-Object @{ Expression = { $order[$_.Verdict] } }, @{ Expression = 'HighCount'; Descending = $true }
$rows | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8

if (-not $Quiet) {
    Write-Host "`n--- Summary ---" -ForegroundColor Cyan
    foreach ($g in ($rows | Group-Object Verdict | Sort-Object { $order[$_.Name] })) {
        $color = switch ($g.Name) { 'WillBreak' { 'Red' } 'Review' { 'Yellow' } 'ParseError' { 'Magenta' } default { 'Green' } }
        Write-Host ("  {0,-11} {1}" -f $g.Name, $g.Count) -ForegroundColor $color
    }
    $break = @($rows | Where-Object Verdict -eq 'WillBreak')
    if ($break.Count -gt 0) {
        Write-Host "`nWill break under CLM (fix or sign first):" -ForegroundColor Red
        $break | Select-Object -First 25 | ForEach-Object { Write-Host ("  - {0}  [{1}]" -f $_.File, $_.Findings) }
        if ($break.Count -gt 25) { Write-Host ("  ... and {0} more (see CSV)." -f ($break.Count - 25)) }
    }
    Write-Host "`nFull report: $ReportPath" -ForegroundColor Cyan
}
