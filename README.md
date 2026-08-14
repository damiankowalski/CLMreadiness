# CLMreadiness

Static, AST-based triage of a PowerShell package repository for **Constrained Language
Mode (CLM)** readiness. It flags the **unsigned** scripts that will break once WDAC /
AppLocker script enforcement is turned on — so you fix or sign them *before* enforcement,
not after production breaks.

## Why

Under enforced application control, PowerShell runs **trusted** code (signed by a trusted
publisher, or in an allowed path/hash) in FullLanguage and **untrusted** code in
ConstrainedLanguage. In CLM, constructs like `Add-Type`, WPF/WinForms, COM, and reflection
are blocked. So for an unsigned library, the outcome is decided purely by script content:

| # | Trusted by policy? | Content | Runs in | Result |
|---|---|---|---|---|
| 1 | No  | cmdlets only, no `Add-Type`/WPF | Constrained | Works |
| 2 | Yes | `Add-Type` / WPF present | Full | Works |
| 3 | No  | `Add-Type` / WPF present | Constrained | **Fails** at the forbidden line |
| 4 | Yes | no WPF | Full | Works |

Rule of thumb: **an untrusted script survives CLM only if it uses no CLM-forbidden
constructs.** This tool finds exactly those constructs.

## Usage

```powershell
.\Test-ClmReadiness.ps1 -RepositoryPath \\server\share\Packages
.\Test-ClmReadiness.ps1 -RepositoryPath \\server\share\Packages -ReportPath C:\temp\clm.csv
```

Parameters:

| Parameter | Default | Purpose |
|---|---|---|
| `-RepositoryPath` | (required) | Root to scan recursively (e.g. a network share). |
| `-ReportPath` | `.\CLM-Readiness-Report.csv` | Where to write the CSV. |
| `-Include` | `*.ps1, *.psm1` | File patterns to scan. |
| `-Quiet` | off | Suppress the console summary (CSV only). |

## What it detects

Parsed via the PowerShell **AST** (not regex), so comments and strings don't produce false
positives.

- **High** (blocked in CLM): `Add-Type`; `New-Object -ComObject`; WPF / WinForms / Drawing
  types; `System.Reflection.*` / `System.Runtime.InteropServices.*`; `Assembly::Load*`;
  `[scriptblock]::Create`; accelerators `[wmi]` / `[wmiclass]` / `[adsi]` / `[adsisearcher]`.
- **Medium** (review): `New-Object <type>`; `Invoke-Expression` / `iex`; dynamic invocation
  (`& $var` / `. $var`).

## Verdicts

| Verdict | Meaning |
|---|---|
| `WillBreak` | Has High findings — will fail under CLM. Fix or sign first. |
| `Review` | Has Medium findings — may fail; needs a human look. |
| `ClmSafe` | Cmdlets/core only — runs fine in CLM. |
| `ParseError` | File didn't parse — inspect separately. |

Output: a CSV sorted `WillBreak` first (then by High count), plus a console summary and a
shortlist of files to fix.

## Limitations — this is a triage estimate, not a certification

- Cannot catch obfuscation (e.g. `& ('Add'+'-Type')`) or forbidden behavior reached
  indirectly through a cmdlet — possible false negatives.
- Only runtime under real CLM is definitive. Confirm the shortlist with a **WDAC audit-mode
  pass** and **PowerShell transcription enabled** (CLM dot-source errors don't show in the
  event logs).
- Signed + trusted (or allowed-path) scripts run FullLanguage regardless of content, so
  they're exempt — this tool's verdict applies to unsigned scripts.

## Checking the policy state

```powershell
Get-ExecutionPolicy -List
Get-AppLockerPolicy -Effective -Xml
Test-AppLockerPolicy -Path <file> -User <domain\user>
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select CodeIntegrityPolicyEnforcementStatus     # 0 off / 1 audit / 2 enforced
CiTool.exe --list-policies
```

Note: `-ExecutionPolicy Bypass` does **not** bypass WDAC — enforcement happens in the
kernel before PowerShell initializes.
