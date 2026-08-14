# Changelog

## [0.1.0] - 2026-08-14

Initial standalone release.

### Added
- `Test-ClmReadiness.ps1` — AST-based static scanner that triages a PowerShell package
  repository for Constrained Language Mode readiness. Flags unsigned scripts that use
  CLM-forbidden constructs (`Add-Type`, WPF/WinForms/Drawing, COM, reflection,
  `Assembly::Load*`, `[scriptblock]::Create`, blocked type accelerators), plus Medium
  cases (`New-Object <type>`, `Invoke-Expression`, dynamic invocation).
- Per-file verdicts (`WillBreak` / `Review` / `ClmSafe` / `ParseError`), Authenticode
  status, CSV report, and a console summary with a fix shortlist.
