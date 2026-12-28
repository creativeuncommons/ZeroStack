<#
.SYNOPSIS
  ZeroStack v2.1.0 Windows / PowerShell Operator Setup Script
.DESCRIPTION
  Runs host readiness doctor, scaffolds secret-free maturity-level config (unless -DryRun),
  generates an Architecture Review Board (ARB) Markdown report, and optionally
  configures ZeroGuard hooks for a target coding harness.
#>
param(
  [ValidateRange(0, 3)]
  [int]$Level = 1,
  [string]$ConfigDir = ".\zerostack-config",
  [ValidateSet("", "antigravity", "claude", "codex", "hermes", "cursor")]
  [string]$Harness = "",
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Invoke-CheckedPython {
  param([string[]]$ArgsList, [string]$StepName)
  & python @ArgsList | Out-Host
  if ($LASTEXITCODE -ne 0) {
    throw "ZeroStack setup step '$StepName' failed with exit code $LASTEXITCODE."
  }
}

Write-Host "[1/4] Running ZeroStack pre-flight doctor..." -ForegroundColor Cyan
Invoke-CheckedPython -ArgsList @("-m", "zerostack.cli", "doctor", "--json") -StepName "doctor"

if ($DryRun) {
  Write-Host "[2/4] DryRun: skipping config write at $ConfigDir (would run init --level $Level)." -ForegroundColor Yellow
  Write-Host "[3/4] DryRun: skipping ARB report (requires initialized config dir)." -ForegroundColor Yellow
} else {
  Write-Host "[2/4] Scaffolding maturity level $Level config at $ConfigDir..." -ForegroundColor Cyan
  Invoke-CheckedPython -ArgsList @("-m", "zerostack.cli", "init", "--level", "$Level", "--dir", $ConfigDir, "--json") -StepName "init"

  Write-Host "[3/4] Generating 7-state ARB evidence report..." -ForegroundColor Cyan
  Invoke-CheckedPython -ArgsList @("-m", "zerostack.cli", "arb-report", "--profile", "Enterprise Multi-Host VPC", "--config-dir", $ConfigDir, "--format", "markdown") -StepName "arb-report"
}

if ($Harness -ne "") {
  Write-Host "[4/4] Setting up ZeroGuard for harness '$Harness'..." -ForegroundColor Cyan
  $cmdArgs = @("-m", "zerostack.cli", "guard", "setup", "--harness", $Harness, "--dir", ".", "--json")
  if ($DryRun) { $cmdArgs += "--dry-run" }
  Invoke-CheckedPython -ArgsList $cmdArgs -StepName "guard setup"
} else {
  Write-Host "[4/4] Skipping harness hook setup (pass -Harness claude|codex|antigravity|hermes|cursor to enable)." -ForegroundColor DarkGray
}
