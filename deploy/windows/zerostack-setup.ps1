<#
.SYNOPSIS
  ZeroStack v2.0.0 Windows / PowerShell Operator Setup Script
.DESCRIPTION
  Runs host readiness doctor, scaffolds secret-free maturity-level config,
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

Write-Host "[1/4] Running ZeroStack pre-flight doctor..." -ForegroundColor Cyan
python -m zerostack.cli doctor --json | Out-Host

Write-Host "[2/4] Scaffolding maturity level $Level config at $ConfigDir..." -ForegroundColor Cyan
python -m zerostack.cli init --level $Level --dir $ConfigDir --json | Out-Host

Write-Host "[3/4] Generating 7-state ARB evidence report..." -ForegroundColor Cyan
python -m zerostack.cli arb-report --profile "Enterprise Multi-Host VPC" --config-dir $ConfigDir --format markdown | Out-Host

if ($Harness -ne "") {
  Write-Host "[4/4] Setting up ZeroGuard for harness '$Harness'..." -ForegroundColor Cyan
  $dryFlag = @()
  if ($DryRun) { $dryFlag = @("--dry-run") }
  python -m zeroguard.cli setup --harness $Harness --dir . @dryFlag --json | Out-Host
} else {
  Write-Host "[4/4] Skipping harness hook setup (pass -Harness claude|codex|antigravity|hermes|cursor to enable)." -ForegroundColor DarkGray
}
