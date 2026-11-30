<#
.SYNOPSIS
    Immediately stops and restores SandboxVM to its Clean-Baseline snapshot.
#>
param(
    [string]$SandboxVM = "SentinelRE-SandboxVM",
    [string]$SnapshotName = "Clean-Baseline"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command Restore-VMSnapshot -ErrorAction SilentlyContinue)) {
    Write-Error "Hyper-V module not available."
}

Stop-VM -Name $SandboxVM -TurnOff -Force -ErrorAction SilentlyContinue
Restore-VMSnapshot -VMName $SandboxVM -Name $SnapshotName -Confirm:$false
Write-Host "[OK] '$SandboxVM' reverted to snapshot '$SnapshotName'." -ForegroundColor Green
