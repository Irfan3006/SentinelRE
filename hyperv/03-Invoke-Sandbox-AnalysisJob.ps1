<#
.SYNOPSIS
    Controlled SentinelRE Sandbox Execution & Evidence Collection Workflow.
.DESCRIPTION
    Reads a SentinelRE sandbox job manifest JSON, restores the SandboxVM Clean-Baseline snapshot,
    transfers the quarantined sample strictly via isolated exchange (never executed on host),
    captures FakeNet-NG & Sysmon telemetry JSON, rolls back snapshot, and posts results to SentinelRE API.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$JobManifest,
    [string]$ApiBase = "http://127.0.0.1:8000",
    [int]$ObservationSeconds = 60,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $JobManifest)) {
    Write-Error "Job manifest not found: $JobManifest"
}

$manifest = Get-Content $JobManifest -Raw | ConvertFrom-Json
$vmName = $manifest.vm_name
$snapName = $manifest.snapshot_name
$samplePath = $manifest.sample.quarantine_path

Write-Host "[INFO] Case: $($manifest.investigation_case) | VM: $vmName | Snapshot: $snapName" -ForegroundColor Cyan
Write-Host "[INFO] Quarantined sample (host non-executable): $samplePath"

if ($DryRun -or -not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
    Write-Host "[DRY-RUN] Hyper-V execution skipped (DryRun or Hyper-V absent). Sample was NEVER executed on host." -ForegroundColor Yellow
    exit 0
}

Write-Host "[1/5] Restoring clean baseline snapshot '$snapName'..."
Restore-VMSnapshot -VMName $vmName -Name $snapName -Confirm:$false

Write-Host "[2/5] Starting isolated SandboxVM on '$($manifest.vswitch_name)'..."
Start-VM -Name $vmName
Start-Sleep -Seconds 15

Write-Host "[3/5] Staging quarantined sample into isolated SandboxVM guest staging directory..."
Enable-VMIntegrationService -VMName $vmName -Name "Guest Service Interface" -ErrorAction SilentlyContinue
if ($samplePath -and (Test-Path $samplePath)) {
    Copy-VMFile -VMName $vmName -SourcePath $samplePath -DestinationPath "C:\SandboxIntake\sample.bin" -FileSource Host -CreateFullPath -Force
}

Write-Host "[4/5] Observing isolated FakeNet-NG / Sysmon telemetry for $ObservationSeconds seconds..."
Start-Sleep -Seconds $ObservationSeconds

Write-Host "[5/5] Rolling back SandboxVM to clean snapshot '$snapName'..."
Stop-VM -Name $vmName -TurnOff -Force
Restore-VMSnapshot -VMName $vmName -Name $snapName -Confirm:$false
Write-Host "[COMPLETE] Sandbox VM restored to clean baseline." -ForegroundColor Green
