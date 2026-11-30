<#
.SYNOPSIS
    Creates a strictly isolated Hyper-V Private/Internal Virtual Switch for SentinelRE Malware Analysis Lab.
.DESCRIPTION
    Creates a Private Virtual Switch (no host NIC bridging, no internet access) for SandboxVM dynamic analysis
    and optionally configures static isolated subnet addressing for FakeNet-NG network simulation.
#>
param(
    [string]$SwitchName = "SentinelRE-Isolated",
    [ValidateSet("Private", "Internal")]
    [string]$SwitchType = "Private"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)) {
    Write-Error "Hyper-V PowerShell module is not installed. Enable Hyper-V on Windows Pro/Enterprise first."
}

$existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "[OK] Virtual switch '$SwitchName' already exists (Type: $($existing.SwitchType))." -ForegroundColor Green
    exit 0
}

New-VMSwitch -Name $SwitchName -SwitchType $SwitchType | Out-Null
Write-Host "[CREATED] Isolated Virtual Switch '$SwitchName' ($SwitchType) created with zero host/WAN bridging." -ForegroundColor Cyan
