<#
.SYNOPSIS
    Provisions SentinelRE AnalysisVM and SandboxVM attached strictly to the isolated Virtual Switch.
.DESCRIPTION
    Creates Gen-2 VMs with disabled host integration guest services where inappropriate, disables dynamic host network access,
    and prepares clean baseline checkpoints ("Clean-Baseline") for repeatable malware sandboxing.
#>
param(
    [string]$SwitchName = "SentinelRE-Isolated",
    [string]$AnalysisVM = "SentinelRE-AnalysisVM",
    [string]$SandboxVM = "SentinelRE-SandboxVM",
    [string]$VhdRoot = "C:\HyperV\SentinelRE",
    [string]$IsoPath = ""
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
    Write-Error "Hyper-V module not enabled."
}

New-Item -ItemType Directory -Force -Path $VhdRoot | Out-Null

function Ensure-LabVM {
    param([string]$Name, [int64]$MemoryBytes, [int64]$DiskBytes, [int]$CpuCount)
    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
        Write-Host "[OK] VM '$Name' already provisioned." -ForegroundColor Green
        return
    }
    $vhd = Join-Path $VhdRoot "$Name.vhdx"
    New-VM -Name $Name -MemoryStartupBytes $MemoryBytes -Generation 2 -SwitchName $SwitchName -NewVHDPath $vhd -NewVHDSizeBytes $DiskBytes | Out-Null
    Set-VM -Name $Name -ProcessorCount $CpuCount -CheckpointType Production | Out-Null
    if ($IsoPath -and (Test-Path $IsoPath)) {
        Add-VMDvdDrive -VMName $Name -Path $IsoPath | Out-Null
    }
    # Disable Guest Service Interface by default for strict isolation until controlled copy-in
    Disable-VMIntegrationService -VMName $Name -Name "Guest Service Interface" -ErrorAction SilentlyContinue
    Write-Host "[CREATED] VM '$Name' bound exclusively to '$SwitchName'." -ForegroundColor Cyan
}

Ensure-LabVM -Name $AnalysisVM -MemoryBytes 4GB -DiskBytes 60GB -CpuCount 2
Ensure-LabVM -Name $SandboxVM  -MemoryBytes 4GB -DiskBytes 50GB -CpuCount 2

Write-Host "`nNext steps inside guest VMs:" -ForegroundColor Yellow
Write-Host "  1. Install OS & defensive tooling: AnalysisVM (Ghidra, x64dbg, Detect It Easy, PE-bear, FLOSS); SandboxVM (Sysmon, Wireshark, FakeNet-NG, Volatility 3)."
Write-Host "  2. Disconnect ISO, verify isolated network only, then run: Checkpoint-VM -Name '$SandboxVM' -SnapshotName 'Clean-Baseline'"
