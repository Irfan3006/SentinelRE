# SentinelRE — Hyper-V Malware Analysis Laboratory Guide

## 1. Lab Topology & Isolation Model

| Component | Role | Network Attachment | Host Interaction |
|---|---|---|---|
| **Host Machine** | Runs SentinelRE FastAPI + React UI, stores SQLite/PostgreSQL & non-executable `.quarantine` files | Host LAN / Internet (for public DNS/RDAP/OSINT only) | Never executes malware samples |
| **SentinelRE-Isolated (vSwitch)** | Dedicated Hyper-V `Private` Virtual Switch | Isolated VM-to-VM segment only (no host NIC bridge, no internet) | Zero unrestricted host traffic |
| **AnalysisVM** | Static reverse engineering workstation (Ghidra, x64dbg, Detect It Easy, PE-bear, FLOSS) | `SentinelRE-Isolated` (or offline) | Controlled read-only artifact inspection |
| **SandboxVM** | Dynamic malware execution VM (Sysmon, Wireshark, FakeNet-NG, Volatility 3) | `SentinelRE-Isolated` + FakeNet-NG simulated DNS/HTTP | Restored to `Clean-Baseline` snapshot after every run |

---

## 2. Step-by-Step Hyper-V Provisioning (Administrator PowerShell)

### Step 1: Enable Hyper-V (Windows 10/11 Pro or Enterprise)
```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```
Reboot the workstation after enabling Hyper-V.

### Step 2: Create the Isolated Virtual Switch
```powershell
.\hyperv\01-Setup-Isolated-VSwitch.ps1 -SwitchName "SentinelRE-Isolated" -SwitchType Private
```

### Step 3: Provision AnalysisVM and SandboxVM
```powershell
.\hyperv\02-Provision-Analysis-And-Sandbox-VMs.ps1 -IsoPath "C:\ISOs\Win11_Eval.iso"
```

### Step 4: Install Recommended Analysis Tooling Inside Guest VMs
- **AnalysisVM (Static RE)**:
  - **Ghidra** (NSA SRE framework)
  - **x64dbg** (Windows user-mode debugger)
  - **Detect It Easy (DIE)** (packer/compiler identification)
  - **PE-bear** (PE header & import editor)
  - **FLOSS** (FLARE Obfuscated String Solver)
- **SandboxVM (Dynamic Monitoring)**:
  - **Sysmon** (SwiftOnSecurity / Olaf Hartong modular config logging process creation, network connections, registry Run keys)
  - **FakeNet-NG** (FLARE network simulator capturing C2 HTTP/DNS beacons safely offline)
  - **Wireshark** (PCAP capture on isolated adapter)
  - **Volatility 3** (memory dump forensics)

### Step 5: Take Clean Baseline Snapshot
Inside Host PowerShell once SandboxVM tools are configured and ISO/shared folders are disconnected:
```powershell
Stop-VM -Name "SentinelRE-SandboxVM"
Checkpoint-VM -Name "SentinelRE-SandboxVM" -SnapshotName "Clean-Baseline"
```

---

## 3. Controlled Job Workflow

1. From SentinelRE **File Analyzer** or **Hyper-V Lab**, click **Queue Hyper-V Sandbox**.
2. SentinelRE writes a manifest JSON (`backend/data/sandbox_exchange/sandbox_job_<id>.json`) referencing the quarantined SHA-256 file.
3. On the Host, execute:
   ```powershell
   .\hyperv\03-Invoke-Sandbox-AnalysisJob.ps1 -JobManifest "backend\data\sandbox_exchange\sandbox_job_1.json"
   ```
   (Use `-DryRun` when testing workflow scripts without live Hyper-V VMs.)
4. The script restores `Clean-Baseline`, boots `SandboxVM`, stages the sample to `C:\SandboxIntake\sample.bin`, observes FakeNet-NG/Sysmon telemetry, powers off, and rolls back `Clean-Baseline`.
5. Submit collected behavioral JSON via **Hyper-V Lab -> Ingest Sandbox VM Telemetry** (or `POST /api/hyperv/jobs/{id}/telemetry`) to populate investigation IOCs, findings, VTGraph edges, and PDF reports.
6. Emergency immediate revert:
   ```powershell
   .\hyperv\04-Reset-Sandbox-Snapshot.ps1
   ```
