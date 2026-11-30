rule PE_Process_Injection_APIs
{
    meta:
        description = "Detects classic Windows process injection API combination inside PE or source"
        severity = "critical"
        category = "injection"
    strings:
        $va = "VirtualAllocEx" ascii wide
        $wpm = "WriteProcessMemory" ascii wide
        $crt = "CreateRemoteThread" ascii wide
        $nt = "NtUnmapViewOfSection" ascii wide
    condition:
        ($va and $wpm and $crt) or ($va and $nt)
}

rule PE_Anti_Analysis_Indicators
{
    meta:
        description = "Detects anti-debugging or sandbox-evasion API/string artifacts"
        severity = "medium"
        category = "evasion"
    strings:
        $dbg1 = "IsDebuggerPresent" ascii wide
        $dbg2 = "CheckRemoteDebuggerPresent" ascii wide
        $vm1 = "VBoxService" ascii wide nocase
        $vm2 = "VMwareUser" ascii wide nocase
    condition:
        2 of them
}
