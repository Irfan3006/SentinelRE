rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "Detects suspicious PowerShell download cradle or encoded execution flags"
        severity = "high"
        category = "execution"
    strings:
        $ps1 = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "FromBase64String" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $iex = "Invoke-Expression" nocase
        $hidden = "-WindowStyle Hidden" nocase
    condition:
        ($ps1 and ($enc1 or $dl1 or $dl2 or $hidden)) or ($iex and ($enc2 or $dl1 or $dl2))
}

rule Suspicious_Encoded_Script_Loader
{
    meta:
        description = "Detects dynamic script evaluation combined with base64 or hex decoding"
        severity = "high"
        category = "obfuscation"
    strings:
        $b64_py = "b64decode" nocase
        $exec_py = "exec(" nocase
        $eval_js = "eval(" nocase
        $atob = "atob(" nocase
        $php_b64 = "base64_decode(" nocase
        $gz = "gzinflate(" nocase
    condition:
        ($b64_py and $exec_py) or ($eval_js and $atob) or ($php_b64 and $gz)
}

rule Persistence_Indicator_Strings
{
    meta:
        description = "Detects common OS persistence commands or autorun registry keys"
        severity = "medium"
        category = "persistence"
    strings:
        $reg_run = "CurrentVersion\\Run" nocase
        $schtasks = "schtasks /create" nocase
        $cron = "/etc/cron" nocase
        $startup = "\\Start Menu\\Programs\\Startup" nocase
    condition:
        any of them
}
