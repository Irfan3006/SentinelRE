rule Suspicious_Document_Action_Markers
{
    meta:
        description = "Detects PDF auto-execution actions or Office VBA shell invocations"
        severity = "high"
        category = "document_threat"
    strings:
        $pdf_js = "/JavaScript" ascii
        $pdf_oa = "/OpenAction" ascii
        $pdf_launch = "/Launch" ascii
        $vba_auto = "AutoOpen" ascii nocase
        $vba_doc = "Document_Open" ascii nocase
        $wscript = "WScript.Shell" ascii nocase
    condition:
        ($pdf_oa and ($pdf_js or $pdf_launch)) or (($vba_auto or $vba_doc) and $wscript)
}
