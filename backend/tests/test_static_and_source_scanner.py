from __future__ import annotations

import io
import zipfile


def test_source_upload_and_yara_detection(client):
    py_sample = (
        "import base64\n"
        "URL = 'http://stage.demo.invalid/dl'\n"
        "IP = '198.51.100.50'\n"
        "code = base64.b64decode('aGVsbG8=')\n"
        "exec(code)\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/scanner/upload",
        files={"file": ("suspicious_loader.py", py_sample, "text/x-python")},
        data={"investigation_title": "Static Source Audit Test"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["audited_files_count"] == 1
    rule_ids = {f["rule_id"] for f in body["source_findings"]}
    assert "PY_DYNAMIC_EXEC" in rule_ids
    assert "HARDCODED_URL" in rule_ids
    assert "HARDCODED_IP" in rule_ids
    yara_names = {m["rule"] for m in body["static_analysis"]["yara"]["matches"]}
    assert "Suspicious_Encoded_Script_Loader" in yara_names


def test_zip_slip_rejected_and_safe_zip_accepted(client):
    # Unsafe ZIP with path traversal
    bad_buf = io.BytesIO()
    with zipfile.ZipFile(bad_buf, "w") as zf:
        zf.writestr("../../evil.py", "print('traversal')")
    bad_resp = client.post(
        "/api/scanner/upload",
        files={"file": ("traversal.zip", bad_buf.getvalue(), "application/zip")},
    )
    assert bad_resp.status_code == 400
    assert "traversal" in bad_resp.json()["detail"].lower()

    # Valid multi-language ZIP
    good_buf = io.BytesIO()
    with zipfile.ZipFile(good_buf, "w") as zf:
        zf.writestr("app/script.ps1", "powershell -EncodedCommand SQBuAHYAbwBrAGUA\n")
        zf.writestr("app/index.php", "<?php eval($_POST['x']); ?>\n")
    good_resp = client.post(
        "/api/scanner/upload",
        files={"file": ("bundle.zip", good_buf.getvalue(), "application/zip")},
    )
    assert good_resp.status_code == 200
    data = good_resp.json()
    assert data["audited_files_count"] == 2
    assert data["source_findings_count"] >= 2


def test_pdf_document_static_inspection(client):
    import pymupdf

    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "SentinelRE PDF Test")
    pdf_bytes = doc.tobytes()
    doc.close()

    # Append benign marker string inside comment/stream test bytes
    test_pdf = pdf_bytes + b"\n% /OpenAction /JavaScript test indicator"
    resp = client.post(
        "/api/scanner/upload",
        files={"file": ("invoice_test.pdf", test_pdf, "application/pdf")},
    )
    assert resp.status_code == 200
    sa = resp.json()["static_analysis"]
    assert sa["doc_info"]["is_document"] is True
    assert sa["doc_info"]["doc_type"] == "PDF"
    markers = {i["marker"] for i in sa["doc_info"]["indicators"]}
    assert "/JavaScript" in markers
    assert "/OpenAction" in markers
