from __future__ import annotations

import hashlib
import json

from app.engines import osint_engine


def test_osint_collection_dorks_and_deduplication(client, monkeypatch):
    monkeypatch.setattr(
        osint_engine,
        "resolve_dns_records",
        lambda domain, timeout=3.0: {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": [], "SOA": []}, "errors": {}},
    )
    monkeypatch.setattr(
        osint_engine,
        "query_rdap_and_whois",
        lambda domain, timeout=6.0: {"data_status": "unavailable", "error": "Disabled in unit test"},
    )

    resp = client.post(
        "/api/osint/collect",
        json={
            "investigation_title": "OSINT Unit Test",
            "target": "example.com",
            "target_type": "domain",
            "include_crtsh": False,
            "include_github": False,
            "include_public_feeds": False,
            "include_rdap": True,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["dorks"]) >= 5
    inv_id = body["investigation_id"]

    # Second run against same case should deduplicate identically
    resp2 = client.post(
        "/api/osint/collect",
        json={
            "investigation_id": inv_id,
            "target": "example.com",
            "target_type": "domain",
            "include_crtsh": False,
            "include_github": False,
            "include_public_feeds": False,
            "include_rdap": True,
        },
    )
    assert resp2.status_code == 200
    assert resp2.json()["dedup_skipped"] >= 5


def test_dataset_chunked_ingestion_dedup_autolabel_and_verification(client):
    # Generate 2,600 JSONL records (>1 chunk of 2500) + 10 duplicates
    lines = []
    for i in range(2600):
        sha = hashlib.sha256(f"test-row-{i}".encode()).hexdigest()
        lines.append(json.dumps({
            "sha256": sha,
            "sample_name": f"emotet_sample_{i}.exe" if i % 2 == 0 else f"clean_tool_{i}.exe",
            "file_type": "exe",
            "tags": ["emotet"] if i % 2 == 0 else ["benign"],
        }))
    # Add 10 duplicates
    lines.extend(lines[:10])
    payload = ("\n".join(lines)).encode("utf-8")

    imp = client.post("/api/dataset/import", files={"file": ("batch.jsonl", payload, "application/jsonl")})
    assert imp.status_code == 200, imp.text
    imp_data = imp.json()
    assert imp_data["inserted_rows"] == 2600
    assert imp_data["duplicate_rows"] == 10

    # Auto-label
    al = client.post("/api/dataset/auto-label", json={"batch_limit": 3000, "only_unlabeled": True})
    assert al.status_code == 200
    assert al.json()["processed_records"] == 2600
    assert al.json()["verdict_breakdown"]["malicious"] == 1300
    assert al.json()["verdict_breakdown"]["benign"] == 1300

    # Verify record #1 manually and confirm ground-truth separation & history
    ver = client.post(
        "/api/dataset/records/1/verify",
        json={
            "verified_verdict": "malicious",
            "verified_family": "Emotet",
            "verified_category": "trojan_loader",
            "verified_by": "analyst-alice",
            "notes": "Confirmed via static PE & IOC match",
        },
    )
    assert ver.status_code == 200
    assert ver.json()["label_status"] == "verified"

    hist = client.get("/api/dataset/records/1/history")
    assert hist.status_code == 200
    assert len(hist.json()) >= 2


def test_hyperv_job_and_13_section_pdf_report(client):
    inv = client.post("/api/investigations", json={"title": "End-to-End Report Test", "analyst_notes": "Verified safe test case"}).json()
    inv_id = inv["id"]

    # Queue Hyper-V job + submit telemetry
    job = client.post("/api/hyperv/jobs", json={"investigation_id": inv_id, "notes": "Sandbox verification"}).json()
    assert job["status"] == "ready_for_vm"

    tel = client.post(
        f"/api/hyperv/jobs/{job['id']}/telemetry",
        json={"status": "completed", "telemetry": {"contacted_domains": ["c2.demo.invalid"], "spawned_processes": ["powershell.exe -Version"]}, "notes": "Done"},
    )
    assert tel.status_code == 200
    assert tel.json()["status"] == "completed"

    # Generate PDF report & verify valid PDF bytes
    pdf_meta = client.post(f"/api/reports/{inv_id}/generate-pdf")
    assert pdf_meta.status_code == 200
    dl = client.get(pdf_meta.json()["download_url"])
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-")
    assert len(dl.content) > 2500

    # Export JSON & CSV
    assert client.get(f"/api/reports/{inv_id}/export-json").status_code == 200
    csv_resp = client.get(f"/api/reports/{inv_id}/export-csv")
    assert csv_resp.status_code == 200
    assert "c2.demo.invalid" in csv_resp.text
