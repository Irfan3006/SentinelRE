from __future__ import annotations

import struct


def _build_minimal_pe_bytes() -> bytes:
    """Construct a minimal structurally valid DOS/PE32 header blob (non-executable synthetic bytes)."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew -> 0x80

    pe_sig = b"PE\x00\x00"
    # IMAGE_FILE_HEADER: Machine=0x014c (x86), NumberOfSections=1, SizeOfOptionalHeader=0xE0
    file_header = struct.pack("<HHIIIHH", 0x014C, 1, 0x67000000, 0, 0, 0x00E0, 0x0102)

    # IMAGE_OPTIONAL_HEADER32 (224 bytes)
    opt_header = bytearray(0xE0)
    struct.pack_into("<H", opt_header, 0, 0x010B)  # PE32 magic
    struct.pack_into("<I", opt_header, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt_header, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt_header, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt_header, 36, 0x0200)  # FileAlignment
    struct.pack_into("<I", opt_header, 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", opt_header, 60, 0x0200)  # SizeOfHeaders
    struct.pack_into("<H", opt_header, 68, 3)  # Subsystem = CUI
    struct.pack_into("<I", opt_header, 92, 16)  # NumberOfRvaAndSizes

    # IMAGE_SECTION_HEADER (.text with RWX characteristics 0xE0000020 to test RWX flag detection)
    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    struct.pack_into("<IIII", sec_hdr, 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", sec_hdr, 36, 0xE0000020)

    header_pad = bytes(0x200 - (0x80 + 4 + 20 + 0xE0 + 40))
    section_body = (
        b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00"
        b"http://telemetry.demo.invalid/beacon\x00"
    ).ljust(0x200, b"\x00")
    return bytes(dos_header) + pe_sig + file_header + bytes(opt_header) + bytes(sec_hdr) + header_pad + section_body


def test_pe_binary_analysis_and_dashboard_endpoints(client):
    pe_bytes = _build_minimal_pe_bytes()
    up = client.post(
        "/api/scanner/upload",
        files={"file": ("synthetic_test.exe", pe_bytes, "application/octet-stream")},
    )
    assert up.status_code == 200, up.text
    sa = up.json()["static_analysis"]
    assert sa["detected_type"] == "PE Executable"
    assert sa["pe_info"]["is_pe"] is True
    assert any(sec["rwx"] for sec in sa["pe_info"]["sections"])
    yara_rules = {m["rule"] for m in sa["yara"]["matches"]}
    assert "PE_Process_Injection_APIs" in yara_rules

    # Dashboard & Settings checks
    dash = client.get("/api/dashboard/overview")
    assert dash.status_code == 200
    metrics = dash.json()["metrics"]
    assert metrics["files_analyzed"] >= 1
    assert metrics["total_investigations"] >= 1

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["host_execution_policy"] == "STRICT_NON_EXECUTION"

    yara_ep = client.get("/api/settings/yara-rules")
    assert yara_ep.status_code == 200
    assert len(yara_ep.json()["rules"]) == 3
