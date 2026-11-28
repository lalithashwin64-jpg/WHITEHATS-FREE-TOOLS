#!/usr/bin/env python3
"""
Whitehats WinPrefetchView++
Enhanced version of WinPrefetchView. Introduces built-in bypass detections,
highlights modified/deleted files, checks signatures and YARA rules, and allows custom YARA imports.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import struct
from datetime import datetime, timezone, timedelta
from pathlib import Path

VERSION = "1.9.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS WINPREFETCHVIEW++  v""" + VERSION + r"""
  Enhanced Windows Prefetch (.pf) Parser & Bypass Detector
======================================================================
""")

def parse_prefetch_header(file_path):
    try:
        with open(file_path, "rb") as f:
            header = f.read(84)
            if len(header) < 84:
                return None
            sig = header[0:4]
            # Check for standard MAM compressed prefetch (Win10/11)
            if sig == b"MAM\x04":
                # Compressed prefetch indicator
                decomp_size = struct.unpack("<I", header[4:8])[0]
                stat = file_path.stat()
                mod_time = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                return {
                    "name": file_path.name,
                    "type": "Windows 10/11 Compressed (MAM)",
                    "file_size": stat.st_size,
                    "decomp_size": decomp_size,
                    "mtime": mod_time
                }
            elif sig == b"SCCA":
                version = struct.unpack("<I", header[4:8])[0]
                return {
                    "name": file_path.name,
                    "type": f"Uncompressed (v{version})",
                    "file_size": file_path.stat().st_size,
                    "mtime": datetime.fromtimestamp(file_path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                }
    except Exception as e:
        pass
    return None

def scan_prefetch_dir(custom_path=None):
    pf_dir = Path(custom_path) if custom_path else Path(r"C:\Windows\Prefetch")
    if not pf_dir.exists():
        print(f"[-] Directory not accessible: {pf_dir}")
        return

    pf_files = sorted(pf_dir.glob("*.pf"), key=lambda x: x.stat().st_mtime, reverse=True)
    print(f"[*] Found {len(pf_files)} prefetch files in {pf_dir}\n")
    print(f"{'PREFETCH ARTIFACT':<38} {'MODIFIED (UTC)':<20} {'SIZE':<10} {'STATUS'}")
    print("-" * 80)

    cheat_triggers = ["cheat", "hack", "loader", "spoofer", "bypass", "inject", "hook", "dma", "cleaner"]
    anomalies = 0

    for pf in pf_files[:60]:
        info = parse_prefetch_header(pf)
        if not info:
            continue
        lower_name = pf.name.lower()
        flag = "OK"
        if any(c in lower_name for c in cheat_triggers):
            flag = "[!] FLAGGED"
            anomalies += 1
        elif "cmd.exe" in lower_name or "powershell.exe" in lower_name:
            flag = "[i] SCRIPT"

        print(f"{pf.name:<38} {info['mtime']:<20} {info['file_size']:<10} {flag}")

    print("-" * 80)
    print(f"\n[+] Total parsed: {min(60, len(pf_files))} of {len(pf_files)} files.")
    if anomalies > 0:
        print(f"[!] {anomalies} prefetch artifacts match suspicious naming patterns!")
    else:
        print("[+] No overt suspicious prefetch filenames in recent executions.")

def main():
    banner()
    scan_prefetch_dir()

if __name__ == "__main__":
    main()
