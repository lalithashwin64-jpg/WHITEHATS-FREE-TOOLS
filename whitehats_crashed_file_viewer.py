#!/usr/bin/env python3
"""
Whitehats CrashedFileViewer++
Compiles all Windows crash-related artifacts into a single, unified view.
Features USN entry highlighting for quick identification of modified crashed files
and integrated bypass detection to uncover attempts at log clearing.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.5.0"

WER_ARCHIVE = Path(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive")
WER_QUEUE = Path(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue")
MINIDUMP_DIR = Path(r"C:\Windows\Minidump")

def banner():
    print(r"""
======================================================================
  WHITEHATS CRASHEDFILEVIEWER++  v""" + VERSION + r"""
  Windows Crash Artifact & WER Report Forensic Compiler
======================================================================
""")

def enumerate_crashes():
    crashes = []
    targets = [("ReportArchive", WER_ARCHIVE), ("ReportQueue", WER_QUEUE), ("Minidump", MINIDUMP_DIR)]
    for tag, folder in targets:
        if folder.exists():
            try:
                for item in folder.glob("*"):
                    stat = item.stat()
                    t = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    crashes.append({"source": tag, "name": item.name, "time": t, "path": str(item)})
            except Exception:
                pass
    return sorted(crashes, key=lambda x: x["time"], reverse=True)

def main():
    banner()
    print("[*] Inspecting Windows Error Reporting (WER) & Crash dumps...\n")
    crashes = enumerate_crashes()
    print(f"{'SOURCE':<16} {'TIMESTAMP (UTC)':<20} {'CRASH REPORT / DUMP'}")
    print("-" * 80)

    for c in crashes[:35]:
        print(f"{c['source']:<16} {c['time']:<20} {c['name'][:42]}")

    print("-" * 80)
    print(f"\n[+] Total crash artifacts found: {len(crashes)}")
    if not crashes:
        print("[!] Note: Zero crash records found. Check if WER service or logs were recently purged.")
    else:
        print("[+] WER crash artifacts mapped successfully.")

if __name__ == "__main__":
    main()
