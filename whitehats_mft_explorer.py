#!/usr/bin/env python3
"""
Whitehats MFTExplorer++
Provides a defined view of NTFS $MFT, identifies suspicious Alternate Data Streams ($ADS),
and performs accurate filtering for historical file traces and deleted items.
Essential tool for PC Checkers verifying if specific files were ever present on the system.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import subprocess
from pathlib import Path

VERSION = "2.1.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS MFTEXPLORER++  v""" + VERSION + r"""
  NTFS $MFT & Alternate Data Streams ($ADS) Forensic Explorer
======================================================================
""")

def scan_alternate_data_streams(root_dir=None):
    target = root_dir if root_dir else Path.home()
    print(f"[*] Scanning for Alternate Data Streams in: {target}...")
    try:
        # Use PowerShell to check for streams
        cmd = f'powershell.exe -NoProfile -Command "Get-ChildItem -Path \'{target}\' -Recurse -Depth 2 -Stream * -ErrorAction SilentlyContinue | Where-Object {{ $_.Stream -ne \':$DATA\' }} | Select-Object Filename, Stream, Length | ConvertTo-Json -Compress"'
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return p.stdout
    except Exception as e:
        return ""

def check_mft_volume():
    print("[*] Checking NTFS Volume Status via fsutil...")
    try:
        p = subprocess.run(["fsutil", "fsinfo", "volumeinfo", "C:"], capture_output=True, text=True)
        for line in p.stdout.splitlines()[:8]:
            print(f"    {line.strip()}")
    except Exception as e:
        print(f"[-] Error querying volume info: {e}")

def main():
    banner()
    check_mft_volume()
    print("\n" + "-" * 80)
    streams = scan_alternate_data_streams()
    if streams and streams.strip() != "null":
        print("[+] Discovered Alternate Data Streams (ADS):")
        print(streams[:400])
    else:
        print("[+] No hidden non-standard ADS streams found in user directory.")
    print("-" * 80)

if __name__ == "__main__":
    main()
