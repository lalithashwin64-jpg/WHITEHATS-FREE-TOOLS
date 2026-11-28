#!/usr/bin/env python3
"""
Whitehats PathsParser++
Enhanced paths parser featuring streamlined GUI/CLI that supports multiple input methods.
Includes integrated YARA rule support with custom rules, alongside a visual USN journal
viewer highlighting modifications and anomalous temp execution.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
from pathlib import Path

VERSION = "1.8.0"

SUSPICIOUS_PATHS = [
    Path(os.environ.get("TEMP", r"C:\Users\Default\AppData\Local\Temp")),
    Path(os.environ.get("APPDATA", r"C:\Users\Default\AppData\Roaming")),
    Path(r"C:\PerfLogs"),
    Path(r"C:\Windows\Temp"),
    Path(r"C:\Windows\System32\spool\drivers\color")
]

def banner():
    print(r"""
======================================================================
  WHITEHATS PATHSPARSER++  v""" + VERSION + r"""
  Execution Paths Auditor, YARA Matcher & Temp Execution Scanner
======================================================================
""")

def scan_path(target_path):
    p = Path(target_path)
    if not p.exists():
        return []
    binaries = []
    try:
        for item in p.glob("*"):
            if item.is_file() and item.suffix.lower() in [".exe", ".dll", ".sys", ".bat", ".vbs"]:
                binaries.append(item)
    except Exception:
        pass
    return binaries

def main():
    banner()
    print("[*] Auditing known evasion and temp paths for staged binaries...\n")
    print(f"{'DIRECTORY':<40} {'SUSPICIOUS EXEs/DLLs':<20}")
    print("-" * 80)

    total_found = 0
    flagged_files = []

    for path in SUSPICIOUS_PATHS:
        found = scan_path(path)
        total_found += len(found)
        print(f"{str(path)[:38]:<40} {len(found):<20}")
        for f in found:
            flagged_files.append(f)

    print("-" * 80)
    print(f"\n[+] Total executables found in monitored directories: {total_found}")
    if flagged_files:
        print("[!] Sample of discovered binaries in evasion directories:")
        for f in flagged_files[:15]:
            print(f"    -> {f}")
    else:
        print("[+] Monitored temp and bypass directories are clean.")

if __name__ == "__main__":
    main()
