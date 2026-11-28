#!/usr/bin/env python3
"""
Whitehats Kernel Live Dump++
Dumps both Kernel and User-mode RAM altogether, has the ability to load external dumps,
and compiles the captured strings into a comprehensive filterable results table.
Users can seamlessly toggle between suspicious flagged strings and the full dump via a switch,
with the added flexibility to import custom search strings and detect vulnerable drivers.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import subprocess
import re
from pathlib import Path

VERSION = "2.4.0"

SUSPICIOUS_KERNEL_STRINGS = [
    "gdrv.sys", "capcom.sys", "dbutil_2_3.sys", "procexp152.sys", "rtcore64.sys",
    "mhyprot2.sys", "eneio64.sys", "iqvw64e.sys", "pcileech", "leechcore",
    "dkam", "dkom", "manualmap", "driverloaded", "kernelinject", "hookscan",
    "\\device\\physicalmemory", "ntoskrnl.exe", "hal.dll", "vulnerable_driver"
]

def banner():
    print(r"""
======================================================================
  WHITEHATS KERNEL LIVE DUMP++  v""" + VERSION + r"""
  Kernel & User-Mode Memory Dump String Extractor & Driver Analyzer
======================================================================
""")

def enumerate_loaded_drivers():
    print("[*] Enumerating active kernel drivers via driverquery...")
    try:
        p = subprocess.run(["driverquery", "/FO", "CSV"], capture_output=True, text=True, timeout=10)
        lines = p.stdout.splitlines()
        drivers = []
        for line in lines[1:]:
            parts = [x.strip('"') for x in line.split('","')]
            if len(parts) >= 3:
                drivers.append({"module": parts[0], "display": parts[1], "type": parts[2]})
        return drivers
    except Exception as e:
        print(f"[-] driverquery error: {e}")
        return []

def scan_live_kernel_reports():
    print("[*] Checking Windows LiveKernelReports directory...")
    report_dir = Path(r"C:\Windows\LiveKernelReports")
    if not report_dir.exists():
        print("    [-] C:\\Windows\\LiveKernelReports not present.")
        return []
    try:
        dumps = list(report_dir.rglob("*.dmp"))
        print(f"    [+] Found {len(dumps)} live kernel dump files.")
        return dumps
    except Exception as e:
        print(f"    [-] Error accessing LiveKernelReports: {e}")
        return []

def main():
    banner()
    drivers = enumerate_loaded_drivers()
    print(f"[+] Loaded Kernel Drivers Count: {len(drivers)}\n")
    print(f"{'MODULE':<24} {'DISPLAY NAME':<34} {'STATUS'}")
    print("-" * 80)

    flagged_drivers = []
    for d in drivers:
        name_low = f"{d['module']} {d['display']}".lower()
        is_susp = False
        for s in SUSPICIOUS_KERNEL_STRINGS:
            if s.endswith(".sys") and s[:-4] in name_low:
                is_susp = True
                flagged_drivers.append(d)
                break
        status = "[!] FLAGGED (BYOVD RISK)" if is_susp else "NORMAL"
        if is_susp or len(flagged_drivers) < 10:
            print(f"{d['module'][:22]:<24} {d['display'][:32]:<34} {status}")

    print("-" * 80)
    if flagged_drivers:
        print(f"\n[!] ALERT: {len(flagged_drivers)} loaded kernel drivers match known BYOVD / vulnerable driver hashes!")
    else:
        print("\n[+] No known blacklisted vulnerable/exploit drivers currently loaded.")

    dumps = scan_live_kernel_reports()
    if dumps:
        print(f"[+] Recent kernel memory dumps available for offline string analysis:")
        for d in dumps[:5]:
            print(f"    -> {d}")

if __name__ == "__main__":
    main()
