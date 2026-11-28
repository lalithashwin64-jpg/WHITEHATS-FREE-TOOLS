#!/usr/bin/env python3
"""
Whitehats PowerShellParser++
Replacement for Hayabusa offering comprehensive scraping of all PowerShell history artifacts.
Features advanced filters and flags designed to streamline the discovery of PowerShell-related
bypasses, script block execution, and cleaner commands.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import re
import subprocess
from pathlib import Path

VERSION = "2.0.0"

SUSPICIOUS_PS_PATTERNS = [
    r"bypass", r"hidden", r"downloadstring", r"downloadfile", r"iex",
    r"invoke-expression", r"frombase64string", r"reflection", r"virtualalloc",
    r"set-executionpolicy", r"cleareventlog", r"clear-eventlog", r"wevtutil\s+cl",
    r"fsutil\s+usn\s+deletejournal", r"del\s+.*\.pf", r"remove-item"
]

def banner():
    print(r"""
======================================================================
  WHITEHATS POWERSHELLPARSER++  v""" + VERSION + r"""
  PowerShell History & ScriptBlock Artifact Scraper with Bypass Checks
======================================================================
""")

def get_psreadline_history():
    history_file = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if not history_file.exists():
        print("[-] ConsoleHost_history.txt not found at default path.")
        return []
    print(f"[+] Found PSReadLine history: {history_file}")
    try:
        lines = history_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines
    except Exception as e:
        print(f"[-] Error reading history file: {e}")
        return []

def query_event_log_4104():
    print("[*] Checking Event ID 4104 (ScriptBlock Logging) in Microsoft-Windows-PowerShell/Operational...")
    try:
        cmd = 'wevtutil qe "Microsoft-Windows-PowerShell/Operational" "/q:*[System[(EventID=4104)]]" /c:15 /f:text'
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=8)
        return p.stdout
    except Exception as e:
        return ""

def main():
    banner()
    lines = get_psreadline_history()
    print(f"[*] Analyzing {len(lines)} executed PowerShell history commands...\n")

    flagged = []
    compiled = [re.compile(pat, re.IGNORECASE) for pat in SUSPICIOUS_PS_PATTERNS]

    for idx, line in enumerate(lines, 1):
        for pat in compiled:
            if pat.search(line):
                flagged.append((idx, line.strip()))
                break

    if flagged:
        print(f"[!] FLAGGED {len(flagged)} SUSPICIOUS OR BYPASS POWERSHELL COMMANDS:")
        print("-" * 80)
        for num, cmd in flagged:
            print(f"  Line {num:4d}: {cmd[:95]}")
        print("-" * 80)
    else:
        print("[+] No known evasion or execution policy bypass commands in history.")

    evt_out = query_event_log_4104()
    if evt_out and "ScriptBlock" in evt_out:
        print("\n[+] ScriptBlock logging is enabled and active in Windows Event Logs.")
    else:
        print("\n[i] No recent ScriptBlock logging events detected.")

if __name__ == "__main__":
    main()
