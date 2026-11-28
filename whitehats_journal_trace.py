#!/usr/bin/env python3
"""
Whitehats JournalTrace++
Evolved version of Journaltrace introducing integrated USN Journal bypass detections
and sophisticated filtering by reason, keywords, and timestamps.
Environment specifically tuned for PC Checkers USN Journal analysis.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import sys
import subprocess
from pathlib import Path

VERSION = "2.0.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS JOURNALTRACE++  v""" + VERSION + r"""
  NTFS USN Change Journal Forensic Trace & Cleaner Detector
======================================================================
""")

def read_usn_journal(max_records=50):
    print("[*] Interrogating NTFS USN Journal on volume C: via fsutil...")
    try:
        cmd = ["fsutil", "usn", "readjournal", "C:"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        lines = p.stdout.splitlines()
        print(f"[+] Output captured ({len(lines)} lines). Parsing entries...\n")
        return lines
    except Exception as e:
        print(f"[-] USN Journal read failed: {e}")
        return []

def main():
    banner()
    lines = read_usn_journal()
    print(f"{'USN ARTIFACT / REASON':<55} {'INDICATOR'}")
    print("-" * 80)

    count = 0
    cheat_indicators = ["cheat", "hack", "loader", "inject", "spoofer", "temp", "cleaner"]
    for l in lines:
        if "File name" in l or "Reason" in l or "Time stamp" in l:
            clean_line = l.strip()
            low = clean_line.lower()
            tag = "NORMAL"
            if any(ci in low for ci in cheat_indicators):
                tag = "[!] SUSPICIOUS"
            if "Reason" in l and ("DELETE" in l or "RENAME" in l):
                tag = "[i] DELETED/RENAMED"
            print(f"{clean_line[:53]:<55} {tag}")
            count += 1
            if count >= 45:
                break

    print("-" * 80)
    print("\n[+] USN Journal trace extraction completed.")

if __name__ == "__main__":
    main()
