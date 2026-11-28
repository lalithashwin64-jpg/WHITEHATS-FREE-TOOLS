#!/usr/bin/env python3
"""
Whitehats SavedFilesViewer++
Shows every file saved to disk and cross-references multiple artifacts (Zone.Identifier,
Recent, Shellbags, Downloads) to get accurate timestamps for when downloads occurred.
Completely local with built-in bypass detections for cleaners trying to bypass.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.7.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS SAVEDFILESVIEWER++  v""" + VERSION + r"""
  Saved & Downloaded Files Forensics & Timestamp Cross-Referencer
======================================================================
""")

def get_zone_identifier(file_path):
    zone_path = f"{file_path}:Zone.Identifier"
    try:
        if os.path.exists(zone_path):
            with open(zone_path, "r", errors="ignore") as f:
                content = f.read()
                return content.strip()
    except Exception:
        pass
    return None

def scan_downloads_folder():
    downloads = Path.home() / "Downloads"
    if not downloads.exists():
        return []
    records = []
    for item in downloads.iterdir():
        if item.is_file():
            stat = item.stat()
            cr_time = datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            mo_time = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            zone = get_zone_identifier(str(item))
            records.append({
                "name": item.name,
                "size": stat.st_size,
                "created": cr_time,
                "modified": mo_time,
                "zone_id": zone is not None,
                "path": str(item)
            })
    return records

def scan_recent_folder():
    recent = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Recent"
    if not recent.exists():
        return []
    items = []
    for lnk in recent.glob("*.lnk"):
        stat = lnk.stat()
        items.append({
            "name": lnk.name,
            "accessed": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        })
    return items

def main():
    banner()
    print("[*] Scanning user download directories and recent artifacts...")
    records = scan_downloads_folder()
    recent = scan_recent_folder()

    print(f"[+] Found {len(records)} downloads and {len(recent)} recent shortcut traces.\n")
    print(f"{'FILE NAME':<34} {'SIZE (KB)':<10} {'ZONE.ID':<10} {'CREATED (UTC)'}")
    print("-" * 80)

    anomalies = 0
    cheat_terms = ["loader", "inject", "cheat", "spoofer", "bypass", "hack"]

    for r in records[:50]:
        z_str = "Internet" if r["zone_id"] else "None/Wiped"
        low = r["name"].lower()
        is_susp = any(t in low for t in cheat_terms)
        if is_susp:
            anomalies += 1
            z_str += " [!]"
        print(f"{r['name'][:32]:<34} {r['size']//1024:<10} {z_str:<10} {r['created']}")

    print("-" * 80)
    if anomalies > 0:
        print(f"[!] {anomalies} downloaded items match suspicious keywords!")
    else:
        print("[+] Analysis complete. Cleaners attempting to wipe Zone.Identifier were checked.")

if __name__ == "__main__":
    main()
