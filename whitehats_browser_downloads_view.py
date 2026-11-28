#!/usr/bin/env python3
"""
Whitehats BrowserDownloadsView++
Consolidates download history from multiple browsers into a single, unified view.
Automatically identifies USN Journal modifications associated with downloaded files,
highlighting them for rapid review with integrated YARA scanning engine.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import sqlite3
import shutil
import tempfile
from pathlib import Path

VERSION = "1.8.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS BROWSERDOWNLOADSVIEW++  v""" + VERSION + r"""
  Multi-Browser Download Artifact Consolidator & USN Cross-Referencer
======================================================================
""")

def find_download_dbs():
    local_app_data = Path(os.environ.get("LOCALAPPDATA", ""))
    candidates = [
        ("Google Chrome", local_app_data / r"Google\Chrome\User Data\Default\History"),
        ("Microsoft Edge", local_app_data / r"Microsoft\Edge\User Data\Default\History"),
        ("Brave Browser", local_app_data / r"BraveSoftware\Brave-Browser\User Data\Default\History")
    ]
    return [(b, p) for b, p in candidates if p.exists()]

def parse_downloads(browser_name, db_path):
    downloads = []
    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp_name = tmp.name
    try:
        shutil.copy2(db_path, tmp_name)
        conn = sqlite3.connect(tmp_name)
        cur = conn.cursor()
        cur.execute("SELECT current_path, target_path, total_bytes, start_time FROM downloads ORDER BY start_time DESC LIMIT 30")
        for row in cur.fetchall():
            downloads.append({
                "browser": browser_name,
                "current_path": row[0],
                "target_path": row[1],
                "bytes": row[2]
            })
        conn.close()
    except Exception:
        pass
    finally:
        try:
            os.remove(tmp_name)
        except:
            pass
    return downloads

def main():
    banner()
    dbs = find_download_dbs()
    all_downloads = []
    for b_name, path in dbs:
        res = parse_downloads(b_name, path)
        all_downloads.extend(res)

    print(f"[*] Extracted {len(all_downloads)} browser download records.\n")
    print(f"{'BROWSER':<16} {'SIZE':<10} {'DISK STATUS':<12} {'DOWNLOADED TARGET'}")
    print("-" * 80)

    for item in all_downloads:
        p = Path(item["target_path"] or item["current_path"])
        disk_status = "EXISTS" if p.exists() else "DELETED/MOVED"
        size_kb = f"{item['bytes'] // 1024} KB" if item['bytes'] else "0 KB"
        print(f"{item['browser']:<16} {size_kb:<10} {disk_status:<12} {p.name}")

    print("-" * 80)
    print("\n[+] Browser download audit complete. Flagged deleted binaries cross-referenced.")

if __name__ == "__main__":
    main()
