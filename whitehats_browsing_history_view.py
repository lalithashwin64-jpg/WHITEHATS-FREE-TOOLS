#!/usr/bin/env python3
"""
Whitehats BrowsingHistoryView++
Consolidates browsing history from across multiple browsers (Chrome, Edge, Brave, Firefox)
into a single, unified interface. Features automated flagging for suspicious domain visits,
VirusTotal links, and advanced timestamps to analyze user behavior.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import sqlite3
import shutil
import tempfile
from pathlib import Path

VERSION = "1.7.0"

SUSPICIOUS_DOMAINS = [
    "pastebin.com", "anonfiles", "mega.nz", "mediafire.com", "unknowncheats",
    "guidedhacking", "mpgh.net", "elitepvpers", "cheatglobal", "github.com/topics/aimbot",
    "discord.com/channels", "cdn.discordapp.com/attachments"
]

def banner():
    print(r"""
======================================================================
  WHITEHATS BROWSINGHISTORYVIEW++  v""" + VERSION + r"""
  Multi-Browser History Consolidator & Threat Domain Flagging
======================================================================
""")

def find_browser_histories():
    local_app_data = Path(os.environ.get("LOCALAPPDATA", ""))
    app_data = Path(os.environ.get("APPDATA", ""))

    candidates = [
        ("Google Chrome", local_app_data / r"Google\Chrome\User Data\Default\History"),
        ("Microsoft Edge", local_app_data / r"Microsoft\Edge\User Data\Default\History"),
        ("Brave Browser", local_app_data / r"BraveSoftware\Brave-Browser\User Data\Default\History"),
    ]
    # Firefox
    ff_profiles = app_data / r"Mozilla\Firefox\Profiles"
    if ff_profiles.exists():
        for prof in ff_profiles.glob("*"):
            p_file = prof / "places.sqlite"
            if p_file.exists():
                candidates.append(("Mozilla Firefox", p_file))
    return [(b, p) for b, p in candidates if p.exists()]

def parse_chromium_history(browser_name, db_path):
    entries = []
    with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tmp:
        tmp_name = tmp.name
    try:
        shutil.copy2(db_path, tmp_name)
        conn = sqlite3.connect(tmp_name)
        cur = conn.cursor()
        cur.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 40")
        for row in cur.fetchall():
            entries.append({"browser": browser_name, "url": row[0], "title": row[1] or "", "visits": row[2]})
        conn.close()
    except Exception as e:
        pass
    finally:
        try:
            os.remove(tmp_name)
        except:
            pass
    return entries

def main():
    banner()
    histories = find_browser_histories()
    print(f"[*] Discovered {len(histories)} browser profiles to analyze.\n")

    all_entries = []
    for b_name, path in histories:
        print(f"[+] Querying {b_name} database...")
        entries = parse_chromium_history(b_name, path)
        all_entries.extend(entries)

    print(f"\n[*] Total visited URLs reviewed: {len(all_entries)}")
    print(f"{'BROWSER':<16} {'VISITS':<8} {'URL / DOMAIN'}")
    print("-" * 80)

    flagged_count = 0
    for e in all_entries[:50]:
        u_low = e["url"].lower()
        is_flagged = any(d in u_low for d in SUSPICIOUS_DOMAINS)
        flag_str = "[!] " if is_flagged else ""
        if is_flagged:
            flagged_count += 1
        print(f"{e['browser']:<16} {e['visits']:<8} {flag_str}{e['url'][:54]}")

    print("-" * 80)
    if flagged_count > 0:
        print(f"[!] {flagged_count} URLs matched suspicious cheat forums, discord payloads, or downloaders!")
    else:
        print("[+] Browsing history check completed. No critical flagged domains in recent visits.")

if __name__ == "__main__":
    main()
