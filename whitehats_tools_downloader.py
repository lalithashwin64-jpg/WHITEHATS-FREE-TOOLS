#!/usr/bin/env python3
"""
Whitehats ToolsDownloader++
The all-in-one downloader and package manager for Whitehats Free Tools Suite
and other free public forensic tools.
Part of the Whitehats Forensic & Anti-Cheat Ecosystem.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import sys
import os
import json
import argparse
import urllib.request
import subprocess
from pathlib import Path

VERSION = "2.1.0"
REPO_RAW_URL = "https://raw.githubusercontent.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS/main"

TOOLS = {
    "1": {"id": "collector", "name": "Whitehats Collector++", "file": "whitehats_collector.py", "desc": "All-in-one screenshare scanner (Prefetch, BAM, Amcache, SRUM, USN, Logs)"},
    "2": {"id": "autoruns", "name": "Whitehats Autoruns++", "file": "whitehats_autoruns.py", "desc": "Enhanced startup & persistence inspector with digital signature checks"},
    "3": {"id": "string_explorer", "name": "Whitehats StringExplorer++", "file": "whitehats_string_explorer.py", "desc": "Executable string navigation, entropy analysis, and VirusTotal checks"},
    "4": {"id": "moss", "name": "Whitehats MOSS 2.0", "file": "whitehats_moss_2.0.py", "desc": "Match Observation & Statistical System for competitive match integrity"},
    "5": {"id": "winprefetchview", "name": "Whitehats WinPrefetchView++", "file": "whitehats_winprefetchview.py", "desc": "Prefetch parser with bypass detection and custom YARA rule support"},
    "6": {"id": "usbdeview", "name": "Whitehats USBDeview++", "file": "whitehats_usbdeview.py", "desc": "USB device log compiler, DMA threats detector, and cleaned USB tracer"},
    "7": {"id": "savedfilesviewer", "name": "Whitehats SavedFilesViewer++", "file": "whitehats_savedfilesviewer.py", "desc": "Discovers every file saved to disk and cross-references artifacts"},
    "8": {"id": "srumexplorer", "name": "Whitehats SRUMExplorer++", "file": "whitehats_srum_explorer.py", "desc": "System Resource Usage Monitor parser for network usage and execution"},
    "9": {"id": "powershellparser", "name": "Whitehats PowerShellParser++", "file": "whitehats_powershell_parser.py", "desc": "PowerShell history & ScriptBlock event log scraper with bypass checks"},
    "10": {"id": "pathsparser", "name": "Whitehats PathsParser++", "file": "whitehats_paths_parser.py", "desc": "Suspicious execution paths auditor and USN Journal entry matcher"},
    "11": {"id": "mftexplorer", "name": "Whitehats MFTExplorer++", "file": "whitehats_mft_explorer.py", "desc": "$MFT and Alternate Data Streams ($ADS) analyzer for historical traces"},
    "12": {"id": "kernellivedump", "name": "Whitehats Kernel Live Dump++", "file": "whitehats_kernel_live_dump.py", "desc": "Kernel and User-mode memory dump string extractor & driver analyzer"},
    "13": {"id": "journaltrace", "name": "Whitehats JournalTrace++", "file": "whitehats_journal_trace.py", "desc": "NTFS USN Change Journal parser to uncover deleted files & timestamps"},
    "14": {"id": "crashedfileviewer", "name": "Whitehats CrashedFileViewer++", "file": "whitehats_crashed_file_viewer.py", "desc": "Windows crash & WER artifact compiler with crash log tamper detection"},
    "15": {"id": "browsinghistoryview", "name": "Whitehats BrowsingHistoryView++", "file": "whitehats_browsing_history_view.py", "desc": "Consolidates browsing history across Chrome, Edge, Brave & Firefox"},
    "16": {"id": "browserdownloadsview", "name": "Whitehats BrowserDownloadsView++", "file": "whitehats_browser_downloads_view.py", "desc": "Consolidates download history and cross-references USN modifications"},
    "17": {"id": "bamparser", "name": "Whitehats BamParser++", "file": "whitehats_bam_parser.py", "desc": "Background Activity Monitor (BAM) execution history & timestamp parser"},
    "18": {"id": "amcacheparser", "name": "Whitehats AmcacheParser++", "file": "whitehats_amcache_parser.py", "desc": "High-performance Amcache.hve parser with SHA1 hashing & VT lookup"},
    "19": {"id": "activator", "name": "Whitehats Activator++", "file": "whitehats_activator.py", "desc": "Screenshare companion: enables Sysmon, audit logging, and Undo support"}
}

def banner():
    print(r"""
======================================================================
  __      __  __  _  _  ___  ___  _  _   __  _____  ___ 
  \ \ /\ / / | ' \ | || | |_   _/ _ \ | || | / _\ |_   _/ __|
   \ V  V /  | |--|| || |   | ||  --/ | __ | \__ \  | | \__ \
    \_/\_/   |_| |_|\__/   |_| \___| |_||_| |___/  |_| |___/
          FREE FORENSIC TOOLS SUITE  -  ToolsDownloader++ v""" + VERSION + r"""
======================================================================
""")

def list_tools():
    banner()
    print("Available Whitehats Free Forensic Tools:\n")
    cur_dir = Path(__file__).resolve().parent
    for key, info in sorted(TOOLS.items(), key=lambda x: int(x[0])):
        local_path = cur_dir / info["file"]
        status = "[INSTALLED]" if local_path.exists() else "[AVAILABLE]"
        print(f"  {key.rjust(2)}. {status:<12} {info['name']:<32}")
        print(f"      File: {info['file']}")
        print(f"      {info['desc']}\n")

def download_tool(tool_info, dest_dir):
    filename = tool_info["file"]
    dest_path = dest_dir / filename
    url = f"{REPO_RAW_URL}/{filename}"
    print(f"[*] Fetching {tool_info['name']} ({filename})...")
    try:
        urllib.request.urlretrieve(url, dest_path)
        print(f"    [+] Saved to: {dest_path}")
        return True
    except Exception as e:
        print(f"    [-] Download failed: {e}")
        return False

def download_all(dest_dir):
    banner()
    print(f"[*] Downloading complete Whitehats Free Tools Suite to: {dest_dir}\n")
    success = 0
    for key, info in sorted(TOOLS.items(), key=lambda x: int(x[0])):
        if download_tool(info, dest_dir):
            success += 1
    print(f"\n[+] Completed: {success}/{len(TOOLS)} tools downloaded successfully.")

def run_tool(tool_key):
    info = TOOLS.get(tool_key)
    if not info:
        print(f"[-] Invalid tool key: {tool_key}")
        return
    cur_dir = Path(__file__).resolve().parent
    target = cur_dir / info["file"]
    if not target.exists():
        print(f"[!] {info['file']} not found locally. Attempting to download...")
        if not download_tool(info, cur_dir):
            return
    print(f"[*] Launching {info['name']}...\n")
    subprocess.call([sys.executable, str(target)])

def interactive_menu():
    while True:
        list_tools()
        print("Commands:")
        print("  [1-19]       Launch or download tool")
        print("  [A]          Download all tools")
        print("  [Q]          Exit")
        choice = input("\nSelect an option > ").strip().upper()
        if choice == "Q":
            print("\nExiting Whitehats ToolsDownloader++. Stay safe!")
            break
        elif choice == "A":
            download_all(Path(__file__).resolve().parent)
            input("\nPress Enter to continue...")
        elif choice in TOOLS:
            run_tool(choice)
            input("\nPress Enter to return to menu...")
        else:
            print("Invalid selection.")

def main():
    parser = argparse.ArgumentParser(description="Whitehats ToolsDownloader++")
    parser.add_argument("--list", action="store_true", help="List all available tools")
    parser.add_argument("--all", action="store_true", help="Download all 19 forensic tools")
    parser.add_argument("--run", type=str, help="Launch tool by number (1-19) or name")
    parser.add_argument("--dest", type=str, default=".", help="Destination folder for downloads")
    args = parser.parse_args()

    if args.list:
        list_tools()
    elif args.all:
        download_all(Path(args.dest).resolve())
    elif args.run:
        run_tool(args.run)
    else:
        interactive_menu()

if __name__ == "__main__":
    main()
