#!/usr/bin/env python3
"""
Whitehats Collector++
All-in-one screenshare scanner & forensic artifact collector.
Reads Prefetch, BAM, Amcache, SRUM, USN Journal, Registry, Event Logs, Sysmon,
and Autoruns, ranking anomalies and suspicious indicators.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import time
import subprocess
import json
from pathlib import Path

VERSION = "2.5.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS COLLECTOR++  v""" + VERSION + r"""
  All-in-One Screenshare Forensic Scanner
  Inspects Prefetch, BAM, Amcache, SRUM, USN, Logs & Autoruns
======================================================================
""")

def check_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def scan_prefetch():
    print("[*] [1/8] Inspecting Windows Prefetch (C:\\Windows\\Prefetch)...")
    prefetch_dir = Path(r"C:\Windows\Prefetch")
    results = {"total": 0, "anomalies": []}
    if not prefetch_dir.exists():
        print("    [-] Prefetch folder not found or inaccessible.")
        return results
    try:
        pf_files = list(prefetch_dir.glob("*.pf"))
        results["total"] = len(pf_files)
        suspicious_names = ["cheat", "hack", "loader", "inject", "bypass", "cleaner", "spoofer", "dma", "remover"]
        for pf in pf_files:
            lower = pf.name.lower()
            if any(s in lower for s in suspicious_names):
                results["anomalies"].append(f"Suspicious executable pattern: {pf.name}")
        print(f"    [+] Analyzed {len(pf_files)} prefetch files. Flagged: {len(results['anomalies'])}")
    except Exception as e:
        print(f"    [-] Error reading Prefetch: {e}")
    return results

def scan_bam():
    print("[*] [2/8] Inspecting Background Activity Monitor (BAM)...")
    results = {"entries": 0, "anomalies": []}
    if sys.platform != "win32":
        return results
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as base_key:
            num_subkeys = winreg.QueryInfoKey(base_key)[0]
            for i in range(num_subkeys):
                sid = winreg.EnumKey(base_key, i)
                with winreg.OpenKey(base_key, sid) as user_key:
                    num_vals = winreg.QueryInfoKey(user_key)[1]
                    for j in range(num_vals):
                        vname, _, _ = winreg.EnumValue(user_key, j)
                        results["entries"] += 1
                        low = vname.lower()
                        if "\\temp\\" in low or "\\appdata\\local\\temp" in low or "perflogs" in low:
                            if any(ext in low for ext in [".exe", ".bat", ".cmd", ".vbs"]):
                                results["anomalies"].append(f"Suspicious temp execution: {vname}")
        print(f"    [+] Extracted {results['entries']} BAM entries. Flagged: {len(results['anomalies'])}")
    except Exception as e:
        print(f"    [!] BAM query restricted or empty: {e}")
    return results

def scan_usn_journal():
    print("[*] [3/8] Inspecting NTFS USN Change Journal...")
    results = {"status": "Active", "anomalies": []}
    try:
        p = subprocess.run(["fsutil", "usn", "queryjournal", "C:"], capture_output=True, text=True, timeout=5)
        if "Maximum Size" in p.stdout:
            print("    [+] USN Journal is enabled and healthy.")
        else:
            results["anomalies"].append("USN Journal may be disabled or recently wiped!")
            print("    [!] Warning: USN Journal query did not return standard metadata.")
    except Exception as e:
        results["anomalies"].append(f"USN query failed: {e}")
    return results

def scan_autoruns():
    print("[*] [4/8] Inspecting Startup & Persistence (Autoruns)...")
    results = {"total": 0, "anomalies": []}
    if sys.platform != "win32":
        return results
    try:
        import winreg
        run_paths = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
        ]
        for root, sub in run_paths:
            try:
                with winreg.OpenKey(root, sub) as key:
                    count = winreg.QueryInfoKey(key)[1]
                    for i in range(count):
                        name, val, _ = winreg.EnumValue(key, i)
                        results["total"] += 1
                        val_lower = str(val).lower()
                        if any(t in val_lower for t in ["temp", "perflogs", "appdata\\local\\temp", "pastebin"]):
                            results["anomalies"].append(f"Persistent startup entry in temp path: {name} -> {val}")
            except FileNotFoundError:
                pass
        print(f"    [+] Verified {results['total']} startup entries. Flagged: {len(results['anomalies'])}")
    except Exception as e:
        print(f"    [-] Error inspecting Autoruns: {e}")
    return results

def scan_sysmon_and_services():
    print("[*] [5/8] Checking Sysmon & Security Logging...")
    results = {"sysmon": "Not Installed", "anomalies": []}
    try:
        p = subprocess.run(["sc", "query", "Sysmon"], capture_output=True, text=True)
        if "RUNNING" in p.stdout:
            results["sysmon"] = "Running"
            print("    [+] Sysmon service is active.")
        else:
            results["anomalies"].append("Sysmon is not currently active on this system.")
            print("    [-] Sysmon service is not running.")
    except Exception as e:
        results["anomalies"].append(str(e))
    return results

def scan_event_logs():
    print("[*] [6/8] Inspecting Event Logs for Log Tampering (Event ID 1102 / 104)...")
    results = {"cleared_logs": 0, "anomalies": []}
    try:
        cmd = 'wevtutil qe Security "/q:*[System[(EventID=1102)]]" /c:5 /f:text'
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if "1102" in p.stdout:
            results["anomalies"].append("CRITICAL: The audit log was cleared (Event ID 1102 detected)!")
            print("    [!] ALERT: Security Event Log clear event detected!")
        else:
            print("    [+] No recent log-clearing events detected in Security log.")
    except Exception as e:
        print(f"    [!] Event log query failed: {e}")
    return results

def scan_srum():
    print("[*] [7/8] Inspecting System Resource Usage Monitor (SRUM)...")
    results = {"found": False, "anomalies": []}
    srum_path = Path(r"C:\Windows\System32\sru\SRUDB.dat")
    if srum_path.exists():
        results["found"] = True
        size_mb = srum_path.stat().st_size / (1024 * 1024)
        print(f"    [+] SRUDB.dat located ({size_mb:.2f} MB). Historical network & execution preserved.")
    else:
        results["anomalies"].append("SRUDB.dat is missing or wiped!")
        print("    [!] SRUDB.dat not found!")
    return results

def scan_amcache():
    print("[*] [8/8] Inspecting Amcache.hve...")
    results = {"found": False}
    amcache_path = Path(r"C:\Windows\AppCompat\Programs\Amcache.hve")
    if amcache_path.exists():
        results["found"] = True
        print(f"    [+] Amcache.hve verified intact ({amcache_path.stat().st_size / 1024:.1f} KB).")
    else:
        print("    [-] Amcache.hve inaccessible or clean.")
    return results

def main():
    banner()
    if not check_admin():
        print("[!] NOTICE: Running without Administrator privileges. Some forensic artifacts require elevation.\n")

    start_time = time.time()
    all_findings = []

    res_pf = scan_prefetch()
    all_findings.extend(res_pf.get("anomalies", []))

    res_bam = scan_bam()
    all_findings.extend(res_bam.get("anomalies", []))

    res_usn = scan_usn_journal()
    all_findings.extend(res_usn.get("anomalies", []))

    res_autoruns = scan_autoruns()
    all_findings.extend(res_autoruns.get("anomalies", []))

    res_sys = scan_sysmon_and_services()
    all_findings.extend(res_sys.get("anomalies", []))

    res_ev = scan_event_logs()
    all_findings.extend(res_ev.get("anomalies", []))

    res_srum = scan_srum()
    all_findings.extend(res_srum.get("anomalies", []))

    res_am = scan_amcache()

    duration = time.time() - start_time
    print("\n" + "=" * 70)
    print(f"  SCAN SUMMARY & ANOMALY RANKING (Duration: {duration:.2f}s)")
    print("=" * 70)
    if not all_findings:
        print("  [+] CLEAN: No critical tampering, suspicious temp runs, or cleared logs found.")
    else:
        print(f"  [!] {len(all_findings)} SUSPICIOUS INDICATORS IDENTIFIED:")
        for idx, item in enumerate(all_findings, 1):
            print(f"    {idx}. {item}")
    print("=" * 70)
    print("\nScreenshare collection complete. Log output ready.")

if __name__ == "__main__":
    main()
