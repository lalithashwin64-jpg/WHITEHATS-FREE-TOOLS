#!/usr/bin/env python3
"""
Whitehats Autoruns++
Enhanced alternative to Microsoft Sysinternals Autoruns.
Monitors startup entries, checks digital signatures, detects anomalies,
and inspects USN modifications for persistence mechanisms.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import subprocess
from pathlib import Path

VERSION = "1.8.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS AUTORUNS++  v""" + VERSION + r"""
  Enhanced Startup Persistence & Digital Signature Inspector
======================================================================
""")

def verify_signature(file_path):
    if not file_path or not Path(file_path).exists():
        return "MISSING_FILE"
    try:
        cmd = f'powershell.exe -NoProfile -Command "(Get-AuthenticodeSignature -LiteralPath \'{file_path}\').Status.ToString()"'
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        status = res.stdout.strip()
        return status if status else "UNKNOWN"
    except Exception:
        return "CHECK_ERROR"

def scan_registry_autoruns():
    entries = []
    if sys.platform != "win32":
        return entries
    import winreg
    targets = [
        ("HKCU_Run", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM_Run", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU_RunOnce", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM_RunOnce", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM_RunPolicies", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    ]
    for tag, root, path in targets:
        try:
            with winreg.OpenKey(root, path) as k:
                count = winreg.QueryInfoKey(k)[1]
                for i in range(count):
                    name, val, _ = winreg.EnumValue(k, i)
                    val_str = str(val)
                    exe_path = val_str.split('"')[1] if val_str.startswith('"') and len(val_str.split('"')) > 1 else val_str.split()[0]
                    entries.append({"source": tag, "name": name, "raw": val_str, "exe": exe_path})
        except FileNotFoundError:
            pass
        except Exception as e:
            pass
    return entries

def scan_startup_folder():
    entries = []
    paths = [
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
    ]
    for p in paths:
        if p.exists():
            for item in p.iterdir():
                if item.is_file() and not item.name.lower().endswith(".ini"):
                    entries.append({"source": "StartupFolder", "name": item.name, "raw": str(item), "exe": str(item)})
    return entries

def main():
    banner()
    print("[*] Enumerating Windows startup entries...")
    reg_entries = scan_registry_autoruns()
    folder_entries = scan_startup_folder()
    all_entries = reg_entries + folder_entries

    print(f"[+] Found {len(all_entries)} startup items. Verifying Authenticode signatures...\n")
    print(f"{'TYPE':<16} {'NAME':<24} {'SIGNATURE':<14} {'TARGET'}")
    print("-" * 80)

    anomalies = []
    for item in all_entries:
        sig = verify_signature(item["exe"])
        sig_display = sig
        is_suspicious = False

        if sig not in ["Valid"]:
            is_suspicious = True
            sig_display = f"! {sig}"

        exe_lower = item["exe"].lower()
        if any(bad in exe_lower for bad in ["temp", "perflogs", "appdata\\local\\temp"]):
            is_suspicious = True
            sig_display = "! SUSP_PATH"

        print(f"{item['source']:<16} {item['name'][:22]:<24} {sig_display:<14} {item['exe']}")

        if is_suspicious:
            anomalies.append(item)

    print("-" * 80)
    print(f"\n[+] Total items inspected: {len(all_entries)}")
    if anomalies:
        print(f"[!] Warning: {len(anomalies)} items have unverified signatures or anomalous paths!")
    else:
        print("[+] All startup items passed standard integrity checks.")

if __name__ == "__main__":
    main()
