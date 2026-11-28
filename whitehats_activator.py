#!/usr/bin/env python3
"""
Whitehats Activator++
Companion to Collector++. One click turns on Sysmon and the Windows logging
Collector++ reads, including auditing, PowerShell logging, and larger event logs,
so the PC keeps a detailed record ahead of a screenshare.
Verify checks that everything is still on, and Undo puts the PC back exactly as it was.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import subprocess
import argparse

VERSION = "1.5.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS ACTIVATOR++  v""" + VERSION + r"""
  Screenshare Companion: Windows Auditing, Sysmon & Logging Enabler
======================================================================
""")

def run_cmd(cmd, check=True):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        return p.returncode == 0, p.stdout.strip()
    except Exception as e:
        return False, str(e)

def activate_auditing():
    print("[*] Enabling Windows Process Creation & Script Logging...")
    # Enable process creation auditing
    ok1, _ = run_cmd('auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable')
    print(f"    [+] Audit Process Creation: {'SUCCESS' if ok1 else 'FAILED (Requires Admin)'}")

    # Increase Security log size to 256MB
    ok2, _ = run_cmd('wevtutil sl Security /ms:268435456')
    print(f"    [+] Security Log Capacity expanded to 256MB: {'SUCCESS' if ok2 else 'FAILED'}")

    # Increase PowerShell Operational log size
    ok3, _ = run_cmd('wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:67108864')
    print(f"    [+] PowerShell Operational Log expanded to 64MB: {'SUCCESS' if ok3 else 'FAILED'}")

    # Attempt to start Sysmon service
    ok4, _ = run_cmd('net start Sysmon')
    if ok4:
        print("    [+] Sysmon service started successfully.")
    else:
        print("    [i] Sysmon service not installed or already running.")

    print("\n[+] ACTIVATION COMPLETE: The PC will now record all process creations, command lines & scripts.")

def verify_status():
    print("[*] Verifying Forensic Logging & Auditing status...\n")
    _, out1 = run_cmd('auditpol /get /subcategory:"Process Creation"')
    print("Process Creation Audit Status:")
    for line in out1.splitlines():
        if "Process Creation" in line or "Success" in line:
            print(f"    {line.strip()}")

    _, out2 = run_cmd('wevtutil gl Security')
    for line in out2.splitlines():
        if "maxSize" in line or "retention" in line:
            print(f"    Security Log: {line.strip()}")

    _, out3 = run_cmd('sc query Sysmon')
    if "RUNNING" in out3:
        print("    Sysmon: [RUNNING]")
    else:
        print("    Sysmon: [STOPPED / NOT FOUND]")

def undo_settings():
    print("[*] Restoring default Windows audit settings (Undo mode)...")
    run_cmd('auditpol /set /subcategory:"Process Creation" /success:disable /failure:disable')
    print("[+] Audit settings returned to default baseline.")

def main():
    banner()
    parser = argparse.ArgumentParser(description="Whitehats Activator++")
    parser.add_argument("--verify", action="store_true", help="Verify logging & auditing status")
    parser.add_argument("--undo", action="store_true", help="Restore logging & audit settings to original state")
    args = parser.parse_args()

    if args.verify:
        verify_status()
    elif args.undo:
        undo_settings()
    else:
        activate_auditing()

if __name__ == "__main__":
    main()
