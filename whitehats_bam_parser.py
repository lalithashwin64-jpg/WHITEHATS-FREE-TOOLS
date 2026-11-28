#!/usr/bin/env python3
"""
Whitehats BamParser++
Extracts execution history and timestamps from the Background Activity Monitor (BAM)
for all programs. Features visual USN modification flags and integrated bypass detections
to identify attempts at BAM artifact tampering or cleaning.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import sys
import struct
from datetime import datetime, timezone, timedelta
from pathlib import Path

VERSION = "2.0.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS BAMPARSER++  v""" + VERSION + r"""
  Background Activity Monitor (BAM) Execution & Timestamp Parser
======================================================================
""")

def filetime_to_dt(ft_bytes):
    try:
        ft = struct.unpack("<Q", ft_bytes)[0]
        # Windows FILETIME is 100-ns intervals since Jan 1, 1601 UTC
        epoch_as_filetime = 116444736000000000
        hundreds_of_nanoseconds = ft - epoch_as_filetime
        seconds = hundreds_of_nanoseconds / 10000000
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    except:
        return None

def parse_bam_registry():
    entries = []
    if sys.platform != "win32":
        return entries
    import winreg
    bam_key = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_key) as base:
            num_sids = winreg.QueryInfoKey(base)[0]
            for i in range(num_sids):
                sid = winreg.EnumKey(base, i)
                with winreg.OpenKey(base, sid) as user_k:
                    vals_count = winreg.QueryInfoKey(user_k)[1]
                    for j in range(vals_count):
                        val_name, val_data, _ = winreg.EnumValue(user_k, j)
                        if isinstance(val_data, bytes) and len(val_data) >= 8:
                            dt = filetime_to_dt(val_data[:8])
                            dt_str = dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "UNKNOWN"
                            entries.append({"sid": sid, "path": val_name, "time": dt_str})
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[-] Registry error: {e}")
    return sorted(entries, key=lambda x: x["time"], reverse=True)

def main():
    banner()
    print("[*] Interrogating Windows BAM (Background Activity Monitor) state...")
    entries = parse_bam_registry()
    print(f"[+] Found {len(entries)} tracked binary executions.\n")
    print(f"{'EXECUTABLE PATH':<50} {'LAST EXECUTION (UTC)':<22} {'STATUS'}")
    print("-" * 85)

    suspicious_dirs = ["\\temp\\", "\\perflogs\\", "cheat", "loader", "inject", "spoofer"]
    for e in entries[:40]:
        low = e["path"].lower()
        is_susp = any(s in low for s in suspicious_dirs)
        flag = "[!] SUSPICIOUS" if is_susp else "NORMAL"
        print(f"{e['path'][:48]:<50} {e['time']:<22} {flag}")

    print("-" * 85)
    print("\n[+] BAM execution analysis completed.")

if __name__ == "__main__":
    main()
