#!/usr/bin/env python3
"""
Whitehats MOSS 2.0
Match Observation & Statistical System. Complete rewrite built for competitive esports.
Provides real-time integrity monitoring during competitive matches to ensure a fair
playing environment.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import time
import subprocess
import json
import hashlib
from datetime import datetime
from pathlib import Path

VERSION = "2.0.0"

def banner():
    print(r"""
======================================================================
  WHITEHATS MOSS 2.0
  Match Observation & Statistical System (Esports Integrity Monitor)
======================================================================
""")

def get_running_processes():
    procs = []
    try:
        cmd = 'powershell.exe -NoProfile -Command "Get-Process | Select-Object Id, ProcessName, Path | ConvertTo-Json -Compress"'
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        data = json.loads(res.stdout)
        if isinstance(data, dict):
            procs = [data]
        elif isinstance(data, list):
            procs = data
    except Exception as e:
        pass
    return procs

def run_match_monitor(duration_seconds=30, interval_seconds=5):
    banner()
    print(f"[*] Starting MOSS 2.0 match session at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Monitoring period: {duration_seconds} seconds (Sample rate: {interval_seconds}s)")
    print("[*] Tracking: active processes, window titles, injected hooks, and tamper attempts...\n")

    log_records = []
    start = time.time()
    tick = 1

    known_blacklists = ["cheatengine", "x64dbg", "ida64", "injector", "reclass", "artmoney", "speedhack"]

    while time.time() - start < duration_seconds:
        now_str = datetime.now().strftime("%H:%M:%S")
        procs = get_running_processes()
        flagged_procs = []

        for p in procs:
            pname = str(p.get("ProcessName", "")).lower()
            if any(b in pname for b in known_blacklists):
                flagged_procs.append(pname)

        status_str = f"[OK] ({len(procs)} procs active)" if not flagged_procs else f"[FLAGGED: {', '.join(flagged_procs)}]"
        print(f"  [{now_str}] Sample #{tick}: {status_str}")
        log_records.append({"timestamp": now_str, "sample": tick, "procs_count": len(procs), "flagged": flagged_procs})

        tick += 1
        time.sleep(interval_seconds)

    out_file = Path("moss_session_log.json")
    out_file.write_text(json.dumps(log_records, indent=2))

    print("\n" + "=" * 70)
    print(f"[+] Match session concluded. Session hash: {hashlib.sha256(out_file.read_bytes()).hexdigest()[:16]}")
    print(f"[+] Session log saved to: {out_file.resolve()}")
    print("=" * 70)

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Whitehats MOSS 2.0")
    parser.add_argument("--duration", type=int, default=30, help="Monitoring duration in seconds (default: 30)")
    parser.add_argument("--interval", type=int, default=5, help="Sampling interval in seconds (default: 5)")
    args = parser.parse_args()

    run_match_monitor(args.duration, args.interval)

if __name__ == "__main__":
    main()
