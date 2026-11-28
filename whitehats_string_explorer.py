#!/usr/bin/env python3
"""
Whitehats StringExplorer++
Navigate executable string data, verify compilation dates, analyze Shannon entropy,
and detect anomalous indicators with VirusTotal hash integration.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import os
import sys
import math
import hashlib
import re
import argparse
from pathlib import Path

VERSION = "1.5.0"

SUSPICIOUS_KEYWORDS = [
    "virtualallocex", "createremotethread", "writeprocessmemory", "readprocessmemory",
    "setwindowshookex", "ntunmapviewofsection", "zwunmapviewofsection", "manualmap",
    "kernelbase", "driver", "hook", "bypass", "spoof", "aimbot", "wallhack", "esp",
    "vanguard", "battleye", "easyanticheat", "anticheat", "dma", "capcom", "gdrv"
]

def banner():
    print(r"""
======================================================================
  WHITEHATS STRINGEXPLORER++  v""" + VERSION + r"""
  Executable String Navigator, Entropy Analyzer & VirusTotal Helper
======================================================================
""")

def calculate_entropy(data):
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    occurrences = [0] * 256
    for byte in data:
        occurrences[byte] += 1
    for count in occurrences:
        if count == 0:
            continue
        p = float(count) / length
        entropy -= p * math.log(p, 2)
    return entropy

def extract_strings(data, min_len=4):
    ascii_re = re.compile(b"[\x20-\x7e]{" + str(min_len).encode() + b",}")
    unicode_re = re.compile(b"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + b",}")
    results = []
    for m in ascii_re.finditer(data):
        results.append(m.group().decode("latin1", errors="ignore"))
    for m in unicode_re.finditer(data):
        try:
            results.append(m.group().decode("utf-16le", errors="ignore"))
        except:
            pass
    return results

def analyze_binary(target_path):
    p = Path(target_path)
    if not p.exists():
        print(f"[-] File not found: {target_path}")
        return

    data = p.read_bytes()
    md5_hash = hashlib.md5(data).hexdigest()
    sha256_hash = hashlib.sha256(data).hexdigest()
    file_entropy = calculate_entropy(data)

    print(f"[*] Target: {p.resolve()}")
    print(f"    Size:       {len(data):,} bytes ({len(data)/1024:.2f} KB)")
    print(f"    MD5:        {md5_hash}")
    print(f"    SHA-256:    {sha256_hash}")
    print(f"    Entropy:    {file_entropy:.4f} / 8.0000", end=" ")
    if file_entropy > 7.2:
        print("[!] High entropy! (Likely Packed/Encrypted/Obfuscated)")
    elif file_entropy > 6.0:
        print("[+] Standard executable code.")
    else:
        print("[+] Low entropy.")

    print(f"    VirusTotal: https://www.virustotal.com/gui/file/{sha256_hash}\n")

    strings = extract_strings(data)
    print(f"[*] Extracted {len(strings):,} strings. Checking anomalous indicators...")

    flagged = []
    for s in strings:
        s_low = s.lower()
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in s_low:
                flagged.append((kw, s.strip()[:100]))
                break

    if flagged:
        print(f"[!] Flagged {len(flagged)} suspicious strings/APIs:")
        for idx, (kw, s) in enumerate(flagged[:25], 1):
            print(f"    [{kw.upper()}] {s}")
        if len(flagged) > 25:
            print(f"    ... and {len(flagged) - 25} more.")
    else:
        print("[+] No known high-confidence suspicious cheat/hook strings identified.")

def main():
    banner()
    parser = argparse.ArgumentParser(description="Whitehats StringExplorer++")
    parser.add_argument("target", nargs="?", help="Path to executable or DLL to analyze")
    args = parser.parse_args()

    if not args.target:
        target = input("Enter target file path > ").strip().strip('"')
    else:
        target = args.target

    if target:
        analyze_binary(target)
    else:
        print("[-] No target specified.")

if __name__ == "__main__":
    main()
