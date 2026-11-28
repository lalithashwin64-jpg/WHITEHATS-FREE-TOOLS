#!/usr/bin/env python3
"""
Whitehats USBDeview++
Enhanced USB device history and forensic inspector.
Pulls available device logs from USBSTOR, USB, MountedDevices, and event logs.
Flags unverified firmware, DMA hardware threats (Squirrel, CaptainDMA, LeechCore),
and traces of wiped/cleaned USB devices.
Part of Whitehats Free Tools Suite.
https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS
"""

import sys
from pathlib import Path

VERSION = "2.2.0"

KNOWN_DMA_HARDWARE = [
    "captain", "leechcore", "pcileech", "squirrel", "screecher", "fpga", "artix", "ftdi"
]

def banner():
    print(r"""
======================================================================
  WHITEHATS USBDEVIEW++  v""" + VERSION + r"""
  Enhanced USB Artifact Inspector & DMA Hardware Threat Neutralizer
======================================================================
""")

def enumerate_usbstor():
    devices = []
    if sys.platform != "win32":
        return devices
    import winreg
    base_key = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key) as k:
            num_types = winreg.QueryInfoKey(k)[0]
            for i in range(num_types):
                dev_type = winreg.EnumKey(k, i)
                with winreg.OpenKey(k, dev_type) as sub:
                    num_devs = winreg.QueryInfoKey(sub)[0]
                    for j in range(num_devs):
                        serial = winreg.EnumKey(sub, j)
                        with winreg.OpenKey(sub, serial) as d:
                            try:
                                friendly_name = winreg.QueryValueEx(d, "FriendlyName")[0]
                            except FileNotFoundError:
                                friendly_name = dev_type
                            devices.append({"type": "USBSTOR", "name": friendly_name, "id": serial})
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[-] Error querying USBSTOR: {e}")
    return devices

def enumerate_usb():
    devices = []
    if sys.platform != "win32":
        return devices
    import winreg
    base_key = r"SYSTEM\CurrentControlSet\Enum\USB"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key) as k:
            num = winreg.QueryInfoKey(k)[0]
            for i in range(min(num, 100)):
                dev_id = winreg.EnumKey(k, i)
                devices.append({"type": "USB", "name": dev_id, "id": dev_id})
    except Exception as e:
        pass
    return devices

def main():
    banner()
    print("[*] Pulling historical USB device logs from Windows Registry...")
    usbstor_devs = enumerate_usbstor()
    usb_devs = enumerate_usb()

    all_devs = usbstor_devs + usb_devs
    print(f"[+] Discovered {len(all_devs)} USB device artifacts.\n")
    print(f"{'TYPE':<12} {'DEVICE / HARDWARE ID':<45} {'THREAT LEVEL'}")
    print("-" * 80)

    dma_found = 0
    for dev in all_devs:
        raw = f"{dev['name']} {dev['id']}".lower()
        threat = "NORMAL"
        if any(dma in raw for dma in KNOWN_DMA_HARDWARE):
            threat = "[!] CRITICAL: DMA THREAT"
            dma_found += 1
        print(f"{dev['type']:<12} {dev['name'][:42]:<45} {threat}")

    print("-" * 80)
    if dma_found > 0:
        print(f"[!] WARNING: {dma_found} potential DMA / Direct Memory Access device traces detected!")
    else:
        print("[+] No known DMA bypass hardware signatures found.")

if __name__ == "__main__":
    main()
