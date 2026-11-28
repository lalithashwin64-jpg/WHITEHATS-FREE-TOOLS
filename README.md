# 🛡️ Whitehats Free Tools Suite

> Comprehensive open-source forensic and screenshare investigation suite designed for anti-cheat verification, esports tournament moderation, and memory analysis.
> Built by the **Whitehats Security Team**.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-blue.svg)]()
[![Tools: 20](https://img.shields.io/badge/Forensic%20Tools-20%20Included-brightgreen.svg)]()

---

## 📦 All-in-One Suite: `Whitehats ToolsDownloader++`

Get every tool in a single command or interactive console:

```powershell
python whitehats_tools_downloader.py --all
```

Or run interactively:
```powershell
python whitehats_tools_downloader.py
```

---

## 🛠️ Complete Tools Roster (20 Forensic Utilities)

| # | Tool Name | File | Description |
|---|-----------|------|-------------|
| ⭐ | **Whitehats ToolsDownloader++** | `whitehats_tools_downloader.py` | All-in-one downloader, updater and package manager for Whitehats free forensic tools suite. |
| 1 | **Whitehats Collector++** | `whitehats_collector.py` | All-in-one screenshare scanner reading Prefetch, BAM, Amcache, SRUM, USN, Registry, and Logs. |
| 2 | **Whitehats Autoruns++** | `whitehats_autoruns.py` | Startup & persistence inspector with digital signature verification and USN modification checks. |
| 3 | **Whitehats StringExplorer++** | `whitehats_string_explorer.py` | PE string extraction, Shannon entropy calculation, compilation date checking & VirusTotal integration. |
| 4 | **Whitehats MOSS 2.0** | `whitehats_moss_2.0.py` | Match Observation & Statistical System for competitive esports match integrity monitoring. |
| 5 | **Whitehats WinPrefetchView++** | `whitehats_winprefetchview.py` | Windows Prefetch (.pf) parser with bypass detection, modification highlight & custom YARA rules. |
| 6 | **Whitehats USBDeview++** | `whitehats_usbdeview.py` | USB device forensic analyzer, DMA threat neutralizer (CaptainDMA, LeechCore, Squirrel) & wiped USB traces. |
| 7 | **Whitehats SavedFilesViewer++** | `whitehats_savedfilesviewer.py` | Discovers files saved to disk, Zone.Identifier stream analysis, and cleaner bypass detection. |
| 8 | **Whitehats SRUMExplorer++** | `whitehats_srum_explorer.py` | Maps executable paths and active services from SRUM reflecting network bytes and timestamps. |
| 9 | **Whitehats PowerShellParser++** | `whitehats_powershell_parser.py` | Scrapes PowerShell history (ConsoleHost_history) and ScriptBlock logging (Event 4104) for bypass commands. |
| 10 | **Whitehats PathsParser++** | `whitehats_paths_parser.py` | Audits suspicious execution folders (%TEMP%, PerfLogs, color profiles) and USN journal entries. |
| 11 | **Whitehats MFTExplorer++** | `whitehats_mft_explorer.py` | NTFS $MFT viewer, identifies Alternate Data Streams ($ADS) and historical file traces. |
| 12 | **Whitehats Kernel Live Dump++** | `whitehats_kernel_live_dump.py` | Dumps kernel & user RAM strings, analyzes loaded drivers, and checks for BYOVD exploit drivers. |
| 13 | **Whitehats JournalTrace++** | `whitehats_journal_trace.py` | NTFS USN Change Journal parser detecting deleted files, renames, and log-wiping attempts. |
| 14 | **Whitehats CrashedFileViewer++** | `whitehats_crashed_file_viewer.py` | Compiles WER reports, minidumps, and correlates crash times with injected game cheats. |
| 15 | **Whitehats BrowsingHistoryView++** | `whitehats_browsing_history_view.py` | Multi-browser history consolidator (Chrome, Edge, Brave, Firefox) with threat domain flagging. |
| 16 | **Whitehats BrowserDownloadsView++** | `whitehats_browser_downloads_view.py` | Browser download history extractor, cross-referencing disk status and USN journal entries. |
| 17 | **Whitehats BamParser++** | `whitehats_bam_parser.py` | Background Activity Monitor (BAM) parser decoding execution timestamps and tampering. |
| 18 | **Whitehats AmcacheParser++** | `whitehats_amcache_parser.py` | High-performance Amcache.hve parser with SHA-1 hash extraction and VirusTotal integration. |
| 19 | **Whitehats Activator++** | `whitehats_activator.py` | Screenshare companion: enables Sysmon, expands Security logs, enables process auditing & provides Undo. |

---

## 🚀 Quick Start

### Prerequisites
- Windows 10 or Windows 11
- Python 3.8+ (Standard Library used for all core parsers)
- Administrator command prompt (recommended for deep forensic artifacts)

### Installation
```bash
git clone https://github.com/lalithashwin64-jpg/WHITEHATS-FREE-TOOLS.git
cd WHITEHATS-FREE-TOOLS
python whitehats_tools_downloader.py
```

### Running Individual Tools
```powershell
# Run the all-in-one screenshare collector
python whitehats_collector.py

# Inspect memory dump & drivers
python whitehats_kernel_live_dump.py

# Activate logging ahead of a screenshare check
python whitehats_activator.py
# After screenshare is done:
python whitehats_activator.py --undo
```

---

## 🔒 Security & Privacy Notice
All Whitehats Free Tools operate **100% locally** on the host machine. No telemetry or scan data is transmitted to external servers without explicit user invocation.

---

## ⚖️ License
Released under the [MIT License](LICENSE). Copyright (c) 2026 Whitehats Team.
