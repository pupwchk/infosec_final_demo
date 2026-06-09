#!/usr/bin/env python3
"""
Safe emulation helper for the SharePoint ToolShell case study.

This script DOES NOT attack any system. It only produces benign, local
artifacts so defenders can validate their detection pipeline:

  1. Generates a synthetic W3C IIS log containing ToolShell-like requests.
  2. Creates a harmless marker file emulating spinstall0.aspx creation,
     inside an isolated lab directory under the current working directory.

It never contacts a network, never touches real SharePoint paths, and
never reads or writes real cryptographic keys.

Usage:
    python emulate_toolshell.py --out ./lab
"""
import argparse
from pathlib import Path

SYNTHETIC_LOG = """#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-bytes cs-bytes time-taken
2025-07-21 10:15:00 10.0.0.10 POST /_layouts/15/ToolPane.aspx DisplayMode=Edit&a=/ToolPane.aspx 443 - 203.0.113.50 Mozilla/5.0 /_layouts/SignOut.aspx 200 512 1024 30
2025-07-21 10:15:03 10.0.0.10 GET /_layouts/15/spinstall0.aspx - 443 - 203.0.113.50 Mozilla/5.0 /_layouts/SignOut.aspx 200 128 256 15
"""

MARKER_CONTENT = (
    "BENIGN TEST MARKER - ToolShell emulation\n"
    "This file emulates the *location* of a web-shell artifact for "
    "detection testing only. It contains no code and is not executable.\n"
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="./lab", help="isolated lab output dir")
    args = ap.parse_args()

    lab = Path(args.out).resolve()
    log_dir = lab / "logs"
    layouts = lab / "TEMPLATE" / "LAYOUTS"   # isolated, NOT a real SP path
    log_dir.mkdir(parents=True, exist_ok=True)
    layouts.mkdir(parents=True, exist_ok=True)

    log_path = log_dir / "synthetic_iis.log"
    log_path.write_text(SYNTHETIC_LOG, encoding="utf-8")

    marker = layouts / "spinstall0.aspx"
    marker.write_text(MARKER_CONTENT, encoding="utf-8")

    print(f"[+] Synthetic IIS log written: {log_path}")
    print(f"[+] Benign persistence marker written: {marker}")
    print("[i] Now run the scanner against the synthetic log, e.g.:")
    print(f"    python ../scanner/scan_toolshell_iis.py {log_path}")


if __name__ == "__main__":
    main()
