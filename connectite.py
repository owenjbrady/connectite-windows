#!/usr/bin/env python3
"""Starts the window, the checks, and sharing from the command line.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netlogic import ShareError, load_settings
from service import engine_main, halt_engine, launch_detached, read_status, start_sharing, stop_sharing
from winnet import is_admin, restore_saved, snapshot

APP_VERSION = "v0.8.12"


def cmd_check():
    snap = snapshot()
    print(f"Connectite for Windows {APP_VERSION} beta")
    print(f"Python {sys.version.split()[0]}")
    print("Administrator" if is_admin() else "Standard user")
    print(f"Default route adapter {snap.get('default_index') or 'none'}")
    for item in snap.get("adapters") or []:
        address = f" {item['ipv4']}" if item.get("ipv4") else ""
        if item.get("phone"):
            kind = "Android phone"
            if item.get("phone_name"):
                kind = f"{kind} ({item['phone_name']})"
        else:
            kind = item["kind"]
        print(f"{kind}: {item['name']}{address} ({item['status']})")
    if not snap.get("adapters"):
        print("No Ethernet or Wi-Fi adapters were found.")
    return 0


def cmd_check_ui():
    from tkinter import Tk

    from window import ShareWindow

    root = Tk()
    root.withdraw()
    ShareWindow(root)
    root.update_idletasks()
    root.destroy()
    print("ok")
    return 0


def cmd_status():
    status = read_status()
    if not status or not status.get("sharing"):
        print("Not sharing")
        if status and status.get("error"):
            print(status["error"])
        return 0
    print(status.get("phase") or "Sharing")
    for line in status.get("lines") or []:
        print(line)
    for client in status.get("clients") or []:
        print(f"{client.get('device') or 'Device'}  {client.get('address') or ''}  {client.get('mac') or ''}")
    return 0


def cmd_start():
    settings = load_settings()
    if not (settings.get("target") or "").strip():
        print("Choose a LAN in Connectite first.", file=sys.stderr)
        return 1
    start_sharing(settings)
    print("Sharing")
    return 0


def cmd_stop():
    stop_sharing()
    print("Stopped")
    return 0


def cmd_restore():
    if not is_admin():
        launch_detached(["--restore"])
        return 0
    restore_saved()
    print("Restored")
    return 0


def cmd_halt():
    if not is_admin():
        launch_detached(["--halt"])
        return 0
    halt_engine()
    print("Stopped")
    return 0


def cmd_test():
    import runpy

    runpy.run_path(str(ROOT / "tests" / "test_logic.py"), run_name="__main__")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Connectite for Windows")
    parser.add_argument("--engine", action="store_true", help="Run the share engine")
    parser.add_argument("--settings", default="", help="Settings file for the engine")
    parser.add_argument("--start", action="store_true", help="Start the saved share with no window")
    parser.add_argument("--stop", action="store_true", help="Stop sharing")
    parser.add_argument("--restore", action="store_true", help="Return the LAN adapter to a DHCP client")
    parser.add_argument("--halt", action="store_true", help="Stop a share that did not answer Quit")
    parser.add_argument("--status", action="store_true", help="Print the share status")
    parser.add_argument("--check", action="store_true", help="Show adapters without changing them")
    parser.add_argument("--check-ui", action="store_true", help="Build the window and close it")
    parser.add_argument("--test", action="store_true", help="Run the logic tests")
    args = parser.parse_args(argv)
    try:
        if args.engine:
            engine_main(args.settings or None)
            return 0
        if args.halt:
            return cmd_halt()
        if args.restore:
            return cmd_restore()
        if args.start:
            return cmd_start()
        if args.stop:
            return cmd_stop()
        if args.status:
            return cmd_status()
        if args.check:
            return cmd_check()
        if args.check_ui:
            return cmd_check_ui()
        if args.test:
            return cmd_test()
    except ShareError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    from window import main as window_main

    window_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
