"""Checks addresses, the window rules, and the installer.

These tests do not change the network and do not start a share.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dhcp4
import ipv6core
import landns
import service
import setup
import update
import winnet
from netlogic import (
    CLOSE_STOPS_SHARE,
    ShareError,
    address_overlaps,
    check_wifi,
    default_settings,
    dhcp_bounds,
    dns_servers,
    effective_ipv6_mode,
    format_bytes,
    format_dns_choice,
    format_rate,
    ipv6_choice,
    ipv6_pool_bounds,
    load_settings,
    lock_to_user,
    network_preview,
    normalize_band,
    normalize_channel,
    normalize_reservations,
    normalize_security,
    parse_ipv6_prefix,
    parse_share_address,
    protect_secret,
    save_settings,
    share_plan,
    unprotect_secret,
    wan_iface,
)
import window as window_module
from window import APP_VERSION, ShareWindow, TrayIcon, minimized_state, portrait_span


def fail(message):
    raise SystemExit(message)


def expect_error(func, message):
    try:
        func()
    except ShareError:
        return
    fail(message)


def yiaddr(packet):
    return str(ipaddress.IPv4Address(packet[16:20]))


def dns_query(name, qtype=1, qid=0x1234):
    header = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0)
    body = b""
    for label in name.split("."):
        raw = label.encode("ascii")
        body += bytes([len(raw)]) + raw
    body += b"\x00" + struct.pack("!HH", qtype, 1)
    return header + body


def test_addresses():
    assert parse_share_address("10.42.0.1/24") == "10.42.0.1/24"
    assert dhcp_bounds("10.42.0.1/24") == (
        ipaddress.IPv4Address("10.42.0.10"),
        ipaddress.IPv4Address("10.42.0.254"),
    )
    assert dhcp_bounds("10.42.0.1/24", "wide") == (
        ipaddress.IPv4Address("10.42.0.2"),
        ipaddress.IPv4Address("10.42.0.254"),
    )
    assert dhcp_bounds("10.42.0.1/24", "small") == (
        ipaddress.IPv4Address("10.42.0.10"),
        ipaddress.IPv4Address("10.42.0.29"),
    )
    assert dhcp_bounds("10.42.0.1/24", "custom", "10.42.0.20", "10.42.0.40") == (
        ipaddress.IPv4Address("10.42.0.20"),
        ipaddress.IPv4Address("10.42.0.40"),
    )
    expect_error(lambda: dhcp_bounds("10.42.0.1/24", "custom", "10.42.0.1", "10.42.0.20"), "gateway was accepted")
    expect_error(lambda: dhcp_bounds("10.42.0.1/24", "custom", "10.42.0.0", "10.42.0.20"), "network address was accepted")
    expect_error(lambda: parse_share_address("10.42.0.0/24"), "network address was accepted")
    v4, v6 = dns_servers("cloudflare")
    assert v4 == ["1.1.1.1", "1.0.0.1"]
    assert v6[0].startswith("2606:")
    assert dns_servers("auto") == ([], [])
    assert dns_servers("custom", "9.9.9.9, 2620:fe::fe") == (["9.9.9.9"], ["2620:fe::fe"])
    expect_error(lambda: dns_servers("custom", "resolver.example"), "a host name was accepted as DNS")
    preview = network_preview("192.168.137.1/24", "standard", "", "", "google", "")
    assert "192.168.137.1/24" in preview and "8.8.8.8" in preview
    assert format_bytes(1500) == "1.5 KB"
    assert format_dns_choice([], []) == "This computer"
    assert format_dns_choice(["1.1.1.1", "1.0.0.1"], []) == "1.1.1.1, 1.0.0.1"
    assert address_overlaps("10.42.0.1/24", ["10.5.0.0/16", "192.168.1.0/24"]) == ""
    assert address_overlaps("10.5.1.1/24", ["10.5.0.0/16"]) == "10.5.0.0/16"
    assert address_overlaps("192.168.1.20/24", ["192.168.1.0/24"]) == "192.168.1.0/24"


def test_ipv6_choices():
    assert parse_ipv6_prefix("fd42:4242:4242::/64") == "fd42:4242:4242::1/64"
    assert ipv6_choice("auto") == ""
    assert ipv6_pool_bounds("", "standard") == (0x100, 0x1FF)
    assert ipv6_pool_bounds("fd42:4242:4242::1/64", "wide") == (0x2, 0xFFFF)
    assert ipv6_pool_bounds("fd42:4242:4242::1/64", "small") == (0x100, 0x113)
    assert ipv6_pool_bounds("fd42:4242:4242::1/64", "custom", "::20", "::40") == (0x20, 0x40)
    expect_error(
        lambda: ipv6_pool_bounds("fd42:4242:4242::1/64", "custom", "::1", "::20"),
        "IPv6 gateway was accepted",
    )
    expect_error(lambda: parse_ipv6_prefix("fe80::1/64"), "link-local IPv6 prefix was accepted")
    assert wan_iface("none") == ""
    assert wan_iface("ethernet:4") == "ethernet:4"
    assert effective_ipv6_mode("auto", "none") == "fd42:4242:4242::1/64"
    assert effective_ipv6_mode("auto", "ethernet:4") == "auto"
    ipv6core.self_test()


def test_pins_and_wifi():
    pinned = normalize_reservations(
        [{"mac": "02-11-22-33-44-55", "ip": "10.42.0.50", "name": "asus"}],
        "10.42.0.1/24",
    )
    assert pinned == [{"mac": "02:11:22:33:44:55", "ip": "10.42.0.50", "name": "asus"}]
    expect_error(
        lambda: normalize_reservations(
            [{"mac": "02:11:22:33:44:55", "ip": "10.42.0.1", "name": "gw"}],
            "10.42.0.1/24",
        ),
        "the gateway was accepted as a pinned address",
    )
    assert normalize_security("WPA3") == "wpa3"
    assert normalize_band("5 GHz") == "a"
    assert normalize_band("2.4 GHz") == "bg"
    assert normalize_channel("auto", "36") == ("a", 36)
    expect_error(lambda: normalize_channel("bg", "36"), "channel 36 was accepted on 2.4 GHz")
    expect_error(lambda: check_wifi("Connectite", "wpa2", "short", "auto", "0"), "a short password was accepted")
    assert service.wifi_share_error("wpa3", True, 24, 4, 2, True, True) == "Windows can only broadcast WPA2 Personal."
    assert "local-only" in service.wifi_share_error("wpa2", True, 24, 0, 2, False, False)
    assert "/24" in service.wifi_share_error("wpa2", True, 16, 4, 2, True, False)
    assert service.wifi_share_error("wpa2", True, 24, 4, 2, True, False) == ""
    settings = default_settings()
    settings["source"] = "none"
    settings["target"] = "ethernet:1"
    plan = share_plan(settings)
    assert plan["address"] == "10.42.0.1/24"
    assert plan["dhcp_start"] == "10.42.0.10"
    assert plan["dhcp_end"] == "10.42.0.254"
    assert plan["ipv6_prefix"] == "fd42:4242:4242::1/64"
    settings["source"] = "ethernet:4"
    settings["ipv6_prefix"] = "auto"
    assert share_plan(settings)["ipv6_prefix"] == ""


def test_dhcp_and_dns():
    server = dhcp4.Server(
        "10.42.0.1",
        24,
        "10.42.0.10",
        "10.42.0.254",
        ["10.42.0.1"],
        reservations=[{"mac": "02:11:22:33:44:55", "ip": "10.42.0.50", "name": "asus"}],
        ifindex=4,
    )
    discover = dhcp4.build_discover("02:aa:00:00:00:01")
    assert server.handle(discover, 9) is None
    offer = server.handle(discover, 0)
    assert offer is not None
    assert yiaddr(offer) != "10.42.0.1"
    assert "10.42.0.10" <= yiaddr(offer) <= "10.42.0.254"
    pinned = server.handle(dhcp4.build_discover("02:11:22:33:44:55"), None)
    assert yiaddr(pinned) == "10.42.0.50"
    request = dhcp4.build_client("02:aa:00:00:00:01", dhcp4.REQUEST, requested=yiaddr(offer), server_id="10.42.0.1")
    ack = server.handle(request, 4)
    assert ack is not None and yiaddr(ack) == yiaddr(offer)
    nak = server.handle(
        dhcp4.build_client("02:11:22:33:44:55", dhcp4.REQUEST, requested="10.42.0.10", server_id="10.42.0.1"),
        4,
    )
    assert nak[240:243] == bytes([53, 1, dhcp4.NAK])
    informed = server.handle(dhcp4.build_client("02:aa:00:00:00:09", dhcp4.INFORM), 4)
    assert informed[240:243] == bytes([53, 1, dhcp4.ACK])
    records = landns.local_records("10.42.0.1", "fd42:4242:4242::1", [])
    known = landns.local_reply(dns_query("connectite.lan"), records)
    assert known is not None and ipaddress.IPv4Address("10.42.0.1").packed in known
    missing = landns.local_reply(dns_query("missing.lan"), records)
    assert missing is not None and struct.unpack_from("!H", missing, 2)[0] & 0x000F == 3
    empty = landns.local_reply(dns_query("connectite.lan", 16), records)
    assert empty is not None and struct.unpack_from("!H", empty, 2)[0] & 0x000F == 0
    assert landns.local_reply(dns_query("example.com"), records) is None


def test_portrait_and_start_button():
    from tkinter import Tk

    wide, tall = portrait_span(1920, 1080)
    assert tall > wide > 560
    assert tall > 760
    assert wide <= 1920 - 16 and tall <= 1080 - 16
    small_w, small_h = portrait_span(800, 600)
    assert small_h > small_w
    assert small_w <= 800 - 16 and small_h <= 600 - 16
    ultra_w, ultra_h = portrait_span(3440, 1440)
    assert ultra_h > ultra_w
    assert ultra_w <= int(ultra_h * 0.72)
    assert portrait_span(0, 0) == (560, 760)
    root = Tk()
    root.withdraw()
    try:
        window = ShareWindow(root)
        children = list(root.winfo_children())
        assert children.index(window.button) < children.index(window.canvas.master)
        assert window.button.master is root
        assert window.status.master is root
        window._apply_status(
            {
                "sharing": True,
                "kind": "wifi",
                "ssid": "Connectite",
                "lines": ["Gateway   10.42.0.1/24"],
                "clients": [],
            }
        )
        assert window.subtitle.get().startswith("Sharing")
        text = str(window.status.cget("text"))
        assert "Sharing over Connectite" in text
        assert "No devices yet." in text
        assert "10.42.0.1/24" in text
        assert window.button.cget("text") == "Stop sharing"
    finally:
        root.destroy()


def test_minimize_hides_and_errors_clear():
    import time
    from tkinter import Tk

    assert minimized_state("iconic", 1) is True
    assert minimized_state("normal", 2) is True
    assert minimized_state("normal", 6) is True
    assert minimized_state("withdrawn", 1) is False
    assert minimized_state("normal", 1) is False
    assert minimized_state("normal", None) is False
    import window as window_module

    original = window_module.snapshot
    window_module.snapshot = lambda: {"default_index": 0, "adapters": []}
    root = Tk()
    root.withdraw()
    try:
        win = ShareWindow(root)
        root.geometry("420x280+40+40")
        win.attach_tray()
        if win.tray and win.tray.ready:
            root.deiconify()
            root.update()
            root.iconify()
            deadline = time.time() + 2
            while time.time() < deadline and str(root.state()) != "withdrawn":
                root.update()
                time.sleep(0.05)
            if str(root.state()) != "withdrawn":
                fail("minimize left the window on the taskbar")
            import ctypes
            from ctypes import wintypes

            user = ctypes.windll.user32
            user.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            user.GetAncestor.restype = wintypes.HWND
            user.IsIconic.argtypes = [wintypes.HWND]
            user.IsIconic.restype = wintypes.BOOL
            user.IsWindowVisible.argtypes = [wintypes.HWND]
            user.IsWindowVisible.restype = wintypes.BOOL
            outer = user.GetAncestor(root.winfo_id(), 2)
            if not outer or user.IsIconic(outer) or user.IsWindowVisible(outer):
                fail("minimize left the taskbar button")
        win._show_error("The old error")
        win._busy = False
        win._apply_status({"sharing": False, "ready": True, "phase": "Stopped", "error": ""})
        if str(win.message.cget("text")) != "":
            fail("a finished stop left the error on screen")
        win._show_error("The old error")
        win._apply_status(
            {
                "sharing": True,
                "kind": "wifi",
                "ssid": "Connectite",
                "lines": [],
                "clients": [],
                "error": "",
            }
        )
        if str(win.message.cget("text")) != "":
            fail("a running share left the error on screen")
        if win.button.cget("text") != "Stop sharing":
            fail("the button did not switch to stop")
    finally:
        window_module.snapshot = original
        root.destroy()


def test_start_ignores_the_old_stopped_file():
    import json

    folder = Path(tempfile.mkdtemp())
    status_path = folder / "status.json"
    stale = {"ready": True, "sharing": False, "error": "", "phase": "Stopped", "pid": ""}
    status_path.write_text(json.dumps(stale), encoding="utf-8")
    previous = status_path.read_bytes()
    saved = (service.data_dir, service.engine_listening, service.launch_detached)
    service.data_dir = lambda: folder
    service.engine_listening = lambda: False

    def launch(_extra):
        fresh = {"ready": True, "sharing": True, "error": "", "phase": "Sharing", "pid": 9}
        status_path.write_text(json.dumps(fresh), encoding="utf-8")

    service.launch_detached = launch
    try:
        try:
            service.wait_for_status(timeout=0.6, previous=previous)
            fail("a stopped status was treated as started")
        except ShareError:
            pass
        result = service.start_sharing(default_settings(), folder / "settings.json")
        if not result.get("sharing"):
            fail("start did not wait for the new status")
        failed = {
            "ready": True,
            "sharing": False,
            "error": "The adapter is off.",
            "phase": "Error",
            "pid": 9,
        }
        status_path.write_text(json.dumps(failed), encoding="utf-8")
        try:
            service.wait_for_status(timeout=1, previous=previous)
            fail("the new error was ignored")
        except ShareError as exc:
            if "adapter" not in str(exc):
                fail("the new error was replaced")
    finally:
        service.data_dir, service.engine_listening, service.launch_detached = saved


def test_stop_and_start_wait():
    seen = {}
    saved = (service.engine_listening, service.send_command, service.launch_detached)
    service.engine_listening = lambda: True
    service.launch_detached = lambda _extra: fail("start launched a second engine")

    def fake(command, timeout=15, **_extra):
        seen[command] = timeout
        return {"sharing": False, "ready": True, "phase": "Stopped", "error": ""}

    service.send_command = fake
    try:
        service.stop_sharing()
        folder = Path(tempfile.mkdtemp())
        service.start_sharing(default_settings(), folder / "settings.json")
    finally:
        service.engine_listening, service.send_command, service.launch_detached = saved
    if seen.get("stop", 0) < 90 or seen.get("start", 0) < 90:
        fail("stop or start gave up while Windows was still working")


def test_adapter_hardware():
    atheros = {
        "kind": "wifi",
        "index": 2,
        "name": "Wi-Fi",
        "description": "Atheros AR9271 Wireless Network Adapter",
        "mac": "00-11-22-1C-5B-12",
        "location": "Port_#0005.Hub_#0002",
        "bus_reported": "USB2.0 WLAN",
        "pnp": r"USB\VID_0CF3&PID_9271\12345",
        "driver_file": "athurx.sys",
        "driver_version": "2.0.0.32",
        "driver_date": "2010-01-04",
        "maker": "Atheros Communications Inc.",
        "speed": "0 bps",
        "status": "Disconnected",
        "radios": "802.11b 802.11g 802.11n",
        "advanced": [
            {"name": "Receive Buffers", "value": "256"},
            {"name": "Transmit Buffers", "value": "256"},
            {"name": "Network Address", "value": ""},
            {"name": "Scan Valid Interval", "value": "60"},
            {"name": "802.11b Preamble", "value": "Long and Short"},
        ],
    }
    assert winnet.chip_name(atheros) == "Atheros AR9271"
    assert winnet.bus_text(atheros) == "USB port 5, hub 2"
    hotspot = winnet.adapter_menu(atheros, "lan")
    assert hotspot.startswith("Wi-Fi hotspot · Atheros AR9271 · USB port 5, hub 2")
    assert "Wi-Fi" in hotspot.split(" · ")
    assert hotspot.endswith("1c:5b:12")
    wan = winnet.adapter_menu(dict(atheros, ssid="Home"), "wan")
    assert wan.startswith("Wi-Fi · Home · Atheros AR9271")
    detail = winnet.adapter_detail(atheros)
    assert "Atheros AR9271 Wireless Network Adapter" in detail
    assert "USB2.0 WLAN" in detail
    assert "USB 0CF3:9271" in detail
    assert "Windows name Wi-Fi" in detail
    assert "athurx.sys" in detail and "2.0.0.32" in detail and "2010-01-04" in detail
    assert "Receive Buffers: 256" in detail
    assert "Scan Valid Interval: 60" in detail
    assert "802.11b Preamble: Long and Short" in detail
    assert "Network Address" not in detail
    assert "0 bps" not in detail
    assert "802.11n" in detail
    twin = dict(atheros, name="Wi-Fi 2", mac="00:11:22:aa:bb:cc", location="Port_#0003.Hub_#0001")
    other = winnet.adapter_menu(twin, "lan")
    assert other != hotspot
    assert "USB port 3, hub 1" in other
    assert "Wi-Fi 2" in other
    assert "aa:bb:cc" in other
    intel = {
        "kind": "ethernet",
        "index": 4,
        "name": "Ethernet 2",
        "description": "Intel(R) Ethernet Connection (2) I219-V",
        "mac": "AA:BB:CC:D7:F7:39",
        "bus": 0,
        "device": 31,
        "function": 6,
        "location": "PCI bus 0, device 31, function 6",
        "bus_reported": "Ethernet Controller",
        "pnp": r"PCI\VEN_8086&DEV_15B8&SUBSYS_86721043&REV_00\3&11583659&0&FE",
        "driver_file": "e1d65x64.sys",
        "driver_version": "12.15.23.8",
        "driver_date": "2016-10-05",
        "maker": "Intel",
        "speed": "1 Gbps",
        "status": "Up",
        "advanced": [
            {"Name": "Flow Control", "Value": "Rx & Tx Enabled"},
            {"Name": "Jumbo Packet", "Value": "Disabled"},
            {"Name": "Locally Administered Address", "Value": ""},
            {"Name": "Speed & Duplex", "Value": "Auto Negotiation"},
        ],
    }
    assert winnet.chip_name(intel) == "Intel I219-V"
    assert winnet.bus_text(intel) == "PCI 0:31.6"
    label = winnet.adapter_menu(intel, "wan")
    assert label.startswith("Ethernet · Intel I219-V · PCI 0:31.6 · Ethernet 2 · d7:f7:39")
    wired = winnet.adapter_detail(intel)
    assert "e1d65x64.sys" in wired
    assert "PCI 8086:15B8" in wired
    assert "Ethernet Controller" not in wired
    assert "Flow Control: Rx & Tx Enabled" in wired
    assert "Jumbo Packet: Disabled" in wired
    assert "Speed & Duplex: Auto Negotiation" in wired
    assert "Locally Administered Address" not in wired
    assert "1 Gbps" in wired
    plain = {"kind": "ethernet", "name": "Office"}
    assert winnet.chip_name(plain) == "Office"
    assert winnet.adapter_menu(plain, "wan") == "Ethernet · Office"
    assert winnet.adapter_menu(plain, "lan") == "Ethernet · Office"
    assert winnet.adapter_menu({"kind": "wifi", "name": "Wireless", "ssid": "Home"}, "lan") == "Wi-Fi hotspot · Wireless"
    assert winnet.chip_name({"description": "Realtek PCIe GbE Family Controller", "name": "Ethernet"}) == "Realtek PCIe GbE"
    assert winnet.chip_name({"description": "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter", "name": "Ethernet 3"}) == "ASIX AX88179"
    assert winnet.bus_text({"location": "PCI bus 2, device 0, function 0"}) == "PCI 2:0.0"
    snap = {"hidden": [intel], "routes": []}
    text = winnet.wan_text(snap, 4)
    assert "Intel I219-V" in text
    assert "PCI 0:31.6" in text
    assert "Ethernet 2" not in text
    started = inspect.getsource(service.Share.start)
    assert started.index("self.lan_chip = chip_name(adapter)") < started.index("_bring_up_wifi")
    share = service.Share()
    share.plan = {}
    share.mode = "wifi"
    share.lan_chip = "Atheros AR9271"
    share.lan_bus = "USB port 5, hub 2"
    share.lan_name = "Local Area Connection* 9"
    found = share.lines()
    assert "LAN       Wi-Fi hotspot · Atheros AR9271 · USB port 5, hub 2" in found
    assert "Local Area Connection* 9" not in "\n".join(found)
    guide = (ROOT / "help.txt").read_text(encoding="utf-8")
    assert "advanced settings" in guide
    from tkinter import Tk

    root = Tk()
    root.withdraw()
    try:
        window = ShareWindow(root)
        window._apply_adapters(
            {
                "default_index": 4,
                "adapters": [intel, atheros],
            }
        )
        assert "wifi:2" in window.target_ids
        assert "ethernet:4" in window.source_ids
        assert any(str(value).startswith("Wi-Fi hotspot · Atheros AR9271") for value in window.target.cget("values"))
        assert any("Intel I219-V" in str(value) for value in window.source.cget("values"))
        window.target.current(window.target_ids.index("ethernet:4"))
        window.source.current(window.source_ids.index("ethernet:4"))
        window._sync()
        assert window.source_info.cget("text") == "Info  ˅"
        assert window.target_info.cget("text") == "Info  ˅"
        assert window.source_detail.winfo_manager() == ""
        assert window.target_detail.winfo_manager() == ""
        assert window.wifi.winfo_manager() == ""
        window.target.current(window.target_ids.index("wifi:2"))
        window._sync()
        assert window.wifi.winfo_manager() == "pack"
        window._toggle_info(window.target_info)
        window._toggle_info(window.source_info)
        assert window.target_info.cget("text") == "Info  ˄"
        assert window.source_info.cget("text") == "Info  ˄"
        assert window.source_detail.winfo_manager() == "pack"
        assert window.target_detail.winfo_manager() == "pack"
        assert "Receive Buffers: 256" in str(window.target_detail.cget("text"))
        assert "athurx.sys" in str(window.target_detail.cget("text"))
        assert "USB port 5, hub 2" in str(window.target_detail.cget("text"))
        assert "Flow Control: Rx & Tx Enabled" in str(window.source_detail.cget("text"))
        assert "e1d65x64.sys" in str(window.source_detail.cget("text"))
        window._toggle_info(window.target_info)
        assert window.target_info.cget("text") == "Info  ˅"
        assert window.target_detail.winfo_manager() == ""
        window._apply_adapters(
            {
                "default_index": 2,
                "adapters": [
                    {"kind": "ethernet", "index": 1, "name": "Office", "ssid": "", "ipv4": ""},
                    {"kind": "wifi", "index": 2, "name": "Wireless", "ssid": "Home", "ipv4": "192.168.1.5"},
                ],
            }
        )
        assert window._source_id() == "wifi:2"
        window._apply_adapters(
            {
                "default_index": 1,
                "adapters": [
                    {"kind": "ethernet", "index": 1, "name": "Office", "ssid": "", "ipv4": ""},
                    {"kind": "wifi", "index": 2, "name": "Wireless", "ssid": "Home", "ipv4": ""},
                ],
            }
        )
        assert "Ethernet · Office" in list(window.source.cget("values"))
        assert "Wi-Fi hotspot · Wireless" in list(window.target.cget("values"))
    finally:
        root.destroy()


def test_window_contract():
    assert CLOSE_STOPS_SHARE is False
    source = inspect.getsource(ShareWindow.on_close)
    assert "destroy" not in source
    assert "_hide_to_tray" in source
    assert "stop_share" not in source
    assert "force_stop" not in source
    hidden = inspect.getsource(ShareWindow._hide_to_tray)
    assert "withdraw" in hidden
    assert "destroy" not in hidden
    quit_source = inspect.getsource(ShareWindow._quit) + inspect.getsource(ShareWindow._quit_worker)
    assert "force_stop" in quit_source
    assert "destroy" in inspect.getsource(ShareWindow._quit_finish)
    clicks = inspect.getsource(TrayIcon._note_click)
    assert "NIN_SELECT" in clicks
    assert "WM_CONTEXTMENU" in clicks
    assert "Shell_NotifyIconW" in inspect.getsource(TrayIcon)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "settings.json"
        settings = default_settings()
        settings["ssid"] = "Lab"
        save_settings(settings, path)
        assert load_settings(path)["ssid"] == "Lab"


def test_tray_icon():
    import ctypes
    from tkinter import Tk

    root = Tk()
    root.withdraw()
    icon = TrayIcon(root)
    try:
        attached = icon.attach()
        if attached:
            icon.set_tip("Connectite is sharing")
        else:
            icon._bind(ctypes.windll.user32, ctypes.windll.shell32, ctypes.windll.kernel32)
            assert icon._create_window(ctypes.windll.kernel32) is True
        ctypes.windll.user32.PostMessageW(icon.hwnd, TrayIcon.WM_TRAY, 0, TrayIcon.NIN_SELECT)
        assert icon.poll() == "open"
        ctypes.windll.user32.PostMessageW(icon.hwnd, TrayIcon.WM_TRAY, 0, TrayIcon.WM_LBUTTONUP)
        assert icon.poll() == "open"
        ctypes.windll.user32.PostMessageW(icon.hwnd, TrayIcon.WM_TRAY, 0, TrayIcon.WM_CONTEXTMENU)
        assert icon.poll()[0] == "menu"
        ctypes.windll.user32.PostMessageW(icon.hwnd, TrayIcon.WM_TRAY, 0, TrayIcon.WM_RBUTTONUP)
        assert icon.poll()[0] == "menu"
        menu = inspect.getsource(ShareWindow._tray_menu)
        assert "Start" in menu and "Stop" in menu
        assert "Help" in menu and "About" in menu and "Update" in menu and "Quit" in menu
    finally:
        icon.remove()
        root.destroy()


def test_protocol_fields_grey():
    from tkinter import Tk

    root = Tk()
    root.withdraw()
    try:
        window = ShareWindow(root)
        for box in (window.ipv4, window.ipv6, window.stay, window.autostart):
            assert "alternate" not in box.state()
        window.sharing = False
        window._busy = False
        stopped = window._tray_menu()
        assert str(stopped.entrycget("Start", "state")) == "normal"
        assert str(stopped.entrycget("Stop", "state")) == "disabled"
        assert str(stopped.entrycget("Update", "state")) == "normal"
        assert str(stopped.entrycget("Quit", "state")) == "normal"
        window.sharing = True
        running = window._tray_menu()
        assert str(running.entrycget("Start", "state")) == "disabled"
        assert str(running.entrycget("Stop", "state")) == "normal"
        window._busy = True
        busy = window._tray_menu()
        assert str(busy.entrycget("Update", "state")) == "disabled"
        assert str(busy.entrycget("Quit", "state")) == "normal"
        window._busy = False
        window.sharing = False
        window.ipv4_on.set(True)
        window.ipv6_on.set(True)
        window._sync()
        window.ipv4_on.set(False)
        window._sync()
        assert str(window.address.cget("state")) == "disabled"
        assert str(window.pool.cget("state")) == "disabled"
        assert str(window.pin_ip.cget("state")) == "disabled"
        assert str(window.pin_button.cget("state")) == "disabled"
        assert str(window.ipv6_choice.cget("state")) == "readonly"
        assert str(window.ipv6_pool.cget("state")) == "readonly"
        assert str(window.dns.cget("state")) == "readonly"
        window.ipv6_on.set(False)
        window._sync()
        assert str(window.ipv6_choice.cget("state")) == "disabled"
        assert str(window.dns.cget("state")) == "disabled"
        window.ipv4_on.set(True)
        window.ipv6_on.set(True)
        window._sync()
        for box in (window.ipv4, window.ipv6, window.stay, window.autostart):
            assert "alternate" not in box.state()
        assert str(window.address.cget("state")) == "readonly"
        assert str(window.ipv6_choice.cget("state")) == "readonly"
        assert str(window.dns.cget("state")) == "readonly"
        assert str(window.pin_ip.cget("state")) == "normal"
        window._apply_adapters({
            "default_index": 1,
            "adapters": [
                {"kind": "ethernet", "index": 1, "name": "Office", "ssid": "", "ipv4": ""},
                {"kind": "wifi", "index": 2, "name": "Wireless", "ssid": "Home", "ipv4": ""},
            ],
        })
        window.target.current(window.target_ids.index("wifi:2"))
        window._sync()
        assert window._target_id() == "wifi:2"
        assert window.wifi.winfo_manager() == "pack"
        window.target.current(window.target_ids.index("ethernet:1"))
        window._sync()
        assert window._target_id() == "ethernet:1"
        assert window.wifi.winfo_manager() == ""
        window._apply_adapters({
            "default_index": 8,
            "adapters": [
                {"kind": "ethernet", "index": 4, "name": "Office", "ssid": "", "ipv4": "", "phone": False},
                {
                    "kind": "ethernet",
                    "index": 8,
                    "name": "Ethernet",
                    "ssid": "",
                    "ipv4": "192.168.42.129",
                    "phone": True,
                    "phone_name": "Pixel 8",
                },
            ],
        })
        assert "ethernet:8" in window.source_ids
        assert "ethernet:8" not in window.target_ids
        assert "Android phone · Pixel 8 · 192.168.42.129" in window.source.cget("values")
        assert window.wifi.winfo_manager() == ""
    finally:
        root.destroy()


def test_winrt_await():
    script = winnet._await_script("'ok'\n")
    assert "AsTask" not in script
    assert "get_Status" not in script
    assert "AwaitAction" in script
    assert "AwaitHotspot" in script
    start = inspect.getsource(winnet.start_hotspot)
    assert "AwaitAction ($manager.ConfigureAccessPointAsync" in start
    assert "AwaitHotspot ($manager.StartTetheringAsync" in start
    assert "NetworkOperatorTetheringOperationResult" not in start
    stop = inspect.getsource(winnet.stop_hotspot)
    assert "AwaitHotspot ($manager.StopTetheringAsync" in stop
    result = winnet.run_ps(
        winnet._WINRT_AWAIT
        + r"""
$asOp = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsAsyncOperation' -and $_.IsGenericMethodDefinition -and $_.GetParameters().Count -eq 1
})[0].MakeGenericMethod([string])
$op = $asOp.Invoke($null, @([System.Threading.Tasks.Task]::FromResult('notepad.exe')))
$got = Await $op ([string])
if ($got -ne 'notepad.exe') { throw 'WinRT await returned the wrong result.' }
$asAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsAsyncAction' -and $_.GetParameters().Count -eq 1
})[0]
$action = $asAction.Invoke($null, @([System.Threading.Tasks.Task]::CompletedTask))
AwaitAction $action
'ok'
"""
    )
    if result != "ok":
        fail(result)


def test_android_phone():
    assert winnet.android_phone_name("rndis_host", "18d1", "Google", "Pixel 8") == "Pixel 8"
    assert winnet.android_phone_name("cdc_ncm", "18d1", "Google", "Pixel 8") == "Pixel 8"
    assert winnet.android_phone_name("cdc_ncm", "04e8", "samsung", "SAMSUNG_Android") == "SAMSUNG"
    assert winnet.android_phone_name("rndis_host", "", "", "") == "Android phone"
    assert winnet.android_phone_name("cdc_ncm", "1234", "Android", "Android") == "Android phone"
    assert winnet.android_phone_name("cdc_ether", "0b95", "ASIX", "AX88179") == ""
    assert winnet.android_phone_name("cdc_ncm", "0bda", "Realtek", "USB 10/100 LAN") == ""
    assert winnet.android_phone_name("cdc_ether", "1111", "Acme", "USB Gigabit Ethernet") == ""
    assert winnet.android_phone_name("cdc_ncm", "1234", "Acme", "Dock") == ""
    assert winnet.android_phone_name("e1000e", "", "", "") == ""
    pixel = winnet.android_phone_from_windows(
        r"\SystemRoot\System32\drivers\usb8023.sys",
        r"USB\VID_18D1&PID_4EE4\ABC",
        "Remote NDIS Compatible Device",
        "Microsoft",
        "Pixel 8",
    )
    assert pixel == "Pixel 8"
    generic = winnet.android_phone_from_windows(
        r"\SystemRoot\System32\drivers\usb8023.sys",
        r"USB\VID_04E8&PID_6864\ABC",
        "Remote NDIS Compatible Device",
        "Microsoft",
        "Remote NDIS Compatible Device",
    )
    assert generic == "Android phone"
    dongle = winnet.android_phone_from_windows(
        r"\SystemRoot\System32\drivers\rtux64w10.sys",
        r"USB\VID_0BDA&PID_8153\1",
        "Realtek USB GbE Family Controller",
        "Realtek",
        "Realtek USB GbE Family Controller",
    )
    assert dongle == ""
    wired = winnet.android_phone_from_windows(
        r"\SystemRoot\system32\DRIVERS\e1d65x64.sys",
        r"PCI\VEN_8086&DEV_15B8\1",
        "Intel(R) Ethernet Connection",
        "Intel",
        "Intel(R) Ethernet Connection",
    )
    assert wired == ""
    snap = {
        "hidden": [
            {
                "index": 8,
                "kind": "ethernet",
                "name": "Ethernet",
                "ssid": "",
                "ipv4": "192.168.42.129",
                "phone": True,
                "phone_name": "Pixel 8",
            }
        ],
        "routes": [{"index": 8, "gateway": "192.168.42.129"}],
    }
    assert winnet.wan_text(snap, 8) == "Android phone · Pixel 8 192.168.42.129 via 192.168.42.129"


def test_update_release():
    assert update.parse_version("v0.8.7") == (0, 8, 7)
    assert update.version_is_newer("v0.8.8", "v0.8.7")
    assert not update.version_is_newer("v0.8.7", "v0.8.7")
    assert not update.version_is_newer("not-a-version", "v0.8.7")
    good = "https://github.com/owenjbrady/connectite-windows/releases/download/v0.8.7/Connectite-Setup.exe"
    assert update.release_url_allowed(good)
    assert update.release_url_allowed(update.RELEASE_API)
    assert not update.release_url_allowed(good.replace("https://", "http://"))
    assert not update.release_url_allowed("https://evil.example/Connectite-Setup.exe")
    assert not update.release_url_allowed(
        "https://github.com/owenjbrady/connectite-windows/releases/download/v0.8.7/other.exe"
    )
    digest = "ab" * 32
    payload = [
        {
            "draft": True,
            "tag_name": "v9.0.0",
            "assets": [
                {
                    "name": "Connectite-Setup.exe",
                    "browser_download_url": good.replace("v0.8.7", "v9.0.0"),
                    "digest": "sha256:" + digest,
                }
            ],
        },
        {
            "draft": False,
            "prerelease": True,
            "tag_name": "v0.8.7",
            "assets": [
                {
                    "name": "Connectite-Setup.exe",
                    "browser_download_url": good,
                    "digest": "sha256:" + digest,
                }
            ],
        },
        {
            "draft": False,
            "tag_name": "v0.8.6",
            "assets": [
                {
                    "name": "Connectite-Setup.exe",
                    "browser_download_url": good.replace("v0.8.7", "v0.8.6"),
                    "digest": "sha256:" + ("cd" * 32),
                }
            ],
        },
    ]
    version, url, found = update.choose_release(payload)
    assert version == "v0.8.7"
    assert url == good
    assert found == digest
    body = b"MZ" + (b"x" * 80)
    update.check_download(body, hashlib.sha256(body).hexdigest())
    try:
        update.check_download(body, digest)
    except update.UpdateError:
        pass
    else:
        fail("a mismatched download was accepted")
    try:
        update.check_download(b"!<arch>\n" + (b"x" * 80), digest)
    except update.UpdateError:
        pass
    else:
        fail("a package was accepted as a setup program")
    assert update.install_mode(ROOT) == "source"
    install_dir_source = inspect.getsource(update._install_dir)
    assert "import setup" not in install_dir_source
    assert "from setup" not in install_dir_source
    assert update._install_dir() == setup.install_dir()
    with tempfile.TemporaryDirectory() as folder:
        app = Path(folder) / "Connectite"
        app.mkdir()
        other = Path(folder) / "source"
        other.mkdir()
        assert update.install_mode(app, installed=app) == "installed"
        assert update.install_mode(other, installed=app) == "source"
    halt = inspect.getsource(service.halt_engine)
    assert "--engine" in halt
    assert "connectite.py" in halt
    assert "restore_saved" in halt
    assert "force_stop" in inspect.getsource(ShareWindow._quit_worker)


def test_taskbar_icon():
    import ctypes
    import sys
    from ctypes import wintypes

    source = inspect.getsource(window_module.main)
    assert source.index("use_taskbar_icon") < source.index("Tk()")
    window_module.use_taskbar_icon()
    shell32 = ctypes.windll.shell32
    shell32.GetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.POINTER(ctypes.c_wchar_p)]
    shell32.GetCurrentProcessExplicitAppUserModelID.restype = ctypes.HRESULT
    found = ctypes.c_wchar_p()
    shell32.GetCurrentProcessExplicitAppUserModelID(ctypes.byref(found))
    assert found.value == window_module.APP_USER_MODEL_ID
    if found:
        ctypes.windll.ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ctypes.windll.ole32.CoTaskMemFree(found)
    with tempfile.TemporaryDirectory() as folder:
        link = Path(folder) / "Connectite.lnk"
        setup._run_powershell(
            "$shell = New-Object -ComObject WScript.Shell\n"
            f"$link = $shell.CreateShortcut('{setup._ps_quote(link)}')\n"
            f"$link.TargetPath = '{setup._ps_quote(sys.executable)}'\n"
            "$link.Save()\n"
        )
        setup.set_shortcut_app_id(link, window_module.APP_USER_MODEL_ID)
        assert setup.read_shortcut_app_id(link) == window_module.APP_USER_MODEL_ID
    assert "set_shortcut_app_id" in inspect.getsource(setup.write_shortcuts)
    from tkinter import Tk

    root = Tk()
    root.withdraw()
    try:
        share = ShareWindow(root)
        root.update_idletasks()
        share._use_icon()
        outer = share._outer_hwnd()
        assert outer
        user = ctypes.windll.user32
        user.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user.SendMessageW.restype = ctypes.c_ssize_t
        assert user.SendMessageW(outer, 0x007F, 1, 0)
    finally:
        root.destroy()


def test_installer_contract():
    root = Path(__file__).resolve().parents[1]
    for name in setup.FILES:
        assert (root / name).is_file(), name
        assert not name.startswith("test")
    script = setup.uninstall_script(Path(r"C:\Users\example\AppData\Local\Programs\Connectite"))
    for name in setup.FILES:
        assert name in script
    assert "ProgramData" not in script
    assert "Roaming\\Connectite" not in script
    assert "taskkill" not in script.lower()
    assert "stop_share" not in script.lower()
    assert "/quiet" in script
    assert "Settings stay on this computer." in script
    assert script.index("MsgBox") < script.index("CopyFile")
    runs = [line.strip() for line in script.splitlines() if "shell.Run" in line]
    assert len(runs) == 2
    assert any("//B" in line and "/quiet" in line for line in runs)
    assert any("//B" not in line and "/go" in line for line in runs)
    registered = inspect.getsource(setup.write_uninstall_key)
    assert 'wscript.exe "{vbs}"' in registered
    assert 'wscript.exe //B "{vbs}"\',' not in registered
    for function in (winnet.run_ps, winnet._run, winnet._hidden, service.publish_status, lock_to_user):
        assert "CREATE_NO_WINDOW" in inspect.getsource(function)


def test_wheel_scrolls_the_window():
    from tkinter import Listbox, Text, Toplevel, Tk

    root = Tk()
    root.withdraw()
    try:
        share = ShareWindow(root)
        root.withdraw()
        share.source["values"] = ("Alpha", "Beta", "Gamma")
        share.source.current(0)
        share.source.event_generate("<MouseWheel>", delta=-120)
        root.update()
        assert share.source.current() == 0
        for index in range(30):
            share.tree.insert("", "end", values=(f"Device {index}", "", ""))
        share.tree.yview_moveto(0)
        share.tree.event_generate("<MouseWheel>", delta=-120)
        root.update()
        assert share.tree.yview()[0] == 0
        popdown = Toplevel(root, class_="ComboboxPopdown")
        popdown.withdraw()
        listed = Listbox(popdown)
        for index in range(30):
            listed.insert("end", str(index))
        listed.yview_moveto(0)
        listed.event_generate("<MouseWheel>", delta=-120)
        root.update()
        assert listed.yview()[0] == 0
        share.canvas.configure(scrollregion=(0, 0, 10, 4000), yscrollincrement=40)
        share.canvas.yview_moveto(0)
        event = type("Wheel", (), {})()
        event.widget = share.source
        event.delta = -120
        assert share._on_mousewheel(event) == "break"
        assert share.canvas.yview()[0] > 0
        event.widget = listed
        before = share.canvas.yview()[0]
        assert share._on_mousewheel(event) == "break"
        assert share.canvas.yview()[0] > before
        help_window = Toplevel(root)
        help_window.withdraw()
        text = Text(help_window, height=4)
        text.insert("1.0", "line\n" * 80)
        text.yview_moveto(0)
        before = share.canvas.yview()[0]
        event.widget = text
        assert share._on_mousewheel(event) is None
        assert share.canvas.yview()[0] == before
        text.event_generate("<MouseWheel>", delta=-120)
        root.update()
        assert share.canvas.yview()[0] == before
        assert "tk::MouseWheel" in root.bind_class("Text", "<MouseWheel>")
        share._restore_wheel()
        assert "ttk::combobox::Scroll" in root.bind_class("TCombobox", "<MouseWheel>")
    finally:
        root.destroy()


def test_update_dialog():
    from tkinter import Tk

    root = Tk()
    root.withdraw()
    notes = []
    errors = []
    real_info = window_module.messagebox.showinfo
    real_error = window_module.messagebox.showerror
    real_mode = update.install_mode
    try:
        share = ShareWindow(root)
        root.withdraw()
        window_module.messagebox.showinfo = lambda title, text, **_kwargs: notes.append((title, text))
        window_module.messagebox.showerror = lambda title, text, **_kwargs: errors.append((title, text))
        update.install_mode = lambda *_args, **_kwargs: "source"
        share._on_update()
        assert notes and "source folder" in notes[-1][1]
        assert share._updating is False
        notes.clear()
        share._update_checked("", APP_VERSION, "", "")
        assert notes and "already the latest" in notes[-1][1]
        assert share._busy is False
        share._update_checked("Couldn't reach GitHub.", "", "", "")
        assert errors and "Couldn't reach GitHub." in errors[-1][1]
        share._update_installed("The update did not finish.")
        assert any("did not finish" in text for _title, text in errors)
        errors.clear()

        def broken_mode(*_args, **_kwargs):
            raise RuntimeError("setup missing")

        update.install_mode = broken_mode
        share._on_update()
        assert errors and "could not start" in errors[-1][1].lower()
        assert "setup missing" in errors[-1][1]
        assert share._busy is False
    finally:
        update.install_mode = real_mode
        window_module.messagebox.showinfo = real_info
        window_module.messagebox.showerror = real_error
        root.destroy()


def test_nat_fallback():
    import subprocess
    import winnet

    assert winnet.nat_class_missing("New-NetNat : Invalid class\nHRESULT 0x80041010,New-NetNat")
    assert winnet.nat_class_missing("Provider load failure")
    assert not winnet.nat_class_missing("That prefix overlaps an existing NAT.")
    assert winnet.ics_prefix_error("10.42.0.1/24") == ""
    assert "/24" in winnet.ics_prefix_error("10.42.0.1/16")
    script = winnet.connection_sharing_script(4, 12, "start")
    assert "HNetCfg.HNetShare" in script
    assert "EnableSharing($want)" in script
    assert "$wanIndex = 4" in script
    assert "$lanIndex = 12" in script
    assert "New-NetNat" not in script
    stopped = winnet.connection_sharing_script(4, 12, "stop")
    assert "DisableSharing" in stopped
    assert "New-NetNat" not in stopped
    try:
        winnet.connection_sharing_script("4;whoami", 12, "start")
    except ShareError:
        pass
    else:
        fail("a bad adapter index was accepted")
    engage = inspect.getsource(service.Share._engage_nat)
    assert 'dhcp_owner = "windows"' in engage
    assert "ics_wan_index" in engage
    assert "ics_wan_index" in inspect.getsource(winnet.restore_saved)
    started = inspect.getsource(service.Share.start)
    assert "address_ready(self.lan_index, self.gateway)" in started
    dns = inspect.getsource(service.Share._open_dns)
    assert 'dhcp_owner != "windows"' in dns
    for body in (script, stopped):
        path = Path(tempfile.mktemp(suffix=".ps1"))
        path.write_text(body, encoding="utf-8")
        try:
            done = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$null, [ref]$e); if ($e) { $e | Out-String; exit 1 }"
                    % str(path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
        finally:
            path.unlink(missing_ok=True)
        if done.returncode != 0:
            fail(done.stdout or done.stderr or "the sharing script did not parse")


def test_security_and_protocol_hardening():
    import shutil

    # 1. DNS compression pointer loop must not trigger RecursionError.
    loop_pkt = struct.pack("!HHHHHH", 0x1111, 0x0100, 1, 0, 0, 0) + b"\xC0\x0C" + struct.pack("!HH", 1, 1)
    decoded = landns.decode_query(loop_pkt)
    assert decoded is not None and decoded["name"] == ""

    # 2. Unknown external .in-addr.arpa queries must be forwarded (return None),
    #    while gateway/pinned PTR records still resolve locally.
    records = landns.local_records(
        "10.42.0.1",
        "fd42:4242:4242::1",
        [{"mac": "02:11:22:33:44:55", "ip": "10.42.0.50", "name": "asus"}],
    )
    assert landns.local_reply(dns_query("1.0.42.10.in-addr.arpa", qtype=12), records) is not None
    assert landns.local_reply(dns_query("50.0.42.10.in-addr.arpa", qtype=12), records) is not None
    assert landns.local_reply(dns_query("8.8.8.8.in-addr.arpa", qtype=12), records) is None

    # 3. DHCPDECLINE quarantines the conflicting IP; malformed hlen != 6 is ignored safely.
    server = dhcp4.Server("10.42.0.1", 24, "10.42.0.10", "10.42.0.20", ["10.42.0.1"])
    first_offer = server.handle(dhcp4.build_discover("02:aa:00:00:00:11"), 0)
    first_ip = yiaddr(first_offer)
    assert first_ip == "10.42.0.10"
    decline = dhcp4.build_client("02:aa:00:00:00:11", dhcp4.DECLINE, requested=first_ip, server_id="10.42.0.1")
    assert server.handle(decline, 0) is None
    second_offer = server.handle(dhcp4.build_discover("02:aa:00:00:00:12"), 0)
    assert yiaddr(second_offer) != first_ip

    short_hlen = bytearray(dhcp4.build_discover("02:aa:00:00:00:13"))
    short_hlen[2] = 2
    assert server.handle(bytes(short_hlen), 0) is None

    # 4. start_sharing passes --settings to the elevated engine for UAC profile consistency.
    folder = Path(tempfile.mkdtemp())
    captured = []
    saved = (service.engine_listening, service.launch_detached, service.wait_for_status)
    try:
        service.engine_listening = lambda: False
        service.launch_detached = lambda extra: captured.append(extra)
        service.wait_for_status = lambda **_kwargs: {"sharing": True}
        settings_file = folder / "settings.json"
        service.start_sharing(default_settings(), settings_file)
        assert captured and "--settings" in captured[0] and str(settings_file) in captured[0]
        token = service.ensure_token(folder)
        assert (folder / "token").read_text(encoding="utf-8").strip() == token
    finally:
        service.engine_listening, service.launch_detached, service.wait_for_status = saved
        shutil.rmtree(folder, ignore_errors=True)

    # 5. Setup.cs allows Python 3.11+ and APP_VERSION is single-sourced.
    root = Path(__file__).resolve().parents[1]
    setup_cs = (root / "installer" / "Setup.cs").read_text(encoding="utf-8")
    assert "new Version(3, 11)" in setup_cs
    import connectite as cli_entry
    assert cli_entry.APP_VERSION == setup.APP_VERSION == APP_VERSION

    # 6. Win32 fast paths and DNS-over-TCP local reply.
    import socket
    import threading
    import time
    import winnet

    assert winnet._kind("", "", "MediaTek WLAN Adapter") == "wifi"
    assert winnet._kind("", "", "Generic Network Card", if_type=71) == "wifi"
    t0 = time.perf_counter()
    snap = winnet.snapshot()
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert isinstance(snap.get("adapters"), list)
    assert elapsed_ms < 2000, f"snapshot took {elapsed_ms:.0f}ms"
    onlink, delegated = winnet.ipv6_routes(0)
    assert isinstance(onlink, list) and isinstance(delegated, list)
    assert isinstance(winnet.link_local(1), str)
    assert isinstance(winnet.battery_line(), str)

    share = service.Share()
    share.records = records
    left, right = socket.socketpair()
    try:
        q = dns_query("connectite.lan")
        t = threading.Thread(target=share._serve_dns_tcp, args=(right, []), daemon=True)
        t.start()
        left.sendall(struct.pack("!H", len(q)) + q)
        hdr = service._recv_exact(left, 2)
        assert len(hdr) == 2
        rlen = struct.unpack("!H", hdr)[0]
        payload = service._recv_exact(left, rlen)
        assert len(payload) == rlen
        assert ipaddress.IPv4Address("10.42.0.1").packed in payload
        t.join(timeout=2)
    finally:
        left.close()
        right.close()

    # 7. stop_nat skips ICS STA teardown when nat_kind == 'winnat'.
    calls = []
    real_run_ps = winnet.run_ps
    try:
        winnet.run_ps = lambda body, **_kw: calls.append(body) or "ok"
        winnet.stop_nat(4, 12, nat_kind="winnat")
        assert len(calls) == 1
        winnet.stop_nat(4, 12, nat_kind="ics")
        assert len(calls) == 3
    finally:
        winnet.run_ps = real_run_ps

    # 8. wait_for_broadcast_adapter finds a pre-existing virtual adapter that transitions to Up.
    real_snap = winnet.snapshot
    real_sleep = winnet.time.sleep
    try:
        winnet.time.sleep = lambda _s: None
        winnet.snapshot = lambda: {
            "hidden": [
                {"index": 4, "name": "Ethernet 2", "description": "Intel", "status": "Up", "kind": "ethernet", "virtual": False},
                {"index": 6, "name": "Local Area Connection* 9", "description": "Microsoft Hosted Network Virtual Adapter", "status": "Disconnected", "kind": "", "virtual": True},
                {"index": 46, "name": "Local Area Connection* 10", "description": "Microsoft Wi-Fi Direct Virtual Adapter", "status": "Up", "kind": "", "virtual": True},
            ]
        }
        picked = winnet.wait_for_broadcast_adapter({4})
        assert picked is not None and picked["index"] == 46
    finally:
        winnet.snapshot = real_snap
        winnet.time.sleep = real_sleep

    # 9. Status HTTP uses 53902/fallback (never stalls on port 80/8080), caches DNS answers,
    #    and multicore RSS/RSC tuning scripts parse cleanly and restore on stop.
    import subprocess

    page_share = service.Share()
    page_share.gateway = "127.0.0.1"
    page_share.records = records
    blocker = socket.socket()
    try:
        blocker.bind(("127.0.0.1", 53902))
        blocker.listen(1)
        page_share._open_http()
        assert page_share.http_sockets
        assert page_share.http_port not in {80, 8080, 53902}
        assert page_share.page_error == ""
        assert any(f":{page_share.http_port}/" in line for line in page_share.lines())
    except OSError:
        page_share._open_http()
        assert page_share.http_sockets
        assert page_share.http_port not in {80, 8080}
    finally:
        blocker.close()
        page_share._close_sockets()

    fake_reply = (
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + landns._labels("example.com")
        + struct.pack("!HH", 1, 1)
        + landns._answer("example.com", 1, socket.inet_aton("93.184.216.34"), ttl=60)
    )
    q1 = dns_query("example.com")
    q2 = struct.pack("!H", 0xBEEF) + q1[2:]
    page_share._dns_cache_put(q1, fake_reply)
    cached = page_share._dns_cache_get(q2)
    assert cached is not None and cached[:2] == q2[:2] and cached[2:] == fake_reply[2:]

    service._boost_process_performance()
    assert "nic_tuning" in inspect.getsource(winnet.restore_saved)
    tune_ps = winnet.multicore_tuning_script(["Ethernet 2", "Wi-Fi"])
    restore_ps = "\n".join(winnet.restore_nic_tuning_lines([{"name": "Wi-Fi", "rss": True, "rsc4": True, "rsc6": False}]))
    for ps_body in (tune_ps, restore_ps):
        p = Path(tempfile.mktemp(suffix=".ps1"))
        p.write_text(ps_body, encoding="utf-8")
        try:
            done = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$null, [ref]$e); if ($e) { $e | Out-String; exit 1 }"
                    % str(p),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert done.returncode == 0, done.stdout or done.stderr
        finally:
            p.unlink(missing_ok=True)

    # 10. QR generator, live throughput rate, hotspot note, autoconfig restore, and UI polish.
    import qr
    from tkinter import Tk

    wifi_str = qr.wifi_payload("Cafe;AP", "secret\\pw", "wpa2")
    assert wifi_str == r"WIFI:T:WPA;S:Cafe\;AP;P:secret\\pw;;"
    mat = qr.encode_matrix(wifi_str)
    n = len(mat)
    assert n >= 21 and all(len(r) == n for r in mat)
    assert mat[0][0] and mat[6][6] and not mat[1][1]
    assert qr._rs_remainder([10, 20, 30] + qr._rs_remainder([10, 20, 30], 10), 10) == [0] * 10
    assert format_rate(1_500_000) == "1.5 Mbps"
    assert "autoconfig_iface" in inspect.getsource(winnet.restore_saved)

    page_share.speed_note = "Legacy 54 Mbps Hosted Network (driver 802.11g cap)"
    assert any("54 Mbps" in line for line in page_share.lines())

    ui_root = Tk()
    ui_root.withdraw()
    try:
        ui_win = ShareWindow(ui_root)
        assert not hasattr(ui_win, "channel")
        assert not hasattr(ui_win, "_refill_channels")
        assert str(ui_win.password.cget("show")) == "\u2022"
        assert str(ui_win.password_toggle.cget("text")) == "Show"
        ui_win._toggle_password()
        assert str(ui_win.password.cget("show")) == ""
        assert str(ui_win.password_toggle.cget("text")) == "Hide"
        ui_win._lock(True)
        assert str(ui_win.password.cget("state")) == "disabled"
        assert str(ui_win.password_toggle.cget("state")) == "normal"
        ui_win._toggle_password()
        assert str(ui_win.password.cget("show")) == "\u2022"
        assert str(ui_win.password_toggle.cget("text")) == "Show"
        ui_win._lock(False)
        ui_win.security.current([k for k, _ in window_module.SECURITY_OPTIONS].index("wpa3"))
        ui_win._sync()
        assert "WPA2 Personal" in str(ui_win.wifi_note.cget("text"))
        ui_win._toggle_password()
        assert str(ui_win.password.cget("show")) == ""
        ui_win.security.current([k for k, _ in window_module.SECURITY_OPTIONS].index("open"))
        ui_win._sync()
        assert str(ui_win.password.cget("show")) == "\u2022"
        assert str(ui_win.password_toggle.cget("text")) == "Show"
        assert ui_win.qr_button.winfo_manager() == "pack"
        ui_win._apply_status({"sharing": True, "kind": "wifi", "ssid": "Lab", "lines": [], "clients": [], "page_url": "http://192.168.137.1:53902/"})
        assert ui_win.page_link.winfo_manager() == "pack"
        assert "53902" in str(ui_win.page_link.cget("text"))
        ui_win._apply_status({"sharing": False})
        assert ui_win.page_link.winfo_manager() == ""

        # 11. Hot-plug updates add new adapters, remove unplugged ones, keep disconnected adapters out of WAN,
        #     and only show Broadcast network when a Wi-Fi adapter is selected as LAN.
        assert ui_win.wifi.winfo_manager() == ""
        ui_win._apply_adapters({
            "default_index": 4,
            "adapters": [
                {"kind": "ethernet", "index": 4, "name": "Ethernet 2", "status": "Up", "ipv4": "192.168.1.43"},
                {"kind": "wifi", "index": 15, "name": "Wi-Fi", "status": "Disconnected", "ipv4": ""},
            ],
        })
        assert "ethernet:4" in ui_win.source_ids
        assert "wifi:15" not in ui_win.source_ids
        assert "wifi:15" in ui_win.target_ids
        assert ui_win.wifi.winfo_manager() == ""
        ui_win.target.current(ui_win.target_ids.index("wifi:15"))
        ui_win._sync()
        assert ui_win.wifi.winfo_manager() == "pack"
        ui_win._apply_adapters({
            "default_index": 4,
            "adapters": [
                {"kind": "ethernet", "index": 4, "name": "Ethernet 2", "status": "Up", "ipv4": "192.168.1.43"},
                {"kind": "ethernet", "index": 19, "name": "Ethernet 5", "status": "Up", "ipv4": "192.168.42.9", "phone": True, "phone_name": "Pixel"},
            ],
        })
        assert "ethernet:19" in ui_win.source_ids
        assert "wifi:15" not in ui_win.target_ids
        assert ui_win.wifi.winfo_manager() == ""
    finally:
        ui_root.destroy()

    assert winnet._pnp_present(r"USB\VID_0000&PID_0000\MISSING_999999") is False
    snap_live = winnet._win32_snapshot()
    assert snap_live is None or isinstance(snap_live.get("adapters"), list)

    # 12. _open_http recovers cleanly from WinError 10049 on tentative LAN IPs.
    tentative = service.Share()
    tentative.gateway = "10.99.99.1"
    tentative.lan_index = 42
    real_addr_ready = service.address_ready
    try:
        service.address_ready = lambda *_args, **_kw: True
        tentative._open_http()
        assert tentative.http_sockets
        assert tentative.page_error == ""
        assert tentative.http_port in set(service.STATUS_HTTP_PORTS) or tentative.http_port > 0
    finally:
        service.address_ready = real_addr_ready
        tentative._close_sockets()

    # 13. DPAPI password storage, legacy cleartext migration, and env-based hotspot passphrase.
    import json

    secret = "Super$ecret-WiFi!2026"
    token = protect_secret(secret)
    assert token.startswith("dpapi:")
    assert secret not in token
    assert unprotect_secret(token) == secret
    assert protect_secret("") == ""
    assert unprotect_secret("") == ""

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = Path(tmpdir) / "settings.json"
        cfg = default_settings()
        cfg["ssid"] = "PrivateNet"
        cfg["password"] = secret
        save_settings(cfg, cfg_path)
        raw_text = cfg_path.read_text(encoding="utf-8")
        assert secret not in raw_text
        raw_obj = json.loads(raw_text)
        assert "password" not in raw_obj
        assert "channel" not in raw_obj
        assert str(raw_obj.get("password_protected") or "").startswith("dpapi:")
        loaded = load_settings(cfg_path)
        assert loaded["password"] == secret

        # Legacy cleartext password is read and immediately migrated to DPAPI on disk.
        legacy_path = Path(tmpdir) / "legacy.json"
        legacy_secret = "OldCleartextPass88"
        legacy_path.write_text(
            json.dumps({"ssid": "LegacyNet", "password": legacy_secret, "band": "auto", "channel": "36"}),
            encoding="utf-8",
        )
        migrated = load_settings(legacy_path)
        assert migrated["password"] == legacy_secret
        assert migrated["band"] == "a"
        migrated_raw = legacy_path.read_text(encoding="utf-8")
        assert legacy_secret not in migrated_raw
        assert "password_protected" in json.loads(migrated_raw)

        # Unreadable DPAPI blob fails safely on load and produces a clear ShareError on start.
        bad_path = Path(tmpdir) / "bad.json"
        bad_path.write_text(
            json.dumps({"target": "wifi:2", "security": "wpa2", "password_protected": "dpapi:AAAA"}),
            encoding="utf-8",
        )
        bad_loaded = load_settings(bad_path)
        assert bad_loaded["password"] == ""
        assert bad_loaded.get("_password_unreadable") is True
        expect_error(lambda: share_plan(bad_loaded), "unreadable password was accepted")

    hotspot_src = inspect.getsource(winnet.start_hotspot)
    assert "$env:CONNECTITE_HOTSPOT_PASS" in hotspot_src
    assert "safe_pass" not in hotspot_src


def main():
    test_addresses()
    test_ipv6_choices()
    test_pins_and_wifi()
    test_dhcp_and_dns()
    test_portrait_and_start_button()
    test_minimize_hides_and_errors_clear()
    test_start_ignores_the_old_stopped_file()
    test_stop_and_start_wait()
    test_adapter_hardware()
    test_window_contract()
    test_tray_icon()
    test_protocol_fields_grey()
    test_winrt_await()
    test_android_phone()
    test_update_release()
    test_taskbar_icon()
    test_installer_contract()
    test_wheel_scrolls_the_window()
    test_update_dialog()
    test_nat_fallback()
    test_security_and_protocol_hardening()
    print("ok")


if __name__ == "__main__":
    main()
