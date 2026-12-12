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
    save_settings,
    share_plan,
    wan_iface,
)
import window as window_module
from window import APP_VERSION, ShareWindow, TrayIcon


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
        assert icon.attach() is True
        icon.set_tip("Connectite is sharing")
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
[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime] | Out-Null
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync('C:\Windows\notepad.exe')) ([Windows.Storage.StorageFile])
if ($file.Name -ne 'notepad.exe') { throw 'WinRT await returned the wrong file.' }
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


def main():
    test_addresses()
    test_ipv6_choices()
    test_pins_and_wifi()
    test_dhcp_and_dns()
    test_window_contract()
    test_tray_icon()
    test_protocol_fields_grey()
    test_winrt_await()
    test_android_phone()
    test_update_release()
    test_installer_contract()
    test_wheel_scrolls_the_window()
    test_update_dialog()
    print("ok")


if __name__ == "__main__":
    main()
