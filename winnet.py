"""Reads adapters and applies the Windows network changes.

Read-only calls work without administrator rights. Sharing calls do not.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import tempfile
import time
import winreg
from pathlib import Path

import ipaddress

from netlogic import ShareError, normalize_mac

HIDE = (
    "tap-windows",
    "tap-nord",
    "nordlynx",
    "openvpn",
    "wan miniport",
    "bluetooth",
    "loopback",
    "kernel debug",
    "wsl",
    "hyper-v",
    "vethernet",
    "virtualbox",
    "vmware",
    "wi-fi direct",
    "wifi direct",
    "hosted network",
)
# USB idVendor values for handsets. Dongle vendors stay ordinary Ethernet.
_PHONE_VENDORS = frozenset(
    {
        "18d1",  # Google
        "04e8",  # Samsung
        "22b8",  # Motorola
        "0bb4",  # HTC
        "2717",  # Xiaomi
        "2a70",  # OnePlus
        "22d9",  # OPPO
        "2d95",  # vivo
        "0fce",  # Sony
        "1004",  # LG
        "04c5",  # Fujitsu
        "04dd",  # Sharp
    }
)
_NIC_VENDORS = frozenset(
    {
        "0b95",  # ASIX
        "0bda",  # Realtek
        "0fe6",  # Davicom
        "9710",  # MosChip
        "2357",  # TP-Link
        "2001",  # D-Link
        "13b1",  # Linksys
        "0846",  # Netgear
        "0df6",  # Sitecom
        "07a6",  # ADMtek
        "7392",  # Edimax
    }
)
_PHONE_GENERIC = frozenset({"", "android", "rndis", "ncm", "linux", "gadget", "usb", "microsoft", "windows"})
_NOT_A_PHONE = re.compile(r"ethernet|gigabit|\blan\b|dock|adapter|ax881|rtl815", re.I)
_GENERIC_PHONE_TEXT = re.compile(
    r"remote ndis|rndis|compatible device|usb ethernet|cdc|ncm|gadget|network adapter",
    re.I,
)
SCOPE_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters"
STATE_NAME = "state.json"

_PNP_CACHE = {}
_DRIVER_CACHE = {"key": None, "rows": []}
_IPHLP_STATE = {}


def _iphlp_structures():
    """Lazily define Win32 iphlpapi ctypes bindings for sub-millisecond queries."""
    cached = _IPHLP_STATE.get("api")
    if cached is not None:
        return cached
    import ctypes
    from ctypes import wintypes

    iphlp = ctypes.WinDLL("iphlpapi")
    if_max_str = 256
    if_max_phys = 32

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.ULONG),
            ("Data2", wintypes.USHORT),
            ("Data3", wintypes.USHORT),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class SOCKADDR_IN(ctypes.Structure):
        _fields_ = [
            ("sin_family", wintypes.USHORT),
            ("sin_port", wintypes.USHORT),
            ("sin_addr", ctypes.c_ubyte * 4),
            ("sin_zero", ctypes.c_ubyte * 8),
        ]

    class SOCKADDR_IN6(ctypes.Structure):
        _fields_ = [
            ("sin6_family", wintypes.USHORT),
            ("sin6_port", wintypes.USHORT),
            ("sin6_flowinfo", wintypes.ULONG),
            ("sin6_addr", ctypes.c_ubyte * 16),
            ("sin6_scope_id", wintypes.ULONG),
        ]

    class SOCKADDR_INET(ctypes.Union):
        _fields_ = [
            ("Ipv4", SOCKADDR_IN),
            ("Ipv6", SOCKADDR_IN6),
            ("si_family", wintypes.USHORT),
        ]

    class IP_ADDRESS_PREFIX(ctypes.Structure):
        _fields_ = [("Prefix", SOCKADDR_INET), ("PrefixLength", ctypes.c_uint8)]

    class MIB_IF_ROW2(ctypes.Structure):
        _fields_ = [
            ("InterfaceLuid", ctypes.c_uint64),
            ("InterfaceIndex", wintypes.ULONG),
            ("InterfaceGuid", GUID),
            ("Alias", ctypes.c_wchar * (if_max_str + 1)),
            ("Description", ctypes.c_wchar * (if_max_str + 1)),
            ("PhysicalAddressLength", wintypes.ULONG),
            ("PhysicalAddress", ctypes.c_ubyte * if_max_phys),
            ("PermanentPhysicalAddress", ctypes.c_ubyte * if_max_phys),
            ("Mtu", wintypes.ULONG),
            ("Type", wintypes.ULONG),
            ("TunnelType", ctypes.c_int),
            ("MediaType", ctypes.c_int),
            ("PhysicalMediumType", ctypes.c_int),
            ("AccessType", ctypes.c_int),
            ("DirectionType", ctypes.c_int),
            ("InterfaceAndOperStatusFlags", ctypes.c_uint8),
            ("OperStatus", ctypes.c_int),
            ("AdminStatus", ctypes.c_int),
            ("MediaConnectState", ctypes.c_int),
            ("NetworkGuid", GUID),
            ("ConnectionType", ctypes.c_int),
            ("TransmitLinkSpeed", ctypes.c_uint64),
            ("ReceiveLinkSpeed", ctypes.c_uint64),
            ("InOctets", ctypes.c_uint64),
            ("InUcastPkts", ctypes.c_uint64),
            ("InNUcastPkts", ctypes.c_uint64),
            ("InDiscards", ctypes.c_uint64),
            ("InErrors", ctypes.c_uint64),
            ("InUnknownProtos", ctypes.c_uint64),
            ("InUcastOctets", ctypes.c_uint64),
            ("InMulticastOctets", ctypes.c_uint64),
            ("InBroadcastOctets", ctypes.c_uint64),
            ("OutOctets", ctypes.c_uint64),
            ("OutUcastPkts", ctypes.c_uint64),
            ("OutNUcastPkts", ctypes.c_uint64),
            ("OutDiscards", ctypes.c_uint64),
            ("OutErrors", ctypes.c_uint64),
            ("OutUcastOctets", ctypes.c_uint64),
            ("OutMulticastOctets", ctypes.c_uint64),
            ("OutBroadcastOctets", ctypes.c_uint64),
            ("OutQLen", ctypes.c_uint64),
        ]

    class MIB_IPNET_ROW2(ctypes.Structure):
        _fields_ = [
            ("Address", SOCKADDR_INET),
            ("InterfaceLuid", ctypes.c_uint64),
            ("InterfaceIndex", wintypes.ULONG),
            ("PhysicalAddress", ctypes.c_ubyte * if_max_phys),
            ("PhysicalAddressLength", wintypes.ULONG),
            ("State", ctypes.c_int),
            ("Flags", ctypes.c_uint8),
            ("ReachabilityTime", wintypes.ULONG),
        ]

    class MIB_IPFORWARD_ROW2(ctypes.Structure):
        _fields_ = [
            ("InterfaceLuid", ctypes.c_uint64),
            ("InterfaceIndex", wintypes.ULONG),
            ("DestinationPrefix", IP_ADDRESS_PREFIX),
            ("NextHop", SOCKADDR_INET),
            ("SitePrefixLength", ctypes.c_uint8),
            ("ValidLifetime", wintypes.ULONG),
            ("PreferredLifetime", wintypes.ULONG),
            ("Metric", wintypes.ULONG),
            ("Protocol", ctypes.c_int),
            ("Loopback", ctypes.c_uint8),
            ("AutoconfigureAddress", ctypes.c_uint8),
            ("Publish", ctypes.c_uint8),
            ("Immortal", ctypes.c_uint8),
            ("Age", wintypes.ULONG),
            ("Origin", ctypes.c_int),
        ]

    class MIB_UNICASTIPADDRESS_ROW(ctypes.Structure):
        _fields_ = [
            ("Address", SOCKADDR_INET),
            ("InterfaceLuid", ctypes.c_uint64),
            ("InterfaceIndex", wintypes.ULONG),
            ("PrefixOrigin", ctypes.c_int),
            ("SuffixOrigin", ctypes.c_int),
            ("ValidLifetime", wintypes.ULONG),
            ("PreferredLifetime", ctypes.c_uint32),
            ("OnLinkPrefixLength", ctypes.c_uint8),
            ("SkipAsSource", ctypes.c_uint8),
            ("DadState", ctypes.c_int),
            ("ScopeId", wintypes.ULONG),
            ("CreationTimeStamp", ctypes.c_int64),
        ]

    iphlp.ConvertInterfaceAliasToLuid.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_uint64)]
    iphlp.ConvertInterfaceAliasToLuid.restype = wintypes.ULONG
    iphlp.GetIfEntry2.argtypes = [ctypes.POINTER(MIB_IF_ROW2)]
    iphlp.GetIfEntry2.restype = wintypes.ULONG
    iphlp.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    iphlp.GetIfTable2.restype = wintypes.ULONG
    iphlp.GetIpNetTable2.argtypes = [wintypes.USHORT, ctypes.POINTER(ctypes.c_void_p)]
    iphlp.GetIpNetTable2.restype = wintypes.ULONG
    iphlp.GetIpForwardTable2.argtypes = [wintypes.USHORT, ctypes.POINTER(ctypes.c_void_p)]
    iphlp.GetIpForwardTable2.restype = wintypes.ULONG
    iphlp.GetUnicastIpAddressTable.argtypes = [wintypes.USHORT, ctypes.POINTER(ctypes.c_void_p)]
    iphlp.GetUnicastIpAddressTable.restype = wintypes.ULONG
    iphlp.FreeMibTable.argtypes = [ctypes.c_void_p]
    iphlp.FreeMibTable.restype = None

    bundle = {
        "ctypes": ctypes,
        "iphlp": iphlp,
        "MIB_IF_ROW2": MIB_IF_ROW2,
        "MIB_IPNET_ROW2": MIB_IPNET_ROW2,
        "MIB_IPFORWARD_ROW2": MIB_IPFORWARD_ROW2,
        "MIB_UNICASTIPADDRESS_ROW": MIB_UNICASTIPADDRESS_ROW,
    }
    _IPHLP_STATE["api"] = bundle
    return bundle


def is_admin():
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _decode(raw):
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if b"\x00" in raw[:80]:
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-8", "replace")


def _temp(suffix):
    handle, name = tempfile.mkstemp(suffix=suffix)
    os.close(handle)
    return Path(name)


def _hidden(args, timeout=30):
    """Run a console program without opening a command window."""
    return subprocess.run(
        args,
        capture_output=True,
        check=False,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def run_ps(body, timeout=60, sta=False, env=None):
    script_path = _temp(".ps1")
    out_path = _temp(".json")
    script = (
        "$ErrorActionPreference = 'Stop'\n"
        "$ProgressPreference = 'SilentlyContinue'\n"
        "$data = . {\n"
        f"{body}\n"
        "}\n"
        f"if ($null -eq $data) {{ 'null' | Set-Content -Encoding utf8 -Path '{out_path}' }}\n"
        "else { $data | ConvertTo-Json -Depth 6 -Compress | "
        f"Set-Content -Encoding utf8 -Path '{out_path}' }}\n"
    )
    script_path.write_text(script, encoding="utf-8")
    command = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
    ]
    if sta:
        # HNetCfg, the Internet Connection Sharing object, only answers an STA thread.
        command.append("-STA")
    command.extend(["-File", str(script_path)])
    proc_env = None
    if env:
        proc_env = os.environ.copy()
        proc_env.update({str(k): str(v) for k, v in env.items()})
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            env=proc_env,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if done.returncode != 0:
            detail = (_decode(done.stderr) or _decode(done.stdout)).strip()
            raise ShareError(detail or "Windows refused the change.")
        text = out_path.read_text(encoding="utf-8-sig").strip() or "null"
        return json.loads(text)
    except subprocess.TimeoutExpired as exc:
        raise ShareError("Windows took too long to answer.") from exc
    finally:
        script_path.unlink(missing_ok=True)
        out_path.unlink(missing_ok=True)


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _alias(name):
    if not re.fullmatch(r"[A-Za-z0-9_ .()*\-]{1,64}", name or ""):
        raise ShareError("That adapter name cannot be used.")
    return name.replace("'", "''")


def _run(args, timeout=30):
    try:
        done = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise ShareError("Windows took too long to answer.") from exc
    text = _decode(done.stdout)
    err = _decode(done.stderr)
    if done.returncode != 0:
        raise ShareError((err or text).strip() or "Windows refused the change.")
    return text


def wifi_interfaces():
    try:
        text = _run(["netsh", "wlan", "show", "interfaces"], timeout=15)
    except ShareError:
        return []
    blocks = []
    current = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current[key.strip().lower()] = value.strip()
    if current:
        blocks.append(current)
    return blocks


def hosted_supported():
    try:
        text = _run(["netsh", "wlan", "show", "drivers"], timeout=15).lower()
    except ShareError:
        return False
    for line in text.splitlines():
        if "hosted network supported" in line:
            return "yes" in line
    return False


def _phone_model(manufacturer, product):
    product = re.sub(r"[_\s]+android$", "", (product or "").strip(), flags=re.I).strip(" _")
    manufacturer = (manufacturer or "").strip()
    if product.lower() not in _PHONE_GENERIC and "rndis" not in product.lower():
        return product
    if manufacturer.lower() not in _PHONE_GENERIC:
        return manufacturer
    return ""


def android_phone_name(driver, vendor, manufacturer, product):
    """Model name, 'Android phone', or '' when this port is not a USB phone."""
    driver = os.path.basename(driver or "")
    vendor = (vendor or "").lower()
    if vendor in _NIC_VENDORS:
        return ""
    rndis = driver == "rndis_host"
    gadget = driver in {"cdc_ncm", "cdc_ether"}
    text = f"{manufacturer} {product}".lower()
    handset = vendor in _PHONE_VENDORS or "android" in text
    if gadget and _NOT_A_PHONE.search(product or ""):
        return ""
    if not rndis and not (gadget and handset):
        return ""
    return _phone_model(manufacturer, product) or "Android phone"


def _usb_vendor(pnp):
    match = re.search(r"VID_([0-9A-Fa-f]{4})", pnp or "")
    if not match:
        return ""
    return match.group(1).lower()


def _windows_phone_driver(driver, description):
    blob = f"{driver} {description}".lower()
    if "rndis" in blob or "remote ndis" in blob or "usb8023" in blob:
        return "rndis_host"
    if "ncm" in blob or "cdc" in blob:
        return "cdc_ncm"
    return os.path.basename(driver or "")


def _windows_phone_product(description, friendly):
    for text in (friendly, description):
        cleaned = (text or "").strip()
        if cleaned and not _GENERIC_PHONE_TEXT.search(cleaned):
            return cleaned
    return ""


def android_phone_from_windows(driver, pnp, description, manufacturer, friendly=""):
    """Android USB tethering, from the Windows driver and USB id. '' for a normal adapter."""
    maker = (manufacturer or "").strip()
    if maker.lower() in {"microsoft", "windows"}:
        maker = ""
    return android_phone_name(
        _windows_phone_driver(driver, f"{description} {friendly}"),
        _usb_vendor(pnp),
        maker,
        _windows_phone_product(description, friendly),
    )


def _kind(media, physical, description, if_type=0):
    blob = f"{media} {physical} {description}".lower()
    if any(word in blob for word in HIDE):
        return ""
    if int(if_type or 0) == 71 or "802.11" in blob or "wireless lan" in blob or "wi-fi" in blob or "wifi" in blob or "wlan" in blob or "wireless" in blob:
        return "wifi"
    if int(if_type or 0) == 6 or "802.3" in blob or "ethernet" in blob:
        return "ethernet"
    return ""


_CHIP_TAIL = re.compile(
    r"(?i)(?:\s*[-–]\s*)?(?:wireless\s+network\s+adapter|network\s+adapter|"
    r"family\s+controller|gigabit\s+ethernet(?:\s+controller)?|"
    r"ethernet\s+controller|ethernet\s+adapter)\s*$"
)
_ETHERNET_CONNECTION = re.compile(r"(?i)\s+ethernet\s+connection(?:\s*\(\d+\))?")
_PCI_LOCATION = re.compile(
    r"pci\s+bus\s+(\d+).*device\s+(\d+).*function\s+(\d+)",
    re.I,
)


def _text(value):
    if value is None:
        return ""
    return str(value).strip()


def _clean_chip(text):
    cleaned = _text(text)
    cleaned = cleaned.replace("(R)", " ").replace("(r)", " ").replace("(TM)", " ").replace("(tm)", " ")
    cleaned = cleaned.replace("®", " ").replace("™", " ")
    cleaned = _ETHERNET_CONNECTION.sub(" ", cleaned)
    cleaned = _CHIP_TAIL.sub("", cleaned)
    cleaned = re.sub(r"(?i)\s+usb\s*[\d.]*\s*(?:to\s+)?(?:gigabit|fast)?\s*$", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip(" -")


def chip_name(item):
    """Short chip name. Falls back to the Windows connection name."""
    if not isinstance(item, dict):
        return ""
    windows = _text(item.get("name"))
    for key in ("description", "friendly"):
        short = _clean_chip(item.get(key) or "")
        if short:
            return short
    return windows


def _mac_hex(mac):
    return re.sub(r"[^0-9a-f]", "", _text(mac).lower())


def mac_text(mac):
    text = _mac_hex(mac)
    if len(text) != 12 or text == "0" * 12 or text == "f" * 12:
        return ""
    return ":".join(text[i : i + 2] for i in range(0, 12, 2))


def mac_tail(mac):
    text = _mac_hex(mac)
    if len(text) < 6:
        return ""
    tail = text[-6:]
    return ":".join(tail[i : i + 2] for i in range(0, 6, 2))


def hardware_ids(pnp):
    """USB VID:PID or PCI vendor:device. The instance serial is left out."""
    text = _text(pnp)
    ven = re.search(r"VEN_([0-9A-Fa-f]{4})", text)
    dev = re.search(r"DEV_([0-9A-Fa-f]{4})", text)
    if ven and dev:
        return f"PCI {ven.group(1).upper()}:{dev.group(1).upper()}"
    vid = re.search(r"VID_([0-9A-Fa-f]{4})", text)
    pid = re.search(r"PID_([0-9A-Fa-f]{4})", text)
    if vid and pid:
        return f"USB {vid.group(1).upper()}:{pid.group(1).upper()}"
    return ""


def bus_text(item):
    """Where the adapter sits: PCI bus, or a USB port."""
    if not isinstance(item, dict):
        return ""
    bus = _text(item.get("bus"))
    device = _text(item.get("device"))
    function = _text(item.get("function"))
    if bus != "" and device != "":
        return f"PCI {bus}:{device}.{function or '0'}"
    location = _text(item.get("location"))
    port = re.search(r"Port_#0*(\d+)", location, re.I)
    hub = re.search(r"Hub_#0*(\d+)", location, re.I)
    if port:
        text = f"USB port {int(port.group(1))}"
        if hub:
            text = f"{text}, hub {int(hub.group(1))}"
        return text
    pci = _PCI_LOCATION.search(location)
    if pci:
        return f"PCI {int(pci.group(1))}:{int(pci.group(2))}.{int(pci.group(3))}"
    reported = _text(item.get("bus_reported"))
    if reported and reported.casefold() not in {"ethernet controller"}:
        return reported
    return ""


def _menu_part(parts, text):
    cleaned = _text(text)
    if not cleaned:
        return
    if cleaned.casefold() in {part.casefold() for part in parts}:
        return
    parts.append(cleaned)


def adapter_menu(item, role):
    """WAN or LAN choice. The chip, the slot, the Windows name, and a MAC tail."""
    if not isinstance(item, dict):
        return ""
    kind = _text(item.get("kind"))
    parts = []
    if role == "lan" and kind == "wifi":
        parts.append("Wi-Fi hotspot")
    elif kind == "wifi":
        parts.append("Wi-Fi")
        _menu_part(parts, item.get("ssid"))
    else:
        parts.append("Ethernet")
    _menu_part(parts, chip_name(item))
    _menu_part(parts, bus_text(item))
    _menu_part(parts, item.get("name"))
    _menu_part(parts, mac_tail(item.get("mac")))
    return " · ".join(parts)


def advanced_lines(rows):
    """Advanced properties that have a value. Blank MAC overrides are skipped."""
    found = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        name = _text(row.get("name") or row.get("Name"))
        raw = row.get("value")
        if raw is None:
            raw = row.get("Value")
        value = _text(raw)
        if not name or not value:
            continue
        if len(found) >= 64:
            break
        found.append(f"{name}: {value}")
    return found


def adapter_detail(item):
    """Chip, bus, driver, and the adapter's advanced settings."""
    if not isinstance(item, dict):
        return ""
    lines = []
    chip = chip_name(item)
    full = _text(item.get("description") or item.get("friendly"))
    if full and full.casefold() != chip.casefold():
        lines.append(full)
    elif chip:
        lines.append(chip)
    place = []
    bus = bus_text(item)
    if bus:
        place.append(bus)
    reported = _text(item.get("bus_reported"))
    if reported and reported.casefold() not in {"ethernet controller"} and reported.casefold() not in bus.casefold():
        place.append(reported)
    ident = hardware_ids(item.get("pnp"))
    if ident and ident.casefold() not in " ".join(place).casefold():
        place.append(ident)
    if place:
        lines.append(" · ".join(place))
    windows = _text(item.get("name"))
    if windows and windows.casefold() not in {line.casefold() for line in lines}:
        lines.append(f"Windows name {windows}")
    driver = []
    for key in ("driver_file", "driver_version", "driver_date"):
        part = _text(item.get(key))
        if part:
            driver.append(part)
    maker = _text(item.get("maker"))
    if maker and maker.casefold() not in {"microsoft", "windows"}:
        driver.append(maker)
    if driver:
        lines.append("Driver " + " · ".join(driver))
    meta = []
    mac = mac_text(item.get("mac"))
    if mac:
        meta.append(mac)
    speed = _text(item.get("speed"))
    if speed and speed.casefold() not in {"0", "0 bps", "0 mbps"}:
        meta.append(speed)
    status = _text(item.get("status"))
    if status:
        meta.append(status)
    radios = _text(item.get("radios"))
    if radios:
        meta.append(radios)
    if meta:
        lines.append(" · ".join(meta))
    if item.get("virtual"):
        lines.append("Virtual adapter")
    advanced = advanced_lines(item.get("advanced"))
    if advanced:
        lines.append("Advanced")
        lines.extend(advanced)
    return "\n".join(lines)


def wifi_drivers():
    """Radio types for each Wi-Fi interface. Read-only."""
    try:
        text = _run(["netsh", "wlan", "show", "drivers"], timeout=15)
    except ShareError:
        return []
    rows = []
    current = {"name": "", "radios": "", "hosted": False}
    seen = False
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "interface name":
            if seen:
                rows.append(current)
            current = {"name": value, "radios": "", "hosted": False}
            seen = True
        elif key == "radio types supported":
            current["radios"] = value
            seen = True
        elif key == "hosted network supported":
            current["hosted"] = value.lower().startswith("yes")
            seen = True
    if seen:
        rows.append(current)
    return rows


def _advanced(raw):
    rows = []
    for entry in as_list(raw):
        if not isinstance(entry, dict):
            continue
        name = _text(entry.get("Name") or entry.get("name"))
        value = _text(entry.get("Value") if "Value" in entry else entry.get("value"))
        if not name:
            continue
        rows.append({"name": name, "value": value[:160]})
        if len(rows) >= 64:
            break
    return rows


def _attach_radios(adapters):
    physical = [item for item in adapters if item.get("kind") == "wifi" and not item.get("virtual")]
    if not physical:
        return
    cache_key = tuple(sorted((item.get("index") or 0, item.get("name") or "") for item in physical))
    if _DRIVER_CACHE["key"] == cache_key and _DRIVER_CACHE["rows"]:
        drivers = _DRIVER_CACHE["rows"]
    else:
        try:
            drivers = wifi_drivers()
        except (ShareError, OSError):
            return
        _DRIVER_CACHE["key"] = cache_key
        _DRIVER_CACHE["rows"] = drivers
    if not drivers:
        return
    by_name = {row["name"]: row for row in drivers if row.get("name")}
    for item in physical:
        match = by_name.get(item.get("name") or "")
        if match and match.get("radios"):
            item["radios"] = match["radios"]
    missing = [item for item in physical if not item.get("radios")]
    radio_rows = [row for row in drivers if row.get("radios")]
    if len(missing) == 1 and len(radio_rows) == 1:
        missing[0]["radios"] = radio_rows[0]["radios"]


def adapter_advanced(name):
    """Fetch driver advanced properties on demand for one adapter."""
    alias = _alias(name)
    try:
        raw = run_ps(
            f"""
@(Get-NetAdapter -Name '{alias}' -ErrorAction SilentlyContinue |
  Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue |
  Select-Object -First 64 | ForEach-Object {{
    $value = ''
    if ($null -ne $_.DisplayValue) {{ $value = [string]$_.DisplayValue }}
    if ($value.Length -gt 160) {{ $value = $value.Substring(0, 160) }}
    [pscustomobject]@{{ Name = [string]$_.DisplayName; Value = $value }}
  }})
"""
        )
    except ShareError:
        return []
    return _advanced(raw)


def _clean_reg_text(value):
    text = _text(value)
    if text.startswith("@") and ";" in text:
        text = text.rsplit(";", 1)[-1].strip()
    return text


def _format_link_speed(bps):
    try:
        speed = int(bps or 0)
    except (TypeError, ValueError):
        return ""
    if speed <= 0 or speed >= (1 << 62):
        return ""
    if speed >= 1_000_000_000 and speed % 1_000_000_000 == 0:
        return f"{speed // 1_000_000_000} Gbps"
    if speed >= 1_000_000:
        mbps = speed / 1_000_000
        return f"{int(mbps)} Mbps" if mbps.is_integer() else f"{mbps:.1f} Mbps"
    if speed >= 1_000:
        return f"{speed // 1_000} Kbps"
    return f"{speed} bps"


def _reg_advanced(sk):
    rows = []
    try:
        with winreg.OpenKey(sk, r"Ndi\params") as pk:
            i = 0
            while len(rows) < 64:
                try:
                    param = winreg.EnumKey(pk, i)
                except OSError:
                    break
                i += 1
                try:
                    cur = _text(winreg.QueryValueEx(sk, param)[0])
                except OSError:
                    cur = ""
                if not cur:
                    continue
                try:
                    with winreg.OpenKey(pk, param) as psk:
                        try:
                            desc = _text(winreg.QueryValueEx(psk, "ParamDesc")[0]) or param
                        except OSError:
                            desc = param
                        display = cur
                        try:
                            with winreg.OpenKey(psk, "Enum") as esk:
                                display = _text(winreg.QueryValueEx(esk, cur)[0]) or cur
                        except OSError:
                            pass
                except OSError:
                    continue
                rows.append({"name": desc, "value": display[:160]})
    except OSError:
        return []
    return rows


def _reg_nic_map():
    key_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    by_guid = {}
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
    except OSError:
        return by_guid
    with root:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            if not sub.isdigit():
                continue
            try:
                sk = winreg.OpenKey(root, sub)
            except OSError:
                continue
            with sk:
                try:
                    guid = _text(winreg.QueryValueEx(sk, "NetCfgInstanceId")[0]).upper()
                except OSError:
                    continue
                if not guid:
                    continue
                def _q(name):
                    try:
                        return _text(winreg.QueryValueEx(sk, name)[0])
                    except OSError:
                        return ""
                pnp = _q("DeviceInstanceID")
                driver_desc = _q("DriverDesc")
                driver_ver = _q("DriverVersion")
                driver_date = _q("DriverDate")
                if re.fullmatch(r"\d{1,2}-\d{1,2}-\d{4}", driver_date):
                    mm, dd, yyyy = driver_date.split("-")
                    driver_date = f"{yyyy}-{int(mm):02d}-{int(dd):02d}"
                maker = _clean_reg_text(_q("ProviderName"))
                inf = _q("InfPath")
                try:
                    characteristics = int(winreg.QueryValueEx(sk, "Characteristics")[0])
                except OSError:
                    characteristics = 0
                friendly = ""
                location = ""
                bus = ""
                device = ""
                function = ""
                if pnp:
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\\" + pnp) as ek:
                            try:
                                friendly = _clean_reg_text(winreg.QueryValueEx(ek, "FriendlyName")[0])
                            except OSError:
                                pass
                            try:
                                mfg = _clean_reg_text(winreg.QueryValueEx(ek, "Mfg")[0])
                                if mfg:
                                    maker = mfg
                            except OSError:
                                pass
                            try:
                                location = _text(winreg.QueryValueEx(ek, "LocationInformation")[0])
                            except OSError:
                                pass
                    except OSError:
                        pass
                pci_match = re.search(r"\((\d+),(\d+),(\d+)\)\s*$", location)
                if pci_match:
                    bus, device, function = pci_match.group(1), pci_match.group(2), pci_match.group(3)
                virtual = bool(characteristics & 0x1) or pnp.upper().startswith(("ROOT\\", "SWD\\", "VMBUS\\", "{5D624F94-"))
                by_guid[guid] = {
                    "pnp": pnp,
                    "description": driver_desc,
                    "driver_version": driver_ver,
                    "driver_date": driver_date,
                    "driver_file": inf,
                    "maker": maker,
                    "friendly": friendly,
                    "location": location,
                    "bus": bus,
                    "device": device,
                    "function": function,
                    "virtual": virtual,
                    "advanced": _reg_advanced(sk),
                }
    return by_guid


def _pnp_present(pnp):
    """True when Windows Plug and Play currently sees the device plugged in."""
    ident = _text(pnp)
    if not ident:
        return True
    try:
        import ctypes
        from ctypes import wintypes

        cfg = ctypes.WinDLL("cfgmgr32")
        cfg.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.ULONG), wintypes.LPCWSTR, wintypes.ULONG]
        cfg.CM_Locate_DevNodeW.restype = wintypes.ULONG
        devnode = wintypes.ULONG()
        return cfg.CM_Locate_DevNodeW(ctypes.byref(devnode), ident, 0) == 0
    except OSError:
        return True


def _win32_wlan_info():
    """Return {GUID_UPPER: {'ssid': ..., 'profile': ...}} via wlanapi.dll, or None."""
    try:
        import ctypes
        from ctypes import wintypes

        wlan = ctypes.WinDLL("wlanapi")

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.ULONG),
                ("Data2", wintypes.USHORT),
                ("Data3", wintypes.USHORT),
                ("Data4", ctypes.c_ubyte * 8),
            ]

            def as_str(self):
                tail = "".join(f"{b:02X}" for b in self.Data4)
                return f"{{{self.Data1:08X}-{self.Data2:04X}-{self.Data3:04X}-{tail[:4]}-{tail[4:]}}}"

        class WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_int),
            ]

        class DOT11_SSID(ctypes.Structure):
            _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]

        class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("dot11Ssid", DOT11_SSID),
                ("dot11BssType", ctypes.c_int),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", ctypes.c_int),
                ("uDot11PhyIndex", wintypes.ULONG),
                ("wlanSignalQuality", wintypes.ULONG),
                ("ulRxRate", wintypes.ULONG),
                ("ulTxRate", wintypes.ULONG),
            ]

        class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("isState", ctypes.c_int),
                ("wlanConnectionMode", ctypes.c_int),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
            ]

        wlan.WlanOpenHandle.argtypes = [wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE)]
        wlan.WlanOpenHandle.restype = wintypes.DWORD
        wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        wlan.WlanCloseHandle.restype = wintypes.DWORD
        wlan.WlanEnumInterfaces.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        wlan.WlanEnumInterfaces.restype = wintypes.DWORD
        wlan.WlanQueryInterface.argtypes = [wintypes.HANDLE, ctypes.POINTER(GUID), ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        wlan.WlanQueryInterface.restype = wintypes.DWORD
        wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlan.WlanFreeMemory.restype = None

        neg = wintypes.DWORD()
        handle = wintypes.HANDLE()
        if wlan.WlanOpenHandle(2, None, ctypes.byref(neg), ctypes.byref(handle)) != 0:
            return None
        found = {}
        try:
            list_ptr = ctypes.c_void_p()
            if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(list_ptr)) != 0 or not list_ptr.value:
                return found
            try:
                count = wintypes.DWORD.from_address(list_ptr.value).value
                base = list_ptr.value + 8
                sz = ctypes.sizeof(WLAN_INTERFACE_INFO)
                for i in range(count):
                    info = WLAN_INTERFACE_INFO.from_address(base + i * sz)
                    guid_str = info.InterfaceGuid.as_str()
                    ssid = ""
                    profile = ""
                    if info.isState == 1:
                        data_size = wintypes.DWORD()
                        data_ptr = ctypes.c_void_p()
                        if (
                            wlan.WlanQueryInterface(
                                handle,
                                ctypes.byref(info.InterfaceGuid),
                                7,
                                None,
                                ctypes.byref(data_size),
                                ctypes.byref(data_ptr),
                                None,
                            )
                            == 0
                            and data_ptr.value
                        ):
                            try:
                                conn = WLAN_CONNECTION_ATTRIBUTES.from_address(data_ptr.value)
                                profile = _text(conn.strProfileName)
                                slen = min(int(conn.wlanAssociationAttributes.dot11Ssid.uSSIDLength), 32)
                                raw_ssid = bytes(conn.wlanAssociationAttributes.dot11Ssid.ucSSID[:slen])
                                ssid = raw_ssid.decode("utf-8", "replace").strip("\x00").strip()
                            finally:
                                wlan.WlanFreeMemory(data_ptr)
                    found[guid_str] = {"ssid": ssid, "profile": profile}
            finally:
                wlan.WlanFreeMemory(list_ptr)
        finally:
            wlan.WlanCloseHandle(handle, None)
        return found
    except OSError:
        return None


def _win32_snapshot():
    api = _iphlp_structures()
    ctypes = api["ctypes"]
    wintypes = ctypes.wintypes
    iphlp = api["iphlp"]

    class SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]

    class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
        ("Length", wintypes.ULONG),
        ("Flags", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_uint8),
    ]

    class IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [
        ("Length", wintypes.ULONG),
        ("Reserved", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
    ]

    class IP_ADAPTER_ADDRESSES(ctypes.Structure):
        pass

    IP_ADAPTER_ADDRESSES._fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
        ("DnsSuffix", wintypes.LPWSTR),
        ("Description", wintypes.LPWSTR),
        ("FriendlyName", wintypes.LPWSTR),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("Mtu", wintypes.DWORD),
        ("IfType", wintypes.DWORD),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.DWORD * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
    ]

    class SOCKADDR_IN(ctypes.Structure):
        _fields_ = [
            ("sin_family", wintypes.USHORT),
            ("sin_port", wintypes.USHORT),
            ("sin_addr", ctypes.c_ubyte * 4),
            ("sin_zero", ctypes.c_ubyte * 8),
        ]

    size = wintypes.ULONG(0)
    flags = 0x10 | 0x80 | 0x100
    iphlp.GetAdaptersAddresses(0, flags, None, None, ctypes.byref(size))
    if not size.value:
        return None
    buf = None
    for _ in range(3):
        alloc = max(size.value + 4096, 16384)
        buf = ctypes.create_string_buffer(alloc)
        size.value = alloc
        rc = iphlp.GetAdaptersAddresses(0, flags, None, buf, ctypes.byref(size))
        if rc == 0:
            break
        if rc != 111:
            return None
    else:
        return None

    nic_map = _reg_nic_map()
    admin_down = set()
    if_tbl = ctypes.c_void_p()
    if iphlp.GetIfTable2(ctypes.byref(if_tbl)) == 0 and if_tbl.value:
        try:
            num = ctypes.c_ulong.from_address(if_tbl.value).value
            row_type = api["MIB_IF_ROW2"]
            sz = ctypes.sizeof(row_type)
            base = if_tbl.value + 8
            for i in range(num):
                r = row_type.from_address(base + i * sz)
                if int(r.AdminStatus) == 2:
                    admin_down.add(int(r.InterfaceIndex))
        finally:
            iphlp.FreeMibTable(if_tbl)
    wlan_by_guid = _win32_wlan_info()
    radios_by_name = {}
    if wlan_by_guid is None:
        radios_by_name = {row.get("name", "").casefold(): row for row in wifi_interfaces()}

    op_states = {
        1: "Up",
        2: "Disconnected",
        3: "Testing",
        4: "Unknown",
        5: "Dormant",
        6: "Not Present",
        7: "LowerLayerDown",
    }

    adapters = []
    hidden = []
    addresses = []
    dns = []
    by_index = {}

    cur = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while cur:
        a = cur.contents
        cur = a.Next
        guid = a.AdapterName.decode("ascii", "ignore").upper() if a.AdapterName else ""
        name = _text(a.FriendlyName)
        raw_desc = _text(a.Description)
        index = int(a.IfIndex)
        if_type = int(a.IfType)
        meta = nic_map.get(guid)
        if meta is None:
            desc_l = raw_desc.lower()
            name_l = name.lower()
            is_filter = "filter" in desc_l or "scheduler" in desc_l or "-wfp " in name_l or "-qos " in name_l
            inferred_kind = _kind("", "", raw_desc, if_type=if_type)
            is_hotspot = "hosted" in desc_l or "direct" in desc_l or "hotspot" in desc_l
            if is_filter or (not is_hotspot and inferred_kind not in {"ethernet", "wifi"}):
                continue
            meta = {
                "pnp": "",
                "description": raw_desc,
                "driver_version": "",
                "driver_date": "",
                "driver_file": "",
                "maker": "",
                "friendly": "",
                "location": "",
                "bus": "",
                "device": "",
                "function": "",
                "virtual": is_hotspot,
                "advanced": [],
            }
        description = raw_desc or meta["description"]
        kind = _kind("", "", description, if_type=if_type)
        plen = min(int(a.PhysicalAddressLength), 8)
        mac = ":".join(f"{b:02x}" for b in a.PhysicalAddress[:plen]) if plen == 6 else ""
        status = "Disabled" if index in admin_down else op_states.get(int(a.OperStatus), "Unknown")
        phone = ""
        if kind != "wifi":
            phone = android_phone_from_windows(
                meta["driver_file"],
                meta["pnp"],
                description,
                meta["maker"],
                meta["friendly"],
            )
        if phone and not kind:
            kind = "ethernet"
        radio = {}
        if wlan_by_guid is not None:
            radio = wlan_by_guid.get(guid, {})
        else:
            radio = radios_by_name.get(name.casefold(), {})
        item = {
            "name": name,
            "index": index,
            "mac": mac,
            "status": status,
            "description": description,
            "friendly": meta["friendly"],
            "virtual": meta["virtual"],
            "kind": kind,
            "ssid": radio.get("ssid") or "",
            "profile": radio.get("profile") or "",
            "ipv4": "",
            "phone": bool(phone),
            "phone_name": "" if phone in {"", "Android phone"} else phone,
            "driver_file": meta["driver_file"],
            "driver_version": meta["driver_version"],
            "driver_date": meta["driver_date"],
            "maker": meta["maker"],
            "speed": _format_link_speed(a.TransmitLinkSpeed),
            "bus": meta["bus"],
            "device": meta["device"],
            "function": meta["function"],
            "location": meta["location"],
            "bus_reported": "",
            "pnp": meta["pnp"],
            "advanced": meta["advanced"],
            "radios": "",
        }
        hidden.append(item)
        by_index[index] = item

        u = a.FirstUnicastAddress
        while u:
            uc = u.contents
            u = uc.Next
            if not uc.Address.lpSockaddr:
                continue
            sa = SOCKADDR_IN.from_address(uc.Address.lpSockaddr)
            if sa.sin_family != socket.AF_INET:
                continue
            ip = str(ipaddress.IPv4Address(bytes(sa.sin_addr)))
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            prefix = int(uc.OnLinkPrefixLength)
            try:
                network = ipaddress.ip_interface(f"{ip}/{prefix}").network
            except ValueError:
                continue
            addresses.append({"index": index, "ip": ip, "prefix": prefix, "network": str(network)})
            if not item["ipv4"]:
                item["ipv4"] = ip

        servers = []
        d = a.FirstDnsServerAddress
        while d:
            dc = d.contents
            d = dc.Next
            if not dc.Address.lpSockaddr:
                continue
            sa = SOCKADDR_IN.from_address(dc.Address.lpSockaddr)
            if sa.sin_family != socket.AF_INET:
                continue
            servers.append(str(ipaddress.IPv4Address(bytes(sa.sin_addr))))
        if servers:
            dns.append({"index": index, "servers": servers})

        if (
            kind
            and status.lower() not in {"disabled", "not present", "lowerlayerdown", "unknown", "dormant"}
            and _pnp_present(meta["pnp"])
        ):
            adapters.append(item)

    _attach_radios(adapters)

    routes = []
    tbl = ctypes.c_void_p()
    if iphlp.GetIpForwardTable2(socket.AF_INET, ctypes.byref(tbl)) == 0 and tbl.value:
        try:
            num = ctypes.c_ulong.from_address(tbl.value).value
            row_type = api["MIB_IPFORWARD_ROW2"]
            sz = ctypes.sizeof(row_type)
            base = tbl.value + 8
            for i in range(num):
                row = row_type.from_address(base + i * sz)
                if int(row.DestinationPrefix.PrefixLength) != 0:
                    continue
                if row.DestinationPrefix.Prefix.si_family != socket.AF_INET:
                    continue
                if bytes(row.DestinationPrefix.Prefix.Ipv4.sin_addr) != b"\x00\x00\x00\x00":
                    continue
                nh = str(ipaddress.IPv4Address(bytes(row.NextHop.Ipv4.sin_addr)))
                routes.append(
                    {
                        "index": int(row.InterfaceIndex),
                        "gateway": nh,
                        "metric": int(row.Metric),
                    }
                )
        finally:
            iphlp.FreeMibTable(tbl)
    routes.sort(key=lambda r: r["metric"])
    default_index = routes[0]["index"] if routes else 0
    return {
        "adapters": adapters,
        "hidden": hidden,
        "addresses": addresses,
        "routes": routes,
        "dns": dns,
        "default_index": default_index,
    }


def snapshot(include_advanced=False):
    """Adapters, addresses, and the default route. Does not change anything."""
    try:
        fast = _win32_snapshot()
    except OSError:
        fast = None
    if fast is not None:
        return fast
    known_pnp = [key for key in _PNP_CACHE if key]
    known_literal = ", ".join("'" + key.replace("'", "''") + "'" for key in known_pnp)
    adv_flag = "$true" if include_advanced else "$false"
    data = run_ps(
        f"""
$knownPnp = @{{}}
foreach ($id in @({known_literal})) {{ $knownPnp[$id] = $true }}
$includeAdv = {adv_flag}
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {{
  $description = [string]$_.InterfaceDescription
  if (-not $description) {{ $description = [string]$_.DriverDescription }}
  $row = [pscustomobject]@{{
    Name = [string]$_.Name
    Index = [int]$_.ifIndex
    Mac = [string]$_.MacAddress
    Status = [string]$_.Status
    Media = [string]$_.MediaType
    Physical = [string]$_.PhysicalMediaType
    Description = $description
    Virtual = [bool]$_.Virtual
    Driver = [string]$_.DriverName
    DriverFile = [string]$_.DriverFileName
    DriverVersion = [string]$_.DriverVersion
    DriverDate = $(if ($_.DriverDate) {{ '{{0:yyyy-MM-dd}}' -f $_.DriverDate }} else {{ '' }})
    Speed = [string]$_.LinkSpeed
    Pnp = [string]$_.PnPDeviceID
    Maker = [string]$_.DriverProvider
    Friendly = ''
    Bus = ''
    Device = ''
    Function = ''
    Location = ''
    BusReported = ''
    Advanced = @()
  }}
  if ($row.Pnp -and -not $knownPnp.ContainsKey($row.Pnp)) {{
    try {{
      $hw = $_ | Get-NetAdapterHardwareInfo -ErrorAction SilentlyContinue
      if ($hw -is [System.Array]) {{ $hw = $hw | Select-Object -First 1 }}
      if ($hw) {{
        if ($null -ne $hw.Bus) {{ $row.Bus = [string]$hw.Bus }}
        if ($null -ne $hw.Device) {{ $row.Device = [string]$hw.Device }}
        if ($null -ne $hw.Function) {{ $row.Function = [string]$hw.Function }}
      }}
    }} catch {{}}
    try {{
      $dev = Get-PnpDevice -InstanceId $row.Pnp -ErrorAction SilentlyContinue
      if ($dev) {{
        $row.Friendly = [string]$dev.FriendlyName
        if ($dev.Manufacturer) {{ $row.Maker = [string]$dev.Manufacturer }}
      }}
    }} catch {{}}
    try {{
      $props = @(Get-PnpDeviceProperty -InstanceId $row.Pnp -KeyName @(
        'DEVPKEY_Device_LocationInfo',
        'DEVPKEY_Device_BusReportedDeviceDesc'
      ) -ErrorAction SilentlyContinue)
      foreach ($prop in $props) {{
        $key = [string]$prop.KeyName
        $val = [string]$prop.Data
        if ($key -like '*LocationInfo*') {{ $row.Location = $val }}
        elseif ($key -like '*BusReported*') {{ $row.BusReported = $val }}
      }}
    }} catch {{}}
  }}
  if ($includeAdv) {{
    try {{
      $adv = @($_ | Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue |
        Select-Object -First 64 | ForEach-Object {{
          $value = ''
          if ($null -ne $_.DisplayValue) {{ $value = [string]$_.DisplayValue }}
          if ($value.Length -gt 160) {{ $value = $value.Substring(0, 160) }}
          [pscustomobject]@{{ Name = [string]$_.DisplayName; Value = $value }}
        }})
      $row.Advanced = $adv
    }} catch {{}}
  }}
  $row
}})
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object {{ $_.IPAddress -notlike '127.*' }} |
  ForEach-Object {{
    [pscustomobject]@{{
      Index = [int]$_.InterfaceIndex
      IP = [string]$_.IPAddress
      Prefix = [int]$_.PrefixLength
    }}
  }})
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Sort-Object RouteMetric, InterfaceMetric |
  ForEach-Object {{
    [pscustomobject]@{{
      Index = [int]$_.InterfaceIndex
      NextHop = [string]$_.NextHop
      Metric = [int]$_.RouteMetric
    }}
  }})
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object {{ $_.ServerAddresses }} |
  ForEach-Object {{
    [pscustomobject]@{{
      Index = [int]$_.InterfaceIndex
      Servers = [string]($_.ServerAddresses -join ',')
    }}
  }})
[pscustomobject]@{{ Adapters = $adapters; Addresses = $addresses; Routes = $routes; Dns = $dns }}
""",
        timeout=90,
    )
    radios = wifi_interfaces()
    by_name = {row.get("name", ""): row for row in radios}
    adapters = []
    hidden = []
    for row in as_list(data.get("Adapters") if isinstance(data, dict) else None):
        pnp_id = _text(row.get("Pnp"))
        cached_hw = _PNP_CACHE.get(pnp_id) if pnp_id else None
        if cached_hw is not None:
            friendly = cached_hw["friendly"]
            maker = cached_hw["maker"] or _text(row.get("Maker"))
            bus = cached_hw["bus"]
            device = cached_hw["device"]
            function = cached_hw["function"]
            location = cached_hw["location"]
            bus_reported = cached_hw["bus_reported"]
        else:
            friendly = _text(row.get("Friendly"))
            maker = _text(row.get("Maker"))
            bus = _text(row.get("Bus"))
            device = _text(row.get("Device"))
            function = _text(row.get("Function"))
            location = _text(row.get("Location"))
            bus_reported = _text(row.get("BusReported"))
            if pnp_id:
                _PNP_CACHE[pnp_id] = {
                    "friendly": friendly,
                    "maker": maker,
                    "bus": bus,
                    "device": device,
                    "function": function,
                    "location": location,
                    "bus_reported": bus_reported,
                }
        description = row.get("Description") or ""
        kind = _kind(row.get("Media", ""), row.get("Physical", ""), description)
        phone = ""
        if kind != "wifi":
            phone = android_phone_from_windows(
                row.get("Driver") or "",
                pnp_id,
                description,
                maker,
                friendly,
            )
        if phone and not kind:
            kind = "ethernet"
        radio = by_name.get(row.get("Name", ""), {})
        item = {
            "name": row.get("Name") or "",
            "index": int(row.get("Index") or 0),
            "mac": (row.get("Mac") or "").lower(),
            "status": row.get("Status") or "",
            "description": description,
            "friendly": friendly,
            "virtual": bool(row.get("Virtual")),
            "kind": kind,
            "ssid": radio.get("ssid") or "",
            "profile": radio.get("profile") or "",
            "ipv4": "",
            "phone": bool(phone),
            "phone_name": "" if phone in {"", "Android phone"} else phone,
            "driver_file": _text(row.get("DriverFile")),
            "driver_version": _text(row.get("DriverVersion")),
            "driver_date": _text(row.get("DriverDate")),
            "maker": maker,
            "speed": _text(row.get("Speed")),
            "bus": bus,
            "device": device,
            "function": function,
            "location": location,
            "bus_reported": bus_reported,
            "pnp": pnp_id,
            "advanced": _advanced(row.get("Advanced")) if include_advanced else None,
            "radios": "",
        }
        hidden.append(item)
        if not kind or item["status"].lower() in {"disabled", "not present"}:
            continue
        adapters.append(item)
    _attach_radios(adapters)
    addresses = []
    by_index = {item["index"]: item for item in hidden}
    for row in as_list(data.get("Addresses") if isinstance(data, dict) else None):
        ip = row.get("IP") or ""
        if ip.startswith("169.254."):
            continue
        try:
            prefix = int(row.get("Prefix") or 0)
            network = ipaddress.ip_interface(f"{ip}/{prefix}").network
        except ValueError:
            continue
        index = int(row.get("Index") or 0)
        addresses.append({"index": index, "ip": ip, "prefix": prefix, "network": str(network)})
        adapter = by_index.get(index)
        if adapter and not adapter["ipv4"]:
            adapter["ipv4"] = ip
    routes = []
    for row in as_list(data.get("Routes") if isinstance(data, dict) else None):
        routes.append(
            {
                "index": int(row.get("Index") or 0),
                "gateway": row.get("NextHop") or "",
                "metric": int(row.get("Metric") or 0),
            }
        )
    dns = []
    for row in as_list(data.get("Dns") if isinstance(data, dict) else None):
        servers = [part.strip() for part in str(row.get("Servers") or "").split(",") if part.strip()]
        dns.append({"index": int(row.get("Index") or 0), "servers": servers})
    default_index = routes[0]["index"] if routes else 0
    return {
        "adapters": adapters,
        "hidden": hidden,
        "addresses": addresses,
        "routes": routes,
        "dns": dns,
        "default_index": default_index,
    }


def find_adapter(snap, choice):
    kind, _, index_text = (choice or "").partition(":")
    try:
        index = int(index_text)
    except ValueError as exc:
        raise ShareError("Choose an adapter to share over.") from exc
    pool = snap["hidden"] if kind == "wifi" else snap["adapters"]
    for item in snap["hidden"]:
        if item["index"] == index and (not kind or item["kind"] == kind or kind == "wifi"):
            return item
    for item in pool:
        if item["index"] == index:
            return item
    raise ShareError("That adapter is no longer available.")


def other_networks(snap, skip_index):
    return [row["network"] for row in snap["addresses"] if row["index"] != int(skip_index)]


def wan_dns(snap, wan_index):
    if not wan_index:
        return []
    for row in snap["dns"]:
        if row["index"] == int(wan_index):
            return [server for server in row["servers"] if server and not server.startswith("127.")]
    return []


def adapter_name(snap, index):
    if not index:
        return ""
    item = next((row for row in snap.get("hidden") or [] if int(row.get("index") or 0) == int(index)), None)
    return str((item or {}).get("name") or "")


def wan_text(snap, source_index):
    if not source_index:
        return "No internet. This computer is the network."
    adapter = next((item for item in snap["hidden"] if item["index"] == int(source_index)), None)
    route = next((item for item in snap["routes"] if item["index"] == int(source_index)), None)
    if adapter is None:
        return "No internet. This computer is the network."
    if adapter.get("phone"):
        label = "Android phone"
        if adapter.get("phone_name"):
            label = f"{label} · {adapter['phone_name']}"
    elif adapter["kind"] == "wifi":
        name = adapter.get("ssid") or chip_name(adapter) or adapter["name"]
        label = f"Wi-Fi {name}"
        bus = bus_text(adapter)
        if bus and bus not in label:
            label = f"{label} · {bus}"
    else:
        label = f"Ethernet {chip_name(adapter) or adapter['name']}"
        bus = bus_text(adapter)
        if bus and bus not in label:
            label = f"{label} · {bus}"
    if adapter.get("ipv4"):
        label = f"{label} {adapter['ipv4']}"
    if route and route.get("gateway"):
        label = f"{label} via {route['gateway']}"
    return label


def _win32_neighbors(index):
    api = _iphlp_structures()
    ctypes = api["ctypes"]
    iphlp = api["iphlp"]
    table = ctypes.c_void_p()
    if iphlp.GetIpNetTable2(0, ctypes.byref(table)) != 0 or not table.value:
        return None
    states = {
        0: "Unreachable",
        1: "Incomplete",
        2: "Probe",
        3: "Delay",
        4: "Stale",
        5: "Reachable",
        6: "Permanent",
    }
    rows = []
    try:
        num = ctypes.c_ulong.from_address(table.value).value
        row_type = api["MIB_IPNET_ROW2"]
        sz = ctypes.sizeof(row_type)
        base = table.value + 8
        target = int(index)
        for i in range(num):
            row = row_type.from_address(base + i * sz)
            if row.InterfaceIndex != target:
                continue
            fam = row.Address.si_family
            if fam == socket.AF_INET:
                ip_text = str(ipaddress.IPv4Address(bytes(row.Address.Ipv4.sin_addr)))
            elif fam == socket.AF_INET6:
                ip_text = str(ipaddress.IPv6Address(bytes(row.Address.Ipv6.sin6_addr)))
            else:
                continue
            plen = min(int(row.PhysicalAddressLength), 32)
            mac = ":".join(f"{b:02x}" for b in row.PhysicalAddress[:plen])
            if mac in {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
                continue
            try:
                mac = normalize_mac(mac)
            except ShareError:
                continue
            rows.append({"ip": ip_text, "mac": mac, "state": states.get(int(row.State), "")})
    finally:
        iphlp.FreeMibTable(table)
    return rows


def neighbors(index):
    try:
        fast = _win32_neighbors(index)
    except OSError:
        fast = None
    if fast is not None:
        return fast
    data = run_ps(
        f"""
@(Get-NetNeighbor -InterfaceIndex {int(index)} -ErrorAction SilentlyContinue | ForEach-Object {{
  [pscustomobject]@{{
    IP = [string]$_.IPAddress
    Mac = [string]$_.LinkLayerAddress
    State = [string]$_.State
  }}
}})
"""
    )
    rows = []
    for row in as_list(data):
        mac = str(row.get("Mac") or "").replace("-", ":")
        if mac.lower() in {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
            continue
        try:
            mac = normalize_mac(mac)
        except ShareError:
            continue
        rows.append({"ip": row.get("IP") or "", "mac": mac, "state": row.get("State") or ""})
    return rows


def battery_line():
    import ctypes
    from ctypes import wintypes

    class Status(ctypes.Structure):
        _fields_ = [
            ("ac", ctypes.c_byte),
            ("flag", ctypes.c_byte),
            ("percent", ctypes.c_byte),
            ("reserved", ctypes.c_byte),
            ("life", wintypes.DWORD),
            ("full", wintypes.DWORD),
        ]

    status = Status()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
        return ""
    if status.percent == 255 or (status.flag & 0x80):
        return ""
    if status.ac == 1:
        word = "Charging" if status.percent < 100 else "Full"
    elif status.ac == 0:
        word = "Discharging"
    else:
        word = "Unknown"
    return f"Battery {int(status.percent)}% ({word})"


def configure_ipv4(index, name, address, prefix):
    alias = _alias(name)
    run_ps(
        f"""
Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4 -Dhcp Disabled | Out-Null
Get-NetIPAddress -InterfaceIndex {int(index)} -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object {{ $_.IPAddress -notlike '169.254.*' }} |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
New-NetIPAddress -InterfaceIndex {int(index)} -IPAddress '{address}' -PrefixLength {int(prefix)} -AddressFamily IPv4 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex {int(index)} -ResetServerAddresses | Out-Null
'ok'
"""
    )
    return alias


def configure_ipv6(index, address):
    host, prefix = str(address).split("/")
    run_ps(
        f"""
$existing = Get-NetIPAddress -InterfaceIndex {int(index)} -IPAddress '{host}' -ErrorAction SilentlyContinue
if (-not $existing) {{
  New-NetIPAddress -InterfaceIndex {int(index)} -IPAddress '{host}' -PrefixLength {int(prefix)} -AddressFamily IPv6 | Out-Null
}}
Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv6 -Dhcp Disabled -RouterDiscovery Disabled -Advertising Disabled | Out-Null
'ok'
"""
    )


def enable_forwarding(index, family):
    family_name = "IPv4" if family == 4 else "IPv6"
    previous = run_ps(
        f"""
$prev = (Get-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily {family_name}).Forwarding
Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily {family_name} -Forwarding Enabled | Out-Null
[string]$prev
"""
    )
    return str(previous or "Disabled")


def enable_forwarding_many(pairs):
    """Enable forwarding for [(index, family), ...] in one PowerShell call."""
    if not pairs:
        return []
    items = []
    for index, family in pairs:
        fam = "IPv4" if int(family) == 4 else "IPv6"
        items.append(f"@{{ Index = {int(index)}; Family = '{fam}'; Num = {int(family)} }}")
    joined = ", ".join(items)
    raw = run_ps(
        f"""
@(foreach ($pair in @({joined})) {{
  $prev = (Get-NetIPInterface -InterfaceIndex $pair.Index -AddressFamily $pair.Family).Forwarding
  Set-NetIPInterface -InterfaceIndex $pair.Index -AddressFamily $pair.Family -Forwarding Enabled | Out-Null
  [pscustomobject]@{{ Index = [int]$pair.Index; Family = [int]$pair.Num; Previous = [string]$prev }}
}})
"""
    )
    return [
        {
            "index": int(row.get("Index") or 0),
            "family": int(row.get("Family") or 4),
            "previous": str(row.get("Previous") or "Disabled"),
        }
        for row in as_list(raw)
    ]


def restore_forwarding(index, family, previous):
    family = "IPv4" if family == 4 else "IPv6"
    value = "Enabled" if str(previous).lower() == "enabled" else "Disabled"
    run_ps(
        f"Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily {family} -Forwarding {value} | Out-Null; 'ok'"
    )


def nat_class_missing(detail):
    """True when Windows has no MSFT_NetNat class for New-NetNat to use."""
    text = str(detail or "").lower()
    return (
        "0x80041010" in text
        or "invalid class" in text
        or "clase no válida" in text
        or "provider load failure" in text
    )


def _win_nat_ready():
    # New-NetNat needs MSFT_NetNat. Windows omits that class unless the
    # Hyper-V NAT provider is installed, and the call then fails with
    # "Invalid class" (HRESULT 0x80041010).
    try:
        answer = run_ps(
            """
$class = Get-CimClass -Namespace root/StandardCimv2 -ClassName MSFT_NetNat -ErrorAction SilentlyContinue
if ($class) { 'ready' } else { 'missing' }
"""
        )
    except ShareError:
        return False
    return str(answer or "").strip().lower() == "ready"


def ics_prefix_error(prefix):
    """Internet Connection Sharing can only hand out one /24."""
    try:
        iface = ipaddress.ip_interface(prefix)
    except ValueError:
        return "That address cannot be shared."
    if iface.network.prefixlen != 24:
        return "Windows on this computer can only share a /24 network. Choose an address like 10.42.0.1/24."
    return ""


def connection_sharing_script(wan_index, lan_index, action):
    """PowerShell that turns Internet Connection Sharing on or off for two adapters."""
    try:
        wan_index = int(wan_index)
        lan_index = int(lan_index)
    except (TypeError, ValueError) as exc:
        raise ShareError("Windows could not find the adapter to share.") from exc
    if action not in {"start", "stop"}:
        raise ShareError("Windows could not change Internet Connection Sharing.")
    if action == "start" and (wan_index <= 0 or lan_index <= 0 or wan_index == lan_index):
        raise ShareError("Internet Connection Sharing needs a WAN adapter and a different LAN adapter.")
    if action == "stop":
        change = """
    if ($cfg.SharingEnabled) { $cfg.DisableSharing() }
"""
        guard = ""
    else:
        change = """
    $kind = [int]$cfg.SharingConnectionType
    $want = $(if ($name -eq $wanName) { 0 } else { 1 })
    if ($cfg.SharingEnabled -and $kind -ne $want) { $cfg.DisableSharing() }
    if (-not $cfg.SharingEnabled) { $cfg.EnableSharing($want) }
"""
        guard = """
  } else {
    $other = $share.INetSharingConfigurationForINetConnection($conn)
    if ($other.SharingEnabled) {
      throw "Windows is already sharing $($props.Name). Turn that off, then start Connectite again."
    }
"""
    return f"""
$share = New-Object -ComObject HNetCfg.HNetShare
function ConnectionName([int]$index) {{
  $row = Get-CimInstance -ClassName Win32_NetworkAdapter | Where-Object {{ $_.InterfaceIndex -eq $index }} | Select-Object -First 1
  $name = [string]$row.NetConnectionID
  if (-not $name) {{ throw "Windows could not find a connection for adapter $index." }}
  return $name
}}
$wanIndex = {wan_index}
$lanIndex = {lan_index}
if ('{action}' -eq 'start') {{
  $wanName = ConnectionName $wanIndex
  $lanName = ConnectionName $lanIndex
}} else {{
  $wanName = ''
  $lanName = ''
  try {{ $wanName = ConnectionName $wanIndex }} catch {{ $wanName = '' }}
  try {{ $lanName = ConnectionName $lanIndex }} catch {{ $lanName = '' }}
  if (-not $wanName -and -not $lanName) {{ 'ok'; return }}
}}
if ('{action}' -eq 'start') {{
  $service = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
  if ($service -and $service.Status -ne 'Running') {{ Start-Service SharedAccess }}
}}
foreach ($conn in $share.EnumEveryConnection) {{
  $props = $share.NetConnectionProps($conn)
  $name = [string]$props.Name
  if ($name -eq $wanName -or $name -eq $lanName) {{
    $cfg = $share.INetSharingConfigurationForINetConnection($conn)
{change}{guard}  }}
}}
'ok'
"""


def _start_win_nat(prefix):
    network = str(ipaddress.ip_interface(prefix).network)
    result = run_ps(
        f"""
$class = Get-CimClass -Namespace root/StandardCimv2 -ClassName MSFT_NetNat -ErrorAction SilentlyContinue
if (-not $class) {{
  'missing'
}} else {{
  $existing = @(Get-NetNat -ErrorAction SilentlyContinue)
  foreach ($row in $existing) {{
    if ([string]$row.Name -eq 'Connectite') {{
      Remove-NetNat -Name Connectite -Confirm:$false | Out-Null
    }} else {{
      throw ("Windows already has a NAT named " + ($(if ($row.Name) {{ $row.Name }} else {{ 'another share' }})) + ". Stop that share before starting Connectite.")
    }}
  }}
  New-NetNat -Name Connectite -InternalIPInterfaceAddressPrefix '{network}' | Out-Null
  'ok'
}}
"""
    )
    return str(result or "").strip().lower() != "missing"


def _start_connection_sharing(wan_index, lan_index):
    run_ps(connection_sharing_script(wan_index, lan_index, "start"), timeout=90, sta=True)


def start_nat(prefix, wan_index=0, lan_index=0, scope_ready=False):
    """Start NAT. Returns 'winnat' or 'ics', and any scope values to restore later."""
    if _start_win_nat(prefix):
        return "winnat", {}
    problem = ics_prefix_error(prefix)
    if problem:
        raise ShareError(problem)
    previous = {}
    if not scope_ready:
        try:
            previous = set_scope_address(str(ipaddress.ip_interface(prefix).ip))
        except OSError as exc:
            raise ShareError("Windows could not prepare Internet Connection Sharing.") from exc
    try:
        _start_connection_sharing(wan_index, lan_index)
    except Exception:
        if previous:
            try:
                restore_scope_address(previous)
            except OSError:
                pass
        raise
    return "ics", previous


def stop_nat(wan_index=0, lan_index=0, nat_kind=""):
    run_ps(
        """
try {
  $nat = Get-NetNat -Name Connectite -ErrorAction Stop
  if ($nat) { Remove-NetNat -Name Connectite -Confirm:$false | Out-Null }
} catch {
  $text = "$_"
  if ($text -notmatch '0x80041010' -and $text -notmatch 'Invalid class' -and $text -notmatch 'Provider load failure') {
    throw
  }
}
'ok'
"""
    )
    if nat_kind != "winnat" and int(wan_index or 0) > 0 and int(lan_index or 0) > 0:
        run_ps(connection_sharing_script(wan_index, lan_index, "stop"), timeout=90, sta=True)


def allow_lan(name, http_port=53902):
    alias = _alias(name)
    if isinstance(http_port, (tuple, list, set)):
        ports = [int(p) for p in http_port if 1 <= int(p) <= 65535]
    else:
        single = int(http_port or 53902)
        ports = [single] if 1 <= single <= 65535 else [53902]
    if not ports:
        ports = [53902]
    port_expr = "@(" + ",".join(f"'{p}'" for p in ports) + ")"
    run_ps(
        f"""
Get-NetFirewallRule -Group Connectite -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
$rules = @(
  @('Connectite DHCP','UDP','67'),
  @('Connectite DNS','UDP','53'),
  @('Connectite DNS TCP','TCP','53'),
  @('Connectite UDP 123','UDP','123'),
  @('Connectite status','TCP',{port_expr}),
  @('Connectite DHCPv6','UDP','547')
)
foreach ($rule in $rules) {{
  New-NetFirewallRule -DisplayName $rule[0] -Group Connectite -Direction Inbound -Action Allow `
    -Protocol $rule[1] -LocalPort $rule[2] -Profile Any -InterfaceAlias '{alias}' | Out-Null
}}
'ok'
"""
    )


def multicore_tuning_script(names):
    """Build PowerShell to enable multicore RSS and disable RSC offload stalls."""
    cleaned = []
    seen = set()
    for name in names or []:
        text = _text(name)
        if text and text not in seen:
            seen.add(text)
            cleaned.append(f"'{_alias(text)}'")
    if not cleaned:
        return "@()"
    array = ", ".join(cleaned)
    return f"""
$rows = @()
foreach ($n in @({array})) {{
  $rss = Get-NetAdapterRss -Name $n -ErrorAction SilentlyContinue | Select-Object -First 1
  $rsc = Get-NetAdapterRsc -Name $n -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($rss -or $rsc) {{
    $rows += [pscustomobject]@{{
      name = $n
      rss = if ($rss) {{ [bool]$rss.Enabled }} else {{ $null }}
      rsc4 = if ($rsc) {{ [bool]$rsc.IPv4Enabled }} else {{ $null }}
      rsc6 = if ($rsc) {{ [bool]$rsc.IPv6Enabled }} else {{ $null }}
    }}
  }}
  Enable-NetAdapterRss -Name $n -ErrorAction SilentlyContinue | Out-Null
  Disable-NetAdapterRsc -Name $n -IPv4 -IPv6 -ErrorAction SilentlyContinue | Out-Null
}}
@($rows)
"""


def tune_multicore_networking(wan_name, lan_name):
    """Enable kernel multi-core RSS and turn off RSC on active WAN/LAN adapters."""
    script = multicore_tuning_script([wan_name, lan_name])
    if script == "@()":
        return []
    try:
        return as_list(run_ps(script))
    except ShareError:
        return []


def restore_nic_tuning_lines(rows):
    lines = []
    for row in rows or []:
        name = _text((row or {}).get("name"))
        if not name:
            continue
        alias = _alias(name)
        rss = row.get("rss")
        if rss is True:
            lines.append(f"Enable-NetAdapterRss -Name '{alias}' -ErrorAction SilentlyContinue | Out-Null")
        elif rss is False:
            lines.append(f"Disable-NetAdapterRss -Name '{alias}' -ErrorAction SilentlyContinue | Out-Null")
        if row.get("rsc4") is True and row.get("rsc6") is True:
            lines.append(f"Enable-NetAdapterRsc -Name '{alias}' -IPv4 -IPv6 -ErrorAction SilentlyContinue | Out-Null")
        else:
            if row.get("rsc4") is True:
                lines.append(f"Enable-NetAdapterRsc -Name '{alias}' -IPv4 -ErrorAction SilentlyContinue | Out-Null")
            if row.get("rsc6") is True:
                lines.append(f"Enable-NetAdapterRsc -Name '{alias}' -IPv6 -ErrorAction SilentlyContinue | Out-Null")
    return lines


def close_lan_firewall():
    run_ps(
        """
Get-NetFirewallRule -Group Connectite -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
'ok'
"""
    )


def return_to_dhcp(index, name, ipv6=""):
    """Make the LAN adapter a normal DHCP client again."""
    extra = ""
    if ipv6:
        host = ipv6.split("/")[0]
        extra = (
            f"Remove-NetIPAddress -InterfaceIndex {int(index)} -IPAddress '{host}' "
            "-Confirm:$false -ErrorAction SilentlyContinue | Out-Null\n"
        )
    run_ps(
        f"""
Get-NetIPAddress -InterfaceIndex {int(index)} -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
{extra}Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily IPv4 -Dhcp Enabled -Forwarding Disabled | Out-Null
Set-DnsClientServerAddress -InterfaceIndex {int(index)} -ResetServerAddresses -ErrorAction SilentlyContinue | Out-Null
'ok'
"""
    )
    try:
        _hidden(["ipconfig", "/renew", name], timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return


def add_prefix_route(index, prefix, nexthop):
    run_ps(
        f"""
New-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {int(index)} -NextHop '{nexthop}' `
  -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
'ok'
"""
    )


def remove_prefix_route(index, prefix):
    run_ps(
        f"""
Remove-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {int(index)} -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
'ok'
"""
    )


def _win32_ipv6_routes():
    api = _iphlp_structures()
    ctypes = api["ctypes"]
    iphlp = api["iphlp"]
    table = ctypes.c_void_p()
    if iphlp.GetIpForwardTable2(socket.AF_INET6, ctypes.byref(table)) != 0 or not table.value:
        return None
    rows = []
    try:
        num = ctypes.c_ulong.from_address(table.value).value
        row_type = api["MIB_IPFORWARD_ROW2"]
        sz = ctypes.sizeof(row_type)
        base = table.value + 8
        for i in range(num):
            row = row_type.from_address(base + i * sz)
            addr = ipaddress.IPv6Address(bytes(row.DestinationPrefix.Prefix.Ipv6.sin6_addr))
            plen = int(row.DestinationPrefix.PrefixLength)
            rows.append({"Prefix": f"{addr}/{plen}", "Index": int(row.InterfaceIndex)})
    finally:
        iphlp.FreeMibTable(table)
    return rows


def ipv6_routes(lan_index):
    try:
        rows = _win32_ipv6_routes()
    except OSError:
        rows = None
    if rows is None:
        data = run_ps(
            """
@(Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{
    Prefix = [string]$_.DestinationPrefix
    Index = [int]$_.InterfaceIndex
  }
})
"""
        )
        rows = as_list(data)
    onlink = []
    delegated = []
    for row in rows:
        try:
            net = ipaddress.ip_network(row.get("Prefix") or "", strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0 or net.network_address.is_unspecified:
            continue
        if net.network_address.is_link_local or net.network_address.is_multicast or net.network_address.is_loopback:
            continue
        if net.prefixlen > 64:
            continue
        if net.prefixlen == 64:
            onlink.append(net)
            continue
        if 16 <= net.prefixlen < 64 and int(row.get("Index") or 0) != int(lan_index):
            delegated.append(net)
    return onlink, delegated


def _scope_values():
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCOPE_KEY, 0, winreg.KEY_READ)
    except OSError:
        return {}
    found = {}
    with key:
        for name in ("ScopeAddress", "ScopeAddressBackup", "StandaloneDhcpAddress"):
            try:
                value, kind = winreg.QueryValueEx(key, name)
            except OSError:
                continue
            if kind == winreg.REG_SZ:
                found[name] = value
    return found


def set_scope_address(address):
    previous = _scope_values()
    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCOPE_KEY, 0, winreg.KEY_SET_VALUE)
    with key:
        for name in previous:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, address)
        if "ScopeAddress" not in previous:
            winreg.SetValueEx(key, "ScopeAddress", 0, winreg.REG_SZ, address)
    return previous


def restore_scope_address(previous):
    if not previous:
        return
    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCOPE_KEY, 0, winreg.KEY_SET_VALUE)
    with key:
        for name, value in previous.items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)


def start_hosted(ssid, password):
    _run(["netsh", "wlan", "set", "hostednetwork", "mode=allow", f"ssid={ssid}", f"key={password}"])
    try:
        _run(["netsh", "wlan", "start", "hostednetwork"], timeout=20)
    except ShareError:
        _hidden(["netsh", "wlan", "stop", "hostednetwork"])
        raise


def stop_hosted():
    _hidden(["netsh", "wlan", "stop", "hostednetwork"])
    _hidden(["netsh", "wlan", "set", "hostednetwork", "mode=disallow"])


_PREBUILT_AWAIT_DLL = str(Path(__file__).resolve().with_name("ConnectiteAwait.dll")).replace("'", "''")

# ConfigureAccessPointAsync returns IAsyncAction, not a tethering result.
# Casting that object to IAsyncOperation fails on the computers that run the hotspot.
_WINRT_AWAIT = (
    f"$prebuilt = '{_PREBUILT_AWAIT_DLL}'\n"
    + r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
if (Test-Path -LiteralPath $prebuilt) {
  Add-Type -LiteralPath $prebuilt
} else {
  $framework = if ([Environment]::Is64BitProcess) { 'Framework64' } else { 'Framework' }
  $csc = Join-Path $env:WINDIR "Microsoft.NET\$framework\v4.0.30319\csc.exe"
  $runtime = Join-Path $env:WINDIR "Microsoft.NET\$framework\v4.0.30319\System.Runtime.dll"
  $metaRoot = Join-Path $env:WINDIR 'System32\WinMetadata'
  if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $metaRoot = Join-Path $env:WINDIR 'Sysnative\WinMetadata'
  }
  $foundation = Join-Path $metaRoot 'Windows.Foundation.winmd'
  $networking = Join-Path $metaRoot 'Windows.Networking.winmd'
  if (-not (Test-Path -LiteralPath $csc) -or -not (Test-Path -LiteralPath $foundation)) {
    throw 'Windows could not prepare the hotspot helper.'
  }
  $work = Join-Path $env:TEMP ('ConnectiteAwait-' + [System.IO.Path]::GetRandomFileName())
  New-Item -ItemType Directory -Path $work -Force | Out-Null
  $dll = Join-Path $work 'ConnectiteAwait.dll'
  $src = Join-Path $work 'ConnectiteAwait.cs'
@'
using System;
using System.Threading;
using Windows.Foundation;
using Windows.Networking.NetworkOperators;

public static class ConnectiteAwait
{
    public static T Wait<T>(object operation)
    {
        IAsyncOperation<T> op = operation as IAsyncOperation<T>;
        if (op == null)
        {
            throw new InvalidOperationException("Windows returned a result Connectite could not read (" + NameOf(operation) + ").");
        }
        WaitDone(op);
        return op.GetResults();
    }

    public static void WaitAction(object operation)
    {
        IAsyncAction action = operation as IAsyncAction;
        if (action == null)
        {
            throw new InvalidOperationException("Windows returned a hotspot action Connectite could not read (" + NameOf(operation) + ").");
        }
        WaitDone(action);
        action.GetResults();
    }

    public static string WaitHotspot(object operation)
    {
        IAsyncOperation<NetworkOperatorTetheringOperationResult> op =
            operation as IAsyncOperation<NetworkOperatorTetheringOperationResult>;
        if (op == null)
        {
            throw new InvalidOperationException("Windows returned a hotspot result Connectite could not read (" + NameOf(operation) + ").");
        }
        WaitDone(op);
        NetworkOperatorTetheringOperationResult result = op.GetResults();
        string status = result.Status.ToString();
        string detail = result.AdditionalErrorMessage;
        if (status != "Success" && status != "AlreadyOn" && !string.IsNullOrEmpty(detail))
        {
            return status + " (" + detail + ")";
        }
        return status;
    }

    static string NameOf(object operation)
    {
        if (operation == null)
        {
            return "null";
        }
        return operation.GetType().FullName;
    }

    static void WaitDone(IAsyncInfo info)
    {
        int spins = 0;
        while (info.Status == AsyncStatus.Started)
        {
            if (spins > 600)
            {
                throw new TimeoutException("Windows took too long.");
            }
            Thread.Sleep(50);
            spins++;
        }
        if (info.Status == AsyncStatus.Error)
        {
            Exception error = info.ErrorCode;
            if (error != null)
            {
                throw error;
            }
            throw new InvalidOperationException("Windows could not finish the Wi-Fi broadcast.");
        }
        if (info.Status == AsyncStatus.Canceled)
        {
            throw new InvalidOperationException("Windows canceled the Wi-Fi broadcast.");
        }
    }
}
'@ | Set-Content -LiteralPath $src -Encoding UTF8
  & $csc /nologo /target:library "/out:$dll" "/r:$runtime" "/r:$foundation" "/r:$networking" $src
  Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
  if ($LASTEXITCODE -ne 0) { throw 'Windows could not prepare the hotspot helper.' }
  Add-Type -LiteralPath $dll
}
function Await($task, $type) {
  $method = [ConnectiteAwait].GetMethod('Wait').MakeGenericMethod($type)
  return $method.Invoke($null, @($task))
}
function AwaitAction($task) {
  if ($null -eq $task) { throw 'Windows did not return a hotspot action.' }
  [ConnectiteAwait]::WaitAction($task)
}
function AwaitHotspot($task) {
  if ($null -eq $task) { throw 'Windows did not return a hotspot result.' }
  return [ConnectiteAwait]::WaitHotspot($task)
}
"""
)


def _await_script(action):
    return (
        _WINRT_AWAIT
        + """
[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime] | Out-Null
$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if ($null -eq $profile) { throw 'Windows has no internet connection to share over Wi-Fi.' }
$manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
"""
        + action
    )


def start_hotspot(ssid, password, band):
    band_value = {"bg": 1, "a": 2}.get(band, 0)
    run_ps(
        _await_script(
            f"""
$config = $manager.GetCurrentAccessPointConfiguration()
$config.Ssid = $env:CONNECTITE_HOTSPOT_SSID
$config.Passphrase = $env:CONNECTITE_HOTSPOT_PASS
if ({band_value} -eq 1) {{ $config.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::TwoPointFourGigahertz }}
elseif ({band_value} -eq 2) {{ $config.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::FiveGigahertz }}
else {{ $config.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]::Auto }}
AwaitAction ($manager.ConfigureAccessPointAsync($config))
$started = AwaitHotspot ($manager.StartTetheringAsync())
if ($started -ne 'Success' -and $started -ne 'AlreadyOn') {{ throw ('Windows could not start the Wi-Fi broadcast: ' + $started) }}
'ok'
"""
        ),
        timeout=40,
        env={
            "CONNECTITE_HOTSPOT_SSID": ssid,
            "CONNECTITE_HOTSPOT_PASS": password,
        },
    )


def stop_hotspot():
    try:
        run_ps(
            _await_script(
                """
AwaitHotspot ($manager.StopTetheringAsync()) | Out-Null
'ok'
"""
            ),
            timeout=20,
        )
    except ShareError:
        return


def wait_for_broadcast_adapter(before):
    known = {int(index) for index in before}
    for attempt in range(12):
        time.sleep(0.5)
        snap = snapshot()
        for item in snap["hidden"]:
            if item["index"] in known:
                continue
            if item.get("status", "").lower() != "up":
                continue
            text = f"{item['name']} {item['description']}".lower()
            if "hosted" in text or "direct" in text or "hotspot" in text:
                return item
            if item["virtual"] and item["kind"] == "wifi":
                return item
        if attempt >= 6:
            for item in snap["hidden"]:
                if item["index"] in known:
                    continue
                if item.get("status", "").lower() in {"disabled", "not present"}:
                    continue
                text = f"{item['name']} {item['description']}".lower()
                if "hosted" in text or "direct" in text or "hotspot" in text:
                    return item
    return None


def connect_wifi_profile(profile):
    if not profile:
        return
    if not re.fullmatch(r"[^\"\r\n]{1,64}", profile):
        return
    _hidden(["netsh", "wlan", "connect", f"name={profile}"])


def set_wifi_autoconfig(interface_name, enabled):
    """Pause background WLAN scans on a dedicated Wi-Fi AP radio while sharing."""
    name = _text(interface_name)
    if not name:
        return False
    flag = "yes" if enabled else "no"
    try:
        done = _hidden(["netsh", "wlan", "set", "autoconfig", f"enabled={flag}", f"interface={name}"], timeout=10)
        return done.returncode == 0
    except OSError:
        return False


def lid_actions():
    try:
        text = _run(["powercfg", "/q", "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION"], timeout=15)
    except ShareError:
        return None, None
    ac = dc = None
    for line in text.splitlines():
        if "Current AC Power Setting Index" in line:
            ac = int(line.split(":")[-1].strip(), 16)
        elif "Current DC Power Setting Index" in line:
            dc = int(line.split(":")[-1].strip(), 16)
    return ac, dc


def set_lid(index):
    for flag in ("/setacvalueindex", "/setdcvalueindex"):
        _hidden(["powercfg", flag, "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION", str(int(index))])
    _hidden(["powercfg", "/setactive", "SCHEME_CURRENT"])


class StayAwake:
    """Keep the computer from sleeping, including when the lid is closed."""

    def __init__(self):
        self.handle = None
        self.lid = (None, None)
        self.active = False

    def start(self):
        import ctypes
        from ctypes import wintypes

        class Reason(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.ULONG),
                ("Flags", wintypes.DWORD),
                ("SimpleReasonString", wintypes.LPCWSTR),
            ]

        kernel = ctypes.windll.kernel32
        reason = Reason(0, 1, "Routing the network")
        kernel.PowerCreateRequest.restype = ctypes.c_void_p
        kernel.PowerCreateRequest.argtypes = [ctypes.POINTER(Reason)]
        self.handle = kernel.PowerCreateRequest(ctypes.byref(reason))
        if self.handle:
            kernel.PowerSetRequest.argtypes = [ctypes.c_void_p, ctypes.c_int]
            kernel.PowerSetRequest(self.handle, 1)
            kernel.PowerSetRequest(self.handle, 3)
        kernel.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel.SetThreadExecutionState.restype = wintypes.DWORD
        kernel.SetThreadExecutionState(0x80000000 | 0x00000001 | 0x00000040)
        self.lid = lid_actions()
        set_lid(0)
        self.active = True

    def stop(self):
        if not self.active and self.handle is None and self.lid == (None, None):
            return
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.windll.kernel32
        if self.handle:
            kernel.PowerClearRequest.argtypes = [ctypes.c_void_p, ctypes.c_int]
            kernel.PowerClearRequest(self.handle, 1)
            kernel.PowerClearRequest(self.handle, 3)
            kernel.CloseHandle(self.handle)
            self.handle = None
        kernel.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel.SetThreadExecutionState.restype = wintypes.DWORD
        kernel.SetThreadExecutionState(0x80000000)
        ac, dc = self.lid
        if ac is not None:
            _hidden(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION", str(ac)])
        if dc is not None:
            _hidden(["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "LIDACTION", str(dc)])
        if ac is not None or dc is not None:
            _hidden(["powercfg", "/setactive", "SCHEME_CURRENT"])
        self.lid = (None, None)
        self.active = False


def address_ready(index, ip, attempts=10):
    """True when that IPv4 address is on the adapter. Used after the Windows hotspot starts."""
    for _ in range(attempts):
        for row in snapshot()["addresses"]:
            if row["index"] == int(index) and row["ip"] == ip:
                return True
        time.sleep(0.5)
    return False


def adapter_bytes(name):
    try:
        api = _iphlp_structures()
        ctypes = api["ctypes"]
        iphlp = api["iphlp"]
        luid = ctypes.c_uint64()
        if iphlp.ConvertInterfaceAliasToLuid(str(name), ctypes.byref(luid)) == 0:
            row = api["MIB_IF_ROW2"]()
            row.InterfaceLuid = luid.value
            if iphlp.GetIfEntry2(ctypes.byref(row)) == 0:
                return {"received": int(row.InOctets), "sent": int(row.OutOctets)}
    except OSError:
        pass
    alias = _alias(name)
    data = run_ps(
        f"""
$stats = Get-NetAdapterStatistics -Name '{alias}'
[pscustomobject]@{{ Received = [int64]$stats.ReceivedBytes; Sent = [int64]$stats.SentBytes }}
"""
    )
    if not isinstance(data, dict):
        return None
    return {"received": int(data.get("Received") or 0), "sent": int(data.get("Sent") or 0)}


def link_local(index):
    """The LAN adapter's IPv6 link-local address, without a zone id."""
    try:
        api = _iphlp_structures()
        ctypes = api["ctypes"]
        iphlp = api["iphlp"]
        table = ctypes.c_void_p()
        if iphlp.GetUnicastIpAddressTable(socket.AF_INET6, ctypes.byref(table)) == 0 and table.value:
            try:
                num = ctypes.c_ulong.from_address(table.value).value
                row_type = api["MIB_UNICASTIPADDRESS_ROW"]
                sz = ctypes.sizeof(row_type)
                base = table.value + 8
                target = int(index)
                for i in range(num):
                    row = row_type.from_address(base + i * sz)
                    if row.InterfaceIndex != target:
                        continue
                    addr = ipaddress.IPv6Address(bytes(row.Address.Ipv6.sin6_addr))
                    if addr.is_link_local:
                        return str(addr)
                return ""
            finally:
                iphlp.FreeMibTable(table)
    except OSError:
        pass
    try:
        data = run_ps(
            f"""
@(Get-NetIPAddress -InterfaceIndex {int(index)} -AddressFamily IPv6 -ErrorAction SilentlyContinue |
  Where-Object {{ $_.IPAddress -like 'fe80:*' }} |
  Select-Object -First 1 -ExpandProperty IPAddress)
"""
        )
    except ShareError:
        return ""
    if isinstance(data, str):
        return data.split("%")[0]
    if isinstance(data, list) and data:
        return str(data[0]).split("%")[0]
    return ""


def state_path():
    from netlogic import data_dir

    return data_dir() / STATE_NAME


def load_saved_state():
    path = state_path()
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_saved_state(state):
    from netlogic import data_dir

    folder = data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / STATE_NAME
    if state is None:
        path.unlink(missing_ok=True)
        return
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def restore_saved(state=None):
    """Undo a share. Safe to call when nothing is shared."""
    state = load_saved_state() if state is None else state
    if not state or not state.get("active"):
        return
    errors = []
    index = int(state.get("lan_index") or 0)
    name = state.get("lan_name") or ""
    nat_kind = str(state.get("nat") or "")
    try:
        stop_nat(state.get("ics_wan_index") or 0, state.get("ics_lan_index") or 0, nat_kind=nat_kind)
    except ShareError as exc:
        errors.append(str(exc))

    ps_lines = [
        "Get-NetFirewallRule -Group Connectite -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
    ]
    for route in state.get("pd_routes") or []:
        text = str(ipaddress.ip_network(str(route), strict=False))
        ps_lines.append(
            f"Remove-NetRoute -DestinationPrefix '{text}' -InterfaceIndex {index} -Confirm:$false -ErrorAction SilentlyContinue | Out-Null"
        )
    for row in state.get("forwarding") or []:
        fam = "IPv4" if int(row["family"]) == 4 else "IPv6"
        val = "Enabled" if str(row["previous"]).lower() == "enabled" else "Disabled"
        ps_lines.append(
            f"Set-NetIPInterface -InterfaceIndex {int(row['index'])} -AddressFamily {fam} -Forwarding {val} -ErrorAction SilentlyContinue | Out-Null"
        )
    if index and name:
        ps_lines.append(
            f"Get-NetIPAddress -InterfaceIndex {index} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue | Out-Null"
        )
        ipv6 = state.get("our_ipv6") or ""
        if ipv6:
            host = str(ipaddress.ip_address(ipv6.split("/")[0]))
            ps_lines.append(
                f"Remove-NetIPAddress -InterfaceIndex {index} -IPAddress '{host}' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null"
            )
        ps_lines.append(
            f"Set-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -Dhcp Enabled -Forwarding Disabled -ErrorAction SilentlyContinue | Out-Null"
        )
        ps_lines.append(
            f"Set-DnsClientServerAddress -InterfaceIndex {index} -ResetServerAddresses -ErrorAction SilentlyContinue | Out-Null"
        )
    ps_lines.extend(restore_nic_tuning_lines(state.get("nic_tuning")))
    ps_lines.append("'ok'")
    try:
        run_ps("\n".join(ps_lines))
    except ShareError as exc:
        errors.append(str(exc))
    if index and name:
        try:
            _hidden(["ipconfig", "/renew", name], timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            pass
    mode = state.get("hotspot") or ""
    if mode == "hosted":
        stop_hosted()
    elif mode == "ics":
        stop_hotspot()
    try:
        restore_scope_address(state.get("scope_before") or {})
    except OSError as exc:
        errors.append(str(exc))
    awake = StayAwake()
    awake.lid = (state.get("lid_ac"), state.get("lid_dc"))
    awake.active = bool(state.get("stay_awake"))
    try:
        awake.stop()
    except OSError as exc:
        errors.append(str(exc))
    connect_wifi_profile(state.get("wifi_profile") or "")
    if state.get("autoconfig_iface"):
        set_wifi_autoconfig(state["autoconfig_iface"], True)
    if errors:
        try:
            save_saved_state(state)
        except OSError:
            pass
        raise ShareError(errors[0])
    save_saved_state(None)


def bind_udp(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind((host, port))
    return sock
