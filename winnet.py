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


def run_ps(body, timeout=60, sta=False):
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
    try:
        done = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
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


def _kind(media, physical, description):
    blob = f"{media} {physical} {description}".lower()
    if any(word in blob for word in HIDE):
        return ""
    if "802.11" in blob or "wireless lan" in blob or "wi-fi" in blob or "wifi" in blob:
        return "wifi"
    if "802.3" in blob or "ethernet" in blob:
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
    try:
        drivers = wifi_drivers()
    except (ShareError, OSError):
        return
    if not drivers:
        return
    by_name = {row["name"]: row for row in drivers if row.get("name")}
    physical = [item for item in adapters if item.get("kind") == "wifi" and not item.get("virtual")]
    for item in physical:
        match = by_name.get(item.get("name") or "")
        if match and match.get("radios"):
            item["radios"] = match["radios"]
    missing = [item for item in physical if not item.get("radios")]
    radio_rows = [row for row in drivers if row.get("radios")]
    if len(missing) == 1 and len(radio_rows) == 1:
        missing[0]["radios"] = radio_rows[0]["radios"]


def snapshot():
    """Adapters, addresses, and the default route. Does not change anything."""
    data = run_ps(
        """
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
  $description = [string]$_.InterfaceDescription
  if (-not $description) { $description = [string]$_.DriverDescription }
  $row = [pscustomobject]@{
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
    DriverDate = $(if ($_.DriverDate) { '{0:yyyy-MM-dd}' -f $_.DriverDate } else { '' })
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
  }
  # Pipe the adapter. -Name treats * in "Local Area Connection* 9" as a wildcard.
  try {
    $hw = $_ | Get-NetAdapterHardwareInfo -ErrorAction SilentlyContinue
    if ($hw -is [System.Array]) { $hw = $hw | Select-Object -First 1 }
    if ($hw) {
      if ($null -ne $hw.Bus) { $row.Bus = [string]$hw.Bus }
      if ($null -ne $hw.Device) { $row.Device = [string]$hw.Device }
      if ($null -ne $hw.Function) { $row.Function = [string]$hw.Function }
    }
  } catch {}
  if ($row.Pnp) {
    try {
      $dev = Get-PnpDevice -InstanceId $row.Pnp -ErrorAction SilentlyContinue
      if ($dev) {
        $row.Friendly = [string]$dev.FriendlyName
        if ($dev.Manufacturer) { $row.Maker = [string]$dev.Manufacturer }
      }
    } catch {}
    try {
      $props = @(Get-PnpDeviceProperty -InstanceId $row.Pnp -KeyName @(
        'DEVPKEY_Device_LocationInfo',
        'DEVPKEY_Device_BusReportedDeviceDesc'
      ) -ErrorAction SilentlyContinue)
      foreach ($prop in $props) {
        $key = [string]$prop.KeyName
        $val = [string]$prop.Data
        if ($key -like '*LocationInfo*') { $row.Location = $val }
        elseif ($key -like '*BusReported*') { $row.BusReported = $val }
      }
    } catch {}
  }
  try {
    $adv = @($_ | Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue |
      Select-Object -First 64 | ForEach-Object {
        $value = ''
        if ($null -ne $_.DisplayValue) { $value = [string]$_.DisplayValue }
        if ($value.Length -gt 160) { $value = $value.Substring(0, 160) }
        [pscustomobject]@{ Name = [string]$_.DisplayName; Value = $value }
      })
    $row.Advanced = $adv
  } catch {}
  $row
})
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -notlike '127.*' } |
  ForEach-Object {
    [pscustomobject]@{
      Index = [int]$_.InterfaceIndex
      IP = [string]$_.IPAddress
      Prefix = [int]$_.PrefixLength
    }
  })
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Sort-Object RouteMetric, InterfaceMetric |
  ForEach-Object {
    [pscustomobject]@{
      Index = [int]$_.InterfaceIndex
      NextHop = [string]$_.NextHop
      Metric = [int]$_.RouteMetric
    }
  })
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.ServerAddresses } |
  ForEach-Object {
    [pscustomobject]@{
      Index = [int]$_.InterfaceIndex
      Servers = [string]($_.ServerAddresses -join ',')
    }
  })
[pscustomobject]@{ Adapters = $adapters; Addresses = $addresses; Routes = $routes; Dns = $dns }
""",
        timeout=90,
    )
    radios = wifi_interfaces()
    by_name = {row.get("name", ""): row for row in radios}
    adapters = []
    hidden = []
    for row in as_list(data.get("Adapters") if isinstance(data, dict) else None):
        description = row.get("Description") or ""
        kind = _kind(row.get("Media", ""), row.get("Physical", ""), description)
        phone = ""
        if kind != "wifi":
            phone = android_phone_from_windows(
                row.get("Driver") or "",
                row.get("Pnp") or "",
                description,
                row.get("Maker") or "",
                row.get("Friendly") or "",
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
            "friendly": row.get("Friendly") or "",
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
            "maker": _text(row.get("Maker")),
            "speed": _text(row.get("Speed")),
            "bus": _text(row.get("Bus")),
            "device": _text(row.get("Device")),
            "function": _text(row.get("Function")),
            "location": _text(row.get("Location")),
            "bus_reported": _text(row.get("BusReported")),
            "pnp": _text(row.get("Pnp")),
            "advanced": _advanced(row.get("Advanced")),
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


def neighbors(index):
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
    if status.flag == -128 or status.flag == 128 or status.percent in {0, 255}:
        if status.flag == 128:
            return ""
    if status.percent == 255:
        return ""
    if status.flag == 128:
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
    family = "IPv4" if family == 4 else "IPv6"
    previous = run_ps(
        f"(Get-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily {family}).Forwarding"
    )
    run_ps(
        f"Set-NetIPInterface -InterfaceIndex {int(index)} -AddressFamily {family} -Forwarding Enabled | Out-Null; 'ok'"
    )
    return str(previous or "Disabled")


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
    existing = run_ps(
        """
@(Get-NetNat -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ Name = [string]$_.Name; Prefix = [string]$_.InternalIPInterfaceAddressPrefix }
})
"""
    )
    for row in as_list(existing):
        if (row.get("Name") or "") == "Connectite":
            run_ps("Remove-NetNat -Name Connectite -Confirm:$false | Out-Null; 'ok'")
            continue
        raise ShareError(
            f"Windows already has a NAT named {row.get('Name') or 'another share'}. "
            "Stop that share before starting Connectite."
        )
    run_ps(
        f"New-NetNat -Name Connectite -InternalIPInterfaceAddressPrefix '{network}' | Out-Null; 'ok'"
    )


def _start_connection_sharing(wan_index, lan_index):
    run_ps(connection_sharing_script(wan_index, lan_index, "start"), timeout=90, sta=True)


def start_nat(prefix, wan_index=0, lan_index=0, scope_ready=False):
    """Start NAT. Returns 'winnat' or 'ics', and any scope values to restore later."""
    if _win_nat_ready():
        _start_win_nat(prefix)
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


def stop_nat(wan_index=0, lan_index=0):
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
    if int(wan_index or 0) > 0 and int(lan_index or 0) > 0:
        run_ps(connection_sharing_script(wan_index, lan_index, "stop"), timeout=90, sta=True)


def allow_lan(name):
    alias = _alias(name)
    run_ps(
        f"""
Get-NetFirewallRule -Group Connectite -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
$rules = @(
  @('Connectite DHCP','UDP',67),
  @('Connectite DNS','UDP',53),
  @('Connectite DNS TCP','TCP',53),
  @('Connectite UDP 123','UDP',123),
  @('Connectite status','TCP',80),
  @('Connectite DHCPv6','UDP',547)
)
foreach ($rule in $rules) {{
  New-NetFirewallRule -DisplayName $rule[0] -Group Connectite -Direction Inbound -Action Allow `
    -Protocol $rule[1] -LocalPort $rule[2] -Profile Any -InterfaceAlias '{alias}' | Out-Null
}}
'ok'
"""
    )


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


def ipv6_routes(lan_index):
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
    onlink = []
    delegated = []
    for row in as_list(data):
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
    safe_ssid = ssid.replace("'", "''")
    safe_pass = password.replace("'", "''")
    run_ps(
        _await_script(
            f"""
$config = $manager.GetCurrentAccessPointConfiguration()
$config.Ssid = '{safe_ssid}'
$config.Passphrase = '{safe_pass}'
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
    for _ in range(12):
        time.sleep(0.5)
        snap = snapshot()
        for item in snap["hidden"]:
            if item["index"] in known:
                continue
            text = f"{item['name']} {item['description']}".lower()
            if "hosted" in text or "direct" in text or "hotspot" in text:
                return item
        for item in snap["hidden"]:
            if item["index"] in known or item["kind"] != "wifi":
                continue
            if item["virtual"] and item["status"].lower() == "up":
                return item
    return None


def connect_wifi_profile(profile):
    if not profile:
        return
    if not re.fullmatch(r"[^\"\r\n]{1,64}", profile):
        return
    _hidden(["netsh", "wlan", "connect", f"name={profile}"])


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
    try:
        stop_nat(state.get("ics_wan_index") or 0, state.get("ics_lan_index") or 0)
    except ShareError as exc:
        errors.append(str(exc))
    try:
        close_lan_firewall()
    except ShareError as exc:
        errors.append(str(exc))
    for route in state.get("pd_routes") or []:
        try:
            remove_prefix_route(index, route)
        except ShareError as exc:
            errors.append(str(exc))
    for row in state.get("forwarding") or []:
        try:
            restore_forwarding(row["index"], row["family"], row["previous"])
        except ShareError as exc:
            errors.append(str(exc))
    if index and name:
        try:
            return_to_dhcp(index, name, state.get("our_ipv6") or "")
        except ShareError as exc:
            errors.append(str(exc))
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

