"""Address ranges, DNS, Wi-Fi checks, pins, and saved settings.

These rules match Connectite for Linux 1.3. Nothing in this module changes
the Windows network.
"""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import os
import re
from ctypes import wintypes
from pathlib import Path

APP_VERSION = "v0.8.24"
LOCAL_WAN = "none"
LOCAL_IPV6 = "fd42:4242:4242::1/64"
_DPAPI_PREFIX = "dpapi:"
_DPAPI_ENTROPY = b"Connectite.Windows.WiFiPassword.v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01

ADDRESS_PRESETS = (
    ("10.42.0.1/24", "10.42.0.1/24"),
    ("192.168.137.1/24", "192.168.137.1/24"),
    ("192.168.42.1/24", "192.168.42.1/24"),
    ("172.16.42.1/24", "172.16.42.1/24"),
    ("10.10.10.1/24", "10.10.10.1/24"),
    ("custom", "Custom"),
)
POOL_OPTIONS = (
    ("standard", "Standard"),
    ("wide", "Entire network"),
    ("small", "20 addresses"),
    ("custom", "Custom"),
)
DNS_OPTIONS = (
    ("auto", "This computer"),
    ("cloudflare", "Cloudflare"),
    ("google", "Google"),
    ("quad9", "Quad9"),
    ("custom", "Custom"),
)
IPV6_PRESETS = (
    ("auto", "From the internet connection"),
    ("fd42:4242:4242::1/64", "fd42:4242:4242::/64"),
    ("fd00:10:42::1/64", "fd00:10:42::/64"),
    ("fd12:3456:789a::1/64", "fd12:3456:789a::/64"),
    ("custom", "Custom"),
)
SECURITY_OPTIONS = (
    ("wpa2", "WPA2 Personal"),
    ("wpa3", "WPA3 Personal"),
    ("owe", "Enhanced Open"),
    ("open", "Open"),
)
BAND_OPTIONS = (
    ("auto", "Automatic"),
    ("bg", "2.4 GHz"),
    ("a", "5 GHz"),
)
SECURITY_IDS = ("wpa2", "wpa3", "owe", "open")
BAND_24 = (1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13)
BAND_5 = (36, 40, 44, 48, 149, 153, 157, 161, 165)
DNS_SERVERS = {
    "cloudflare": ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
    "google": ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
    "quad9": ("9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"),
}
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
LAN_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
NEIGH_STATES = {"reachable", "stale", "delay", "probe", "permanent"}

# Closing the window must leave an active share running.
CLOSE_STOPS_SHARE = False


class ShareError(Exception):
    pass


def user_dir():
    base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    path = Path(base) / "Connectite"
    path.mkdir(parents=True, exist_ok=True)
    return path


def data_dir():
    base = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(base) / "Connectite"


def settings_path():
    return user_dir() / "settings.json"


def default_settings():
    return {
        "source": "",
        "target": "",
        "ipv4": True,
        "ipv6": True,
        "address": "10.42.0.1/24",
        "dhcp_pool": "standard",
        "dhcp_start": "",
        "dhcp_end": "",
        "dns": "auto",
        "dns_custom": "",
        "ipv6_prefix": "auto",
        "ipv6_address": "",
        "ipv6_pool": "standard",
        "ipv6_start": "",
        "ipv6_end": "",
        "ssid": "Connectite",
        "password": "",
        "security": "wpa2",
        "band": "auto",
        "autostart": False,
        "stay_awake": True,
        "reservations": [],
    }


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _dpapi_blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    return buf, _DATA_BLOB(len(data), ptr)


def protect_secret(secret):
    """Encrypt a secret for the current Windows user with DPAPI."""
    text = str(secret or "")
    if not text:
        return ""
    if os.name != "nt":
        raise ShareError("Windows DPAPI is required to protect the Wi-Fi password.")
    raw = text.encode("utf-8")
    in_buf, in_blob = _dpapi_blob(raw)
    ent_buf, ent_blob = _dpapi_blob(_DPAPI_ENTROPY)
    out_blob = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "Connectite Wi-Fi Password",
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    del in_buf, ent_buf
    if not ok:
        raise ShareError("Windows could not protect the Wi-Fi password for storage.")
    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
    return _DPAPI_PREFIX + base64.b64encode(encrypted).decode("ascii")


def unprotect_secret(token):
    """Decrypt a DPAPI-protected secret stored by protect_secret."""
    value = str(token or "").strip()
    if not value:
        return ""
    if not value.startswith(_DPAPI_PREFIX):
        raise ShareError("Saved Wi-Fi password format is not recognized.")
    try:
        raw = base64.b64decode(value[len(_DPAPI_PREFIX) :], validate=True)
    except ValueError as exc:
        raise ShareError("Saved Wi-Fi password could not be decoded.") from exc
    if not raw:
        return ""
    if os.name != "nt":
        raise ShareError("Windows DPAPI is required to read the Wi-Fi password.")
    in_buf, in_blob = _dpapi_blob(raw)
    ent_buf, ent_blob = _dpapi_blob(_DPAPI_ENTROPY)
    out_blob = _DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    del in_buf, ent_buf
    if not ok:
        raise ShareError("Windows could not decrypt the saved Wi-Fi password for this account.")
    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ShareError("Saved Wi-Fi password could not be decoded.") from exc


def load_settings(path=None):
    path = Path(path) if path else settings_path()
    defaults = default_settings()
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        saved = {}
    if not isinstance(saved, dict):
        saved = {}
    defaults.update({key: saved[key] for key in defaults if key in saved and key != "password"})
    if defaults.get("band") == "auto" and saved.get("channel") not in (None, "", "0", 0):
        try:
            defaults["band"] = "bg" if int(saved["channel"]) <= 14 else "a"
        except (TypeError, ValueError):
            defaults["band"] = "auto"
    protected = saved.get("password_protected")
    legacy_password = saved.get("password")
    if isinstance(protected, str) and protected.strip():
        try:
            defaults["password"] = unprotect_secret(protected)
        except ShareError:
            defaults["password"] = ""
            defaults["_password_unreadable"] = True
    elif isinstance(legacy_password, str) and legacy_password:
        defaults["password"] = legacy_password
        try:
            save_settings(defaults, path)
        except (OSError, ShareError):
            pass
    rows = defaults.get("reservations")
    if not isinstance(rows, list):
        defaults["reservations"] = []
    else:
        defaults["reservations"] = [row for row in rows if isinstance(row, dict)]
    return defaults


def save_settings(settings, path=None):
    path = Path(path) if path else settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    stored = dict(settings)
    secret = str(stored.pop("password", "") or "")
    stored.pop("_password_unreadable", None)
    stored.pop("channel", None)
    stored["password_protected"] = protect_secret(secret) if secret else ""
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(stored, indent=2) + "\n", encoding="utf-8")
    lock_to_user(tmp)
    tmp.replace(path)
    lock_to_user(path)


def lock_to_user(path):
    """Keep the Wi-Fi password readable by this user only."""
    path = Path(path)
    if os.name != "nt" or not path.exists():
        return
    user = os.environ.get("USERNAME") or ""
    if not user:
        return
    import subprocess

    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)", "SYSTEM:(R,W)"],
        capture_output=True,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def parse_share_address(text):
    raw = (text or "").strip()
    try:
        iface = ipaddress.ip_interface(raw)
    except ValueError as exc:
        raise ShareError("Use an address such as 10.42.0.1/24.") from exc
    if not isinstance(iface.ip, ipaddress.IPv4Address):
        raise ShareError("The share address must be IPv4, such as 10.42.0.1/24.")
    if iface.network.prefixlen < 16 or iface.network.prefixlen > 28:
        raise ShareError("Use a prefix between /16 and /28, such as 10.42.0.1/24.")
    if iface.ip in (iface.network.network_address, iface.network.broadcast_address):
        raise ShareError("Use a host address, such as 10.42.0.1/24.")
    return f"{iface.ip}/{iface.network.prefixlen}"


def _standard_dhcp_start(iface, hosts):
    if iface.ip == hosts[0] and len(hosts) > 16:
        return hosts[9]
    start = hosts[0]
    if start == iface.ip and len(hosts) > 1:
        return hosts[1]
    return start


def dhcp_bounds(cidr, pool="standard", start_text="", end_text=""):
    address = parse_share_address(cidr)
    iface = ipaddress.ip_interface(address)
    hosts = list(iface.network.hosts())
    usable = [host for host in hosts if host != iface.ip]
    if not usable:
        raise ShareError("That network has no addresses left for DHCP.")
    pool = pool or "standard"
    if pool == "custom":
        try:
            start = ipaddress.IPv4Address((start_text or "").strip())
            end = ipaddress.IPv4Address((end_text or "").strip())
        except ValueError as exc:
            raise ShareError(
                "Enter the first and last DHCP addresses, such as 10.42.0.10 and 10.42.0.50."
            ) from exc
        if start not in iface.network or end not in iface.network:
            raise ShareError("The DHCP addresses have to be inside the shared network.")
        blocked = {iface.network.network_address, iface.network.broadcast_address}
        if start in blocked or end in blocked:
            raise ShareError("The DHCP range cannot include the network or broadcast address.")
        if start == iface.ip or end == iface.ip:
            raise ShareError("The DHCP range cannot include the shared adapter address.")
        if int(start) > int(end):
            raise ShareError("The first DHCP address has to come before the last one.")
        return start, end
    if pool == "wide":
        return usable[0], usable[-1]
    if pool == "small":
        start = _standard_dhcp_start(iface, hosts)
        index = usable.index(start) if start in usable else 0
        window = usable[index : index + 20]
        return window[0], window[-1]
    if pool != "standard":
        raise ShareError("Choose a DHCP range.")
    return _standard_dhcp_start(iface, hosts), usable[-1]


def dns_servers(mode, custom=""):
    mode = mode or "auto"
    if mode == "auto":
        return [], []
    if mode in DNS_SERVERS:
        chosen = DNS_SERVERS[mode]
    elif mode == "custom":
        tokens = [part.strip() for part in (custom or "").replace(",", " ").split() if part.strip()]
        if not tokens:
            raise ShareError("Enter at least one DNS server, such as 1.1.1.1 or 2606:4700:4700::1111.")
        if len(tokens) > 4:
            raise ShareError("Use up to four DNS servers.")
        chosen = []
        for token in tokens:
            try:
                chosen.append(str(ipaddress.ip_address(token)))
            except ValueError as exc:
                raise ShareError(f"{token} is not a DNS server address.") from exc
    else:
        raise ShareError("Choose a DNS option.")
    v4 = [addr for addr in chosen if ipaddress.ip_address(addr).version == 4]
    v6 = [addr for addr in chosen if ipaddress.ip_address(addr).version == 6]
    return v4, v6


def format_dns_choice(v4, v6):
    servers = [str(addr) for addr in [*v4, *v6]]
    if not servers:
        return "This computer"
    return ", ".join(servers)


def wan_iface(source):
    source = (source or "").strip()
    if source in {"", LOCAL_WAN}:
        return ""
    return source


def effective_ipv6_mode(mode, source):
    mode = mode or "auto"
    if wan_iface(source) or mode != "auto":
        return mode
    return LOCAL_IPV6


def parse_ipv6_prefix(text):
    raw = (text or "").strip()
    if not raw:
        raise ShareError("Use an IPv6 prefix such as fd42:4242:4242::1/64.")
    if "/" not in raw:
        raw += "/64"
    try:
        iface = ipaddress.ip_interface(raw)
    except ValueError as exc:
        raise ShareError("Use an IPv6 prefix such as fd42:4242:4242::1/64.") from exc
    if not isinstance(iface.ip, ipaddress.IPv6Address):
        raise ShareError("The IPv6 range has to be an IPv6 prefix, such as fd42:4242:4242::1/64.")
    if iface.network.prefixlen != 64:
        raise ShareError("Use a /64 prefix, such as fd42:4242:4242::1/64.")
    if iface.ip.is_multicast or iface.ip.is_loopback or iface.ip.is_link_local or iface.ip.is_unspecified:
        raise ShareError("Use a global or private IPv6 address, such as fd42:4242:4242::1/64.")
    if iface.ip == iface.network.network_address:
        gateway = iface.network.network_address + 1
        return f"{gateway}/64"
    return f"{iface.ip}/64"


def ipv6_choice(mode, custom=""):
    mode = mode or "auto"
    if mode == "auto":
        return ""
    if mode == "custom":
        return parse_ipv6_prefix(custom)
    return parse_ipv6_prefix(mode)


def _ipv6_host_offset(prefix, text):
    raw = (text or "").strip()
    if "/" in raw:
        raw = raw.split("/", 1)[0]
    try:
        address = ipaddress.IPv6Address(raw)
    except ValueError as exc:
        raise ShareError("Enter IPv6 DHCP addresses such as ::100 and ::1ff.") from exc
    if prefix:
        network = ipaddress.ip_interface(prefix).network
        if address not in network and (int(address) >> 64) != 0:
            raise ShareError("The IPv6 DHCP addresses have to be inside the shared prefix.")
    elif (int(address) >> 64) != 0:
        raise ShareError(
            "While the prefix comes from the internet connection, enter the host part, such as ::100 and ::1ff."
        )
    return int(address) & ((1 << 64) - 1)


def ipv6_pool_bounds(prefix, pool="standard", start_text="", end_text=""):
    prefix = prefix or ""
    pool = pool or "standard"
    gateway = 1
    if prefix:
        iface = ipaddress.ip_interface(prefix)
        gateway = int(iface.ip) - int(iface.network.network_address)

    def usable(start, end):
        if start in {0, gateway} or end in {0, gateway}:
            raise ShareError("The IPv6 DHCP range cannot include the shared adapter address.")
        if start > end:
            raise ShareError("The first IPv6 DHCP address has to come before the last one.")
        if end - start + 1 > 65536:
            raise ShareError("Use an IPv6 DHCP range of 65536 addresses or fewer.")
        return start, end

    if pool == "custom":
        return usable(_ipv6_host_offset(prefix, start_text), _ipv6_host_offset(prefix, end_text))
    if pool == "wide":
        start = 0x3 if gateway == 0x2 else 0x2
        return usable(start, 0xFFFF)
    if pool == "small":
        start = 0x101 if gateway == 0x100 else 0x100
        return usable(start, start + 19)
    if pool != "standard":
        raise ShareError("Choose an IPv6 DHCP range.")
    start = 0x101 if gateway == 0x100 else 0x100
    return usable(start, 0x1FF)


def format_ipv6_hosts(prefix, first, last):
    if not prefix:
        return f"::{first:x} – ::{last:x}"
    base = int(ipaddress.ip_interface(prefix).network.network_address)
    start = ipaddress.IPv6Address(base + first)
    end = ipaddress.IPv6Address(base + last)
    return f"{start} – {end}"


def normalize_mac(text):
    raw = (text or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(raw):
        raise ShareError("Use a device MAC address such as 02:11:22:33:44:55.")
    return raw


def normalize_lan_name(text):
    name = (text or "").strip().lower().replace(" ", "")
    if not name:
        return ""
    if name.endswith(".lan"):
        name = name[: -len(".lan")]
    if not LAN_NAME_RE.match(name) or name == "connectite":
        raise ShareError("Use a short name such as asus. The device is then asus.lan.")
    return name


def normalize_reservations(items, cidr):
    iface = ipaddress.ip_interface(parse_share_address(cidr))
    network = iface.network
    cleaned = []
    macs = set()
    ips = set()
    names = set()
    for item in items or []:
        if not isinstance(item, dict):
            raise ShareError("A pinned address is incomplete.")
        mac = normalize_mac(item.get("mac"))
        try:
            ip = ipaddress.IPv4Address(str(item.get("ip") or "").strip())
        except ValueError as exc:
            raise ShareError("A pinned address has to be an IPv4 address on the LAN.") from exc
        if ip not in network or ip in {network.network_address, network.broadcast_address, iface.ip}:
            raise ShareError(f"{ip} is outside the addresses devices can use.")
        name = normalize_lan_name(item.get("name"))
        if mac in macs or ip in ips or (name and name in names):
            raise ShareError("Each device, address, and name can be pinned once.")
        macs.add(mac)
        ips.add(ip)
        if name:
            names.add(name)
        cleaned.append({"mac": mac, "ip": str(ip), "name": name})
    return cleaned


def network_preview(
    address,
    pool="standard",
    start_text="",
    end_text="",
    dns_mode="auto",
    dns_custom="",
    ipv6_mode="auto",
    ipv6_custom="",
    ipv6_pool="standard",
    ipv6_start="",
    ipv6_end="",
):
    try:
        address = parse_share_address(address)
        start, end = dhcp_bounds(address, pool, start_text, end_text)
        v4, v6 = dns_servers(dns_mode, dns_custom)
        prefix = ipv6_choice(ipv6_mode, ipv6_custom)
        first, last = ipv6_pool_bounds(prefix, ipv6_pool, ipv6_start, ipv6_end)
    except ShareError as exc:
        return str(exc)
    dns = "This computer" if not v4 and not v6 else ", ".join([*v4, *v6])
    if prefix:
        gateway = ipaddress.ip_interface(prefix).ip
        ipv6 = f"IPv6 gateway {gateway}. DHCP {format_ipv6_hosts(prefix, first, last)}."
    else:
        ipv6 = f"IPv6 prefix from the internet connection. DHCP {format_ipv6_hosts('', first, last)}."
    return f"IPv4 gateway {address}. DHCP {start} – {end}. DNS {dns}.\n{ipv6}"


def address_overlaps(cidr, networks):
    """Return one overlapping network, or '' . The caller omits the adapter being replaced."""
    share = ipaddress.ip_interface(cidr).network
    for raw in networks:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if share.overlaps(net):
            return str(net)
    return ""


def normalize_security(value):
    security = (value or "wpa2").strip().lower()
    if security not in SECURITY_IDS:
        raise ShareError("Choose WPA2, WPA3, Enhanced Open, or Open.")
    return security


def normalize_band(value):
    band = (value or "auto").strip().lower().replace(" ", "")
    if band in {"", "auto", "automatic"}:
        return "auto"
    if band in {"bg", "2.4", "2.4ghz"}:
        return "bg"
    if band in {"a", "5", "5ghz"}:
        return "a"
    raise ShareError("Choose Automatic, 2.4 GHz, or 5 GHz.")


def normalize_channel(band, channel):
    if channel in (None, "", "0", 0, "auto"):
        number = 0
    else:
        try:
            number = int(channel)
        except (TypeError, ValueError) as exc:
            raise ShareError("Choose a channel, or leave it on Automatic.") from exc
    if band == "bg":
        allowed = set(BAND_24)
    elif band == "a":
        allowed = set(BAND_5)
    else:
        allowed = set(BAND_24) | set(BAND_5)
    if number and number not in allowed:
        raise ShareError("That channel is not available on the selected frequency.")
    if band == "auto" and number:
        band = "bg" if number <= 14 else "a"
    return band, number


def check_wifi(ssid, security, password, band, channel=0):
    ssid = (ssid or "").strip()
    if not ssid:
        raise ShareError("Enter a network name.")
    if len(ssid.encode()) > 32:
        raise ShareError("The network name must be 32 bytes or shorter.")
    security = normalize_security(security)
    band, number = normalize_channel(normalize_band(band), channel)
    if security in {"wpa2", "wpa3"}:
        if len(password or "") < 8:
            raise ShareError("The password must be at least 8 characters.")
        if len(password) > 63:
            raise ShareError("The password must be 63 characters or shorter.")
    return ssid, security, band, number


def describe_security(security):
    return {
        "wpa2": "WPA2 Personal",
        "wpa3": "WPA3 Personal",
        "owe": "Enhanced Open",
        "open": "Open",
    }.get(security or "", security or "Open")


def describe_frequency(band, channel, pinned=True):
    try:
        number = int(channel or 0)
    except (TypeError, ValueError):
        number = 0
    name = {"a": "5 GHz", "bg": "2.4 GHz"}.get(band or "", "Automatic")
    if number and pinned:
        return f"{name}, channel {number}"
    if name == "Automatic":
        return "Automatic. Windows chooses the channel."
    return f"{name}. Windows chooses the channel."


def share_plan(settings):
    """The addresses a new share will use. Raises ShareError when they are not usable."""
    source = settings.get("source") or ""
    ipv6_mode = effective_ipv6_mode(settings.get("ipv6_prefix") or "auto", source)
    enable_ipv4 = bool(settings.get("ipv4", True))
    enable_ipv6 = bool(settings.get("ipv6", True))
    if not enable_ipv4 and not enable_ipv6:
        raise ShareError("Turn on IPv4 or IPv6.")
    target = (settings.get("target") or "").strip()
    if not target:
        raise ShareError("Choose an adapter to share over.")
    plan = {
        "source": wan_iface(source),
        "target": target,
        "ipv4": enable_ipv4,
        "ipv6": enable_ipv6,
        "address": "",
        "dhcp_start": "",
        "dhcp_end": "",
        "dns_v4": [],
        "dns_v6": [],
        "ipv6_prefix": "",
        "host_first": 0x100,
        "host_last": 0x1FF,
        "reservations": [],
        "stay_awake": bool(settings.get("stay_awake", True)),
        "ssid": "",
        "security": "wpa2",
        "band": "auto",
        "channel": 0,
        "password": settings.get("password") or "",
    }
    v4, v6 = dns_servers(settings.get("dns") or "auto", settings.get("dns_custom") or "")
    plan["dns_v4"] = v4
    plan["dns_v6"] = v6
    if enable_ipv4:
        address = parse_share_address(settings.get("address") or "")
        start, end = dhcp_bounds(
            address,
            settings.get("dhcp_pool") or "standard",
            settings.get("dhcp_start") or "",
            settings.get("dhcp_end") or "",
        )
        plan["address"] = address
        plan["dhcp_start"] = str(start)
        plan["dhcp_end"] = str(end)
        plan["reservations"] = normalize_reservations(settings.get("reservations") or [], address)
    if enable_ipv6:
        plan["ipv6_prefix"] = ipv6_choice(ipv6_mode, settings.get("ipv6_address") or "")
        first, last = ipv6_pool_bounds(
            plan["ipv6_prefix"],
            settings.get("ipv6_pool") or "standard",
            settings.get("ipv6_start") or "",
            settings.get("ipv6_end") or "",
        )
        plan["host_first"] = first
        plan["host_last"] = last
    if target.startswith("wifi:"):
        if settings.get("_password_unreadable") and not (settings.get("password") or "") and normalize_security(settings.get("security")) in {"wpa2", "wpa3"}:
            raise ShareError(
                "Windows could not decrypt the saved Wi-Fi password for this account. "
                "Re-enter the hotspot password in Connectite and try again."
            )
        ssid, security, band, number = check_wifi(
            settings.get("ssid"),
            settings.get("security"),
            settings.get("password"),
            settings.get("band"),
            0,
        )
        plan["ssid"] = ssid
        plan["security"] = security
        plan["band"] = band
        plan["channel"] = number
    return plan


def group_neighbors(rows):
    """Group adapter neighbor rows into one line per device."""
    grouped = {}
    for row in rows:
        mac = normalize_mac(row.get("mac") or "") if row.get("mac") else ""
        if not mac:
            continue
        state = str(row.get("state") or "").lower()
        if state and state not in NEIGH_STATES:
            continue
        try:
            ip = ipaddress.ip_address(str(row.get("ip") or ""))
        except ValueError:
            continue
        if ip.is_link_local or ip.is_loopback or ip.is_multicast:
            continue
        item = grouped.setdefault(mac, {"mac": mac, "ipv4": "", "ipv6": "", "name": row.get("name") or ""})
        if ip.version == 4 and not item["ipv4"]:
            item["ipv4"] = str(ip)
        elif ip.version == 6 and not item["ipv6"]:
            item["ipv6"] = str(ip)
        if row.get("name") and not item["name"]:
            item["name"] = row["name"]
    return list(grouped.values())


def format_bytes(count):
    value = float(int(count))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1000
    return f"{int(count)} B"


def format_rate(bps):
    """Format bits/sec into a concise live throughput label."""
    rate = max(0.0, float(bps or 0.0))
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if rate < 1000.0 or unit == "Gbps":
            if unit == "bps":
                return f"{int(round(rate))} bps"
            return f"{rate:.1f} {unit}"
        rate /= 1000.0
    return "0 bps"
