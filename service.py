"""Runs the share, DHCP, the status page, and stay-awake.

The window starts this process with administrator rights. Closing the
window leaves it running. Quit stops it, and if it does not answer, an
elevated halt ends the process. Stop sharing, Quit, or Connectite
--restore returns the LAN adapter to a normal DHCP client.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import ipaddress

import dhcp4
import ipv6core
import landns
import lanpage
import pktinfo
from netlogic import (
    ShareError,
    address_overlaps,
    data_dir,
    describe_frequency,
    describe_security,
    format_bytes,
    format_dns_choice,
    format_rate,
    group_neighbors,
    load_settings,
    lock_to_user,
    save_settings,
    share_plan,
    user_dir,
)
from winnet import (
    StayAwake,
    adapter_bytes,
    adapter_name,
    add_prefix_route,
    address_ready,
    allow_lan,
    bind_udp,
    enable_forwarding,
    enable_forwarding_many,
    bus_text,
    chip_name,
    find_adapter,
    hosted_supported,
    ipv6_routes,
    is_admin,
    link_local,
    load_saved_state,
    neighbors,
    other_networks,
    remove_prefix_route,
    restore_saved,
    run_ps,
    save_saved_state,
    set_scope_address,
    set_wifi_autoconfig,
    snapshot,
    start_hosted,
    start_hotspot,
    start_nat,
    stop_hosted,
    tune_multicore_networking,
    wait_for_broadcast_adapter,
    wan_dns,
    wan_text,
)

CONTROL_PORT = 47631
STATUS_HTTP_PORTS = (53902, 53903, 53904, 0)
DNS_CACHE_TTL = 30.0
DNS_CACHE_MAX = 1024
_MUTEX = None
_ACL_DONE = False


def _boost_process_performance():
    """Keep the sharing engine off Windows 11 Efficiency/EcoQoS throttling."""
    if os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.windll.kernel32
        handle = kernel.GetCurrentProcess()
        # ABOVE_NORMAL_PRIORITY_CLASS keeps DNS/DHCP responsive under load.
        kernel.SetPriorityClass(handle, 0x00008000)

        class PROCESS_POWER_THROTTLING_STATE(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.ULONG),
                ("ControlMask", wintypes.ULONG),
                ("StateMask", wintypes.ULONG),
            ]

        state = PROCESS_POWER_THROTTLING_STATE(1, 0x1, 0)
        kernel.SetProcessInformation(handle, 4, ctypes.byref(state), ctypes.sizeof(state))
    except (AttributeError, OSError):
        pass


def pythonw():
    exe = Path(sys.executable)
    sibling = exe.with_name("pythonw.exe")
    if sibling.exists():
        return str(sibling)
    return str(exe)


def app_script():
    return Path(__file__).resolve().parent / "connectite.py"


def log(message, secret=""):
    if secret:
        message = str(message).replace(str(secret), "********")
    try:
        folder = data_dir()
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with (folder / "engine.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{stamp} {message}\n")
    except OSError:
        return


def publish_status(payload):
    global _ACL_DONE
    folder = data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "status.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    if not _ACL_DONE:
        subprocess.run(
            ["icacls", str(path), "/grant", "*S-1-5-32-545:(R)", "*S-1-5-18:(F)"],
            capture_output=True,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        _ACL_DONE = True


def read_status():
    try:
        return json.loads((data_dir() / "status.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def ensure_token(folder=None):
    base = Path(folder) if folder else user_dir()
    base.mkdir(parents=True, exist_ok=True)
    path = base / "token"
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        token = ""
    if not token:
        token = secrets.token_hex(32)
        path.write_text(token + "\n", encoding="utf-8")
        lock_to_user(path)
    return token


def engine_listening():
    sock = socket.socket()
    sock.settimeout(0.3)
    try:
        sock.connect(("127.0.0.1", CONTROL_PORT))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def launch_detached(extra):
    """Start an elevated process that is not a child of this window."""
    program = pythonw()
    script = str(app_script())
    if is_admin():
        flags = 0x00000008 | 0x00000200 | 0x08000000 | 0x01000000
        command = [program, script, *extra]
        try:
            subprocess.Popen(command, creationflags=flags, close_fds=True)
        except OSError:
            subprocess.Popen(command, creationflags=flags & ~0x01000000, close_fds=True)
        return
    shell = ctypes_shell()
    params = subprocess.list2cmdline([script, *extra])
    result = shell.ShellExecuteW(None, "runas", program, params, None, 0)
    if not result or result <= 32:
        raise ShareError("Windows did not start Connectite. Approve the administrator prompt and try again.")


def ctypes_shell():
    import ctypes

    shell = ctypes.windll.shell32
    shell.ShellExecuteW.restype = ctypes.c_void_p
    shell.ShellExecuteW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_int,
    ]
    return shell


def send_command(command, timeout=15, **extra):
    token = ensure_token()
    payload = {"token": token, "command": command, **extra}
    sock = socket.create_connection(("127.0.0.1", CONTROL_PORT), timeout=timeout)
    try:
        sock.sendall(json.dumps(payload).encode("utf-8"))
        sock.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    try:
        reply = json.loads(data.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ShareError("Connectite did not answer.") from exc
    if not reply.get("ok"):
        raise ShareError(reply.get("error") or "Connectite did not answer.")
    return reply.get("status") or {}


def _status_bytes():
    try:
        return (data_dir() / "status.json").read_bytes()
    except OSError:
        return b""


def wait_for_status(timeout=90, previous=None):
    """Wait until this attempt publishes a status.

    The previous share leaves a stopped file with ready set. That file is not
    this attempt, so a start that has not written yet keeps waiting.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        raw = _status_bytes()
        if previous is not None and raw == previous:
            time.sleep(0.4)
            continue
        status = None
        if raw:
            try:
                status = json.loads(raw.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                status = None
        if status and (status.get("sharing") or status.get("error") or status.get("phase") not in {None, "", "Starting"}):
            if status.get("error") and not status.get("sharing"):
                raise ShareError(status["error"])
            if status.get("sharing") or status.get("ready"):
                return status
        time.sleep(0.4)
    raise ShareError("Approve the administrator prompt, then press Start sharing again.")


def start_sharing(settings, path=None):
    save_settings(settings, path)
    if engine_listening():
        return send_command("start", timeout=90, password=settings.get("password") or "")
    previous = _status_bytes()
    extra = ["--engine"]
    if path:
        extra.extend(["--settings", str(Path(path))])
    else:
        from netlogic import settings_path

        extra.extend(["--settings", str(settings_path())])
    launch_detached(extra)
    return wait_for_status(previous=previous)


def stop_sharing():
    if engine_listening():
        return send_command("stop", timeout=90)
    state = load_saved_state()
    if not state or not state.get("active"):
        return read_status() or {}
    launch_detached(["--restore"])
    deadline = time.time() + 60
    while time.time() < deadline:
        current = load_saved_state()
        if not current or not current.get("active"):
            return read_status() or {"sharing": False, "ready": True, "phase": "Stopped"}
        time.sleep(0.4)
    raise ShareError("Approve the administrator prompt, then press Stop sharing again.")


def _share_marked_active():
    state = load_saved_state()
    return bool(state and state.get("active"))


def force_stop():
    """Stop the share and the engine. Quit closes afterwards either way."""
    if not engine_listening() and not _share_marked_active():
        return ""
    error = ""
    if engine_listening():
        try:
            send_command("stop")
        except Exception as exc:
            error = str(exc)
            log(error)
    if not error:
        deadline = time.time() + 20
        while time.time() < deadline:
            if not engine_listening() and not _share_marked_active():
                return ""
            time.sleep(0.3)
    if engine_listening() or _share_marked_active():
        try:
            _finish_halt()
        except Exception as exc:
            error = error or str(exc)
            log(str(exc))
    return error


def _finish_halt():
    if is_admin():
        halt_engine()
        return
    launch_detached(["--halt"])
    deadline = time.time() + 45
    while time.time() < deadline:
        if not engine_listening() and not _share_marked_active():
            return
        time.sleep(0.4)
    raise ShareError("Connectite could not stop the share.")


def _engine_command_line(pid):
    pid = int(pid)
    if pid <= 0:
        return ""
    try:
        line = run_ps(f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}').CommandLine")
    except ShareError:
        return ""
    if not isinstance(line, str):
        return ""
    return line


def _terminate_pid(pid):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.windll.kernel32
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x0001 | 0x00100000, False, int(pid))
    if not handle:
        return
    try:
        kernel.TerminateProcess(handle, 1)
        kernel.WaitForSingleObject(handle, 5000)
    finally:
        kernel.CloseHandle(handle)


def halt_engine():
    """End a stuck share engine, then undo the adapter, NAT, and hotspot changes."""
    status = read_status() or {}
    try:
        pid = int(status.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    if pid and pid != os.getpid():
        command = _engine_command_line(pid).lower()
        if "connectite.py" in command and "--engine" in command:
            _terminate_pid(pid)
    restore_saved()
    publish_status(
        {
            "ready": True,
            "sharing": False,
            "error": "",
            "phase": "Stopped",
            "lines": [],
            "clients": [],
        }
    )


def hold_mutex():
    global _MUTEX
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.SetLastError(0)
    handle = kernel.CreateMutexW(None, False, "Local\\ConnectiteForWindows")
    if not handle:
        return False
    if kernel.GetLastError() == 183:
        kernel.CloseHandle(handle)
        return False
    _MUTEX = handle
    return True


def wifi_share_error(security, ipv4, prefixlen, source_index, radio_index, other_route, hosted):
    """Why this Wi-Fi share cannot start, or '' when it can.

    hosted is true when Windows can run our own DHCP on a hosted network.
    The fallback is the Windows hotspot, which is WPA2 and a /24, and it
    always needs a real internet connection.
    """
    if security != "wpa2":
        return "Windows can only broadcast WPA2 Personal."
    if hosted:
        return ""
    if not ipv4:
        return (
            "This computer could not start its own Wi-Fi broadcast. "
            "A local-only share needs the hosted network, which this computer did not start."
        )
    if not source_index or (int(source_index) == int(radio_index) and not other_route):
        return (
            "This computer could not start its own Wi-Fi broadcast, "
            "and a local-only Wi-Fi share cannot use the Windows hotspot."
        )
    if int(prefixlen) != 24:
        return (
            "Windows Mobile Hotspot needs a /24, such as 192.168.137.1/24. "
            "Use an Ethernet adapter for a different size."
        )
    return ""


def _index(choice):
    text = (choice or "").rsplit(":", 1)[-1]
    try:
        return int(text)
    except ValueError:
        return 0


def _forwarding_value(value):
    return "Enabled" if str(value or "").strip().strip('"').lower() == "enabled" else "Disabled"


class Share:
    """One running LAN. It owns the sockets and the saved undo record."""

    def __init__(self):
        self.running = False
        self.plan = {}
        self.state = {}
        self.awake = StayAwake()
        self.sockets = []
        self.http_sockets = []
        self.http_port = 53902
        self.http_pool = None
        self.dhcp = None
        self.v6 = None
        self.records = {}
        self._dns_cache = {}
        self._dns_cache_lock = threading.Lock()
        self.pkt = False
        self.dhcp_sock = None
        self.dns_sock = None
        self.dns_tcp_sock = None
        self.dns_pool = None
        self.dns6_sock = None
        self.ntp_sock = None
        self.dhcp6_sock = None
        self.ra_sock = None
        self.lan_index = 0
        self.lan_name = ""
        self.lan_chip = ""
        self.lan_bus = ""
        self.lan_mac = "02:00:00:00:00:01"
        self.radio_index = 0
        self.radio_name = ""
        self.wan_index = 0
        self.wan_name = ""
        self._neighbors = []
        self.cached_routes = None
        self.gateway = ""
        self.prefix_net = None
        self.prefix_text = ""
        self.ipv6_auto = False
        self.dhcp_owner = ""
        self.ssid = ""
        self.security = "wpa2"
        self.band = "auto"
        self.channel = 0
        self.page_error = ""
        self.dhcp6_error = ""
        self.traffic = ""
        self.speed_note = ""
        self._last_traffic_sample = None
        self.wan_label = ""
        self.dns_v4 = []
        self.dns_v6 = []
        self.upstream = []
        self.stay = False
        self.mode = "ethernet"
        self._logged_unknown_iface = False
        self._last_ra = 0.0
        self._last_prefix_poll = 0.0
        self.dirty = False
        self.status_dirty = False

    def start(self, settings):
        if self.running:
            return
        plan = share_plan(settings)
        snap = snapshot()
        mode, _, _rest = plan["target"].partition(":")
        adapter = find_adapter(snap, plan["target"])
        if mode == "wifi":
            problem = wifi_share_error(plan["security"], True, 24, 1, 0, True, True)
            if problem:
                raise ShareError(problem)
        if plan["ipv4"]:
            overlap = address_overlaps(plan["address"], other_networks(snap, adapter["index"]))
            if overlap:
                raise ShareError(f"That address range overlaps {overlap}. Choose a different range.")
        self.plan = plan
        self.mode = "wifi" if mode == "wifi" else "ethernet"
        self.ssid = plan.get("ssid") or ""
        self.security = plan.get("security") or "wpa2"
        self.band = plan.get("band") or "auto"
        self.channel = plan.get("channel") or 0
        self.stay = bool(plan.get("stay_awake"))
        self.dns_v4 = list(plan.get("dns_v4") or [])
        self.dns_v6 = list(plan.get("dns_v6") or [])
        self.ipv6_auto = bool(plan.get("ipv6")) and not plan.get("ipv6_prefix")
        self.traffic = ""
        self.speed_note = ""
        self._last_traffic_sample = None
        self.state = {
            "active": True,
            "lan_index": 0,
            "lan_name": "",
            "our_ipv4": "",
            "our_prefix": 0,
            "our_ipv6": "",
            "nat": False,
            "forwarding": [],
            "hotspot": "",
            "wifi_profile": adapter.get("profile") or "",
            "scope_before": {},
            "lid_ac": None,
            "lid_dc": None,
            "stay_awake": False,
            "pd_routes": [],
            "nic_tuning": [],
            "autoconfig_iface": "",
        }
        try:
            # The physical adapter the user picked. A hosted-network share
            # later swaps lan_name for the virtual adapter Windows creates.
            self.lan_chip = chip_name(adapter)
            self.lan_bus = bus_text(adapter)
            if mode == "wifi":
                adapter = self._bring_up_wifi(snap, adapter)
            else:
                self.lan_index = adapter["index"]
                self.lan_name = adapter["name"]
                self.lan_mac = adapter.get("mac") or self.lan_mac
                self.state["lan_index"] = self.lan_index
                self.state["lan_name"] = self.lan_name
                self._commit()
                self._configure_lan(plan)
            self._remember_wan(plan)
            self._forward_and_nat(plan)
            self._tune_adapters()
            if self.dhcp_owner == "windows" and self.gateway and plan.get("ipv4"):
                # Internet Connection Sharing applies the LAN address after NAT
                # starts. Binding before that address exists fails with 10049.
                if not address_ready(self.lan_index, self.gateway):
                    raise ShareError("Windows started sharing, but the LAN address did not appear.")
            self._stay(self.stay)
            self._open_sockets(plan)
            self.running = True
            log(f"Sharing on {self.lan_name} ({self.lan_index}), WAN {self.wan_index or 'none'}.")
        except Exception as exc:
            log(f"Start failed. {exc}", plan.get("password") or "")
            self.abort()
            raise

    def abort(self):
        self._close_sockets()
        if self.awake.active:
            try:
                self.awake.stop()
            except OSError as exc:
                log(str(exc))
        if self.dirty:
            try:
                restore_saved(self.state or None)
            except ShareError as exc:
                log(str(exc))
            else:
                self.state = {}
                self.dirty = False
        self.running = False

    def stop(self):
        if not self.running and not (self.state or {}).get("active"):
            restore_saved()
            return
        self._send_ra(0)
        self._close_sockets()
        if self.awake.active:
            try:
                self.awake.stop()
            except OSError as exc:
                log(str(exc))
        restore_saved(self.state or None)
        self.running = False
        self.state = {}

    def set_stay(self, enabled):
        self.stay = bool(enabled)
        if not self.running:
            return
        self._stay(self.stay)

    def _stay(self, enabled):
        if enabled and not self.awake.active:
            from winnet import lid_actions

            ac, dc = lid_actions()
            self.state["lid_ac"] = ac
            self.state["lid_dc"] = dc
            self.state["stay_awake"] = True
            self._commit()
            self.awake.start()
        elif not enabled and self.awake.active:
            self.awake.stop()
            self.state["stay_awake"] = False
            self._commit()
        else:
            self.state["stay_awake"] = bool(enabled)
            self._commit()

    def _commit(self):
        save_saved_state(self.state)
        self.dirty = True

    def _choose_wan(self, snap, source, lan_index, skip=0):
        source_index = _index(source)
        blocked = {int(lan_index), int(skip)}
        if source_index and source_index not in blocked:
            return source_index
        for route in snap.get("routes") or []:
            index = int(route.get("index") or 0)
            if index not in blocked:
                return index
        return 0

    def _remember_wan(self, plan):
        fresh = snapshot()
        skip = self.radio_index if self.mode == "wifi" else 0
        self.wan_index = self._choose_wan(fresh, plan.get("source") or "", self.lan_index, skip)
        self.wan_name = adapter_name(fresh, self.wan_index)
        self.upstream = wan_dns(fresh, self.wan_index) if self.wan_index else []
        self.wan_label = wan_text(fresh, self.wan_index)

    def _tune_adapters(self):
        rows = tune_multicore_networking(self.wan_name, self.lan_name)
        if rows:
            self.state["nic_tuning"] = rows
            self._commit()
        if (
            self.mode == "wifi"
            and self.radio_name
            and int(self.wan_index or 0) != int(self.radio_index or 0)
            and set_wifi_autoconfig(self.radio_name, False)
        ):
            self.state["autoconfig_iface"] = self.radio_name
            self._commit()

    def _bring_up_wifi(self, snap, adapter):
        before = {
            int(item["index"])
            for item in snap["hidden"]
            if str(item.get("status") or "").lower() == "up"
        }
        self.radio_index = adapter["index"]
        self.radio_name = str(adapter.get("name") or "")
        plan = self.plan
        hosted = False
        if hosted_supported():
            self.state["hotspot"] = "hosted"
            self._commit()
            try:
                start_hosted(plan["ssid"], plan["password"])
                hosted = True
            except ShareError as exc:
                log(f"Hosted network did not start. {exc}", plan.get("password") or "")
                stop_hosted()
                self.state["hotspot"] = ""
                self._commit()
        if not hosted:
            self._start_ics(plan)
        found = wait_for_broadcast_adapter(before)
        if found is None:
            raise ShareError("The Wi-Fi broadcast started, but Windows did not show an adapter for it.")
        self.lan_index = found["index"]
        self.lan_name = found["name"]
        self.lan_mac = found.get("mac") or self.lan_mac
        self.state["lan_index"] = self.lan_index
        self.state["lan_name"] = self.lan_name
        self._commit()
        speed_text = str(found.get("speed") or "").strip()
        if self.state.get("hotspot") == "hosted":
            self._configure_lan(plan)
            self.dhcp_owner = "connectite"
            if speed_text == "54 Mbps":
                self.speed_note = "Legacy 54 Mbps Hosted Network (driver 802.11g cap)"
        else:
            self.dhcp_owner = "windows"
            self.speed_note = "Windows Mobile Hotspot fallback (/24 Windows DHCP)"
            self._wait_for_gateway(plan)
        return found

    def _start_ics(self, plan):
        source_index = _index(plan.get("source") or "")
        other = [
            route
            for route in snapshot().get("routes") or []
            if int(route.get("index") or 0) != self.radio_index
        ]
        iface = ipaddress.ip_interface(plan["address"]) if plan.get("address") else None
        prefixlen = iface.network.prefixlen if iface is not None else 0
        problem = wifi_share_error(
            plan.get("security") or "",
            bool(plan.get("ipv4")),
            prefixlen,
            source_index,
            self.radio_index,
            bool(other),
            False,
        )
        if problem:
            raise ShareError(problem)
        # The Windows hotspot runs its own DHCP. Connectite must not run another.
        self.state["hotspot"] = "ics"
        self.state["scope_before"] = {}
        self._commit()
        self.state["scope_before"] = set_scope_address(str(iface.ip))
        self._commit()
        start_hotspot(plan["ssid"], plan["password"], plan.get("band") or "auto")

    def _wait_for_gateway(self, plan):
        if not plan.get("ipv4"):
            return
        want = str(ipaddress.ip_interface(plan["address"]).ip)
        if address_ready(self.lan_index, want):
            self.gateway = want
            self.state["our_ipv4"] = want
            self._commit()
            return
        raise ShareError("Windows started the hotspot, but the LAN address did not appear.")

    def _configure_lan(self, plan):
        from winnet import configure_ipv4, configure_ipv6

        if plan.get("ipv4"):
            iface = ipaddress.ip_interface(plan["address"])
            configure_ipv4(self.lan_index, self.lan_name, str(iface.ip), iface.network.prefixlen)
            self.gateway = str(iface.ip)
            self.state["our_ipv4"] = self.gateway
            self.state["our_prefix"] = iface.network.prefixlen
            self._commit()
        if plan.get("ipv6") and plan.get("ipv6_prefix"):
            configure_ipv6(self.lan_index, plan["ipv6_prefix"])
            self.state["our_ipv6"] = plan["ipv6_prefix"]
            self.prefix_text = plan["ipv6_prefix"]
            self.prefix_net = ipaddress.ip_interface(plan["ipv6_prefix"]).network
            self._commit()

    def _forward_and_nat(self, plan):
        if self.state.get("hotspot") == "ics":
            # The access point is up, but Windows did not enable Internet
            # Connection Sharing, so client addresses never reach the WAN.
            if plan.get("ipv4") and self.wan_index and self.lan_index:
                rows = enable_forwarding_many([(self.lan_index, 4), (self.wan_index, 4)])
                for row in rows:
                    self.state["forwarding"].append(
                        {"index": row["index"], "family": row["family"], "previous": _forwarding_value(row["previous"])}
                    )
                self._commit()
                self._engage_nat(plan)
            return
        families = []
        if plan.get("ipv4") and self.wan_index:
            families.append(4)
        if plan.get("ipv6") and self.wan_index:
            families.append(6)
        indexes = [self.lan_index]
        if self.wan_index and self.wan_index != self.lan_index:
            indexes.append(self.wan_index)
        pairs = [(index, family) for index in indexes for family in families]
        if pairs:
            for row in enable_forwarding_many(pairs):
                self.state["forwarding"].append(
                    {"index": row["index"], "family": row["family"], "previous": _forwarding_value(row["previous"])}
                )
            self._commit()
        if plan.get("ipv4") and self.wan_index:
            self._engage_nat(plan)

    def _engage_nat(self, plan):
        kind, previous = start_nat(
            plan["address"],
            self.wan_index,
            self.lan_index,
            scope_ready=bool(self.state.get("scope_before")),
        )
        self.state["nat"] = kind
        if kind == "ics":
            self.state["ics_wan_index"] = int(self.wan_index)
            self.state["ics_lan_index"] = int(self.lan_index)
            self.dhcp_owner = "windows"
            if previous:
                self.state["scope_before"] = previous
        self._commit()

    def _open_sockets(self, plan):
        try:
            allow_lan(self.lan_name, http_port=STATUS_HTTP_PORTS[:3])
        except ShareError as exc:
            raise ShareError(f"Windows could not open the firewall for the LAN. {exc}") from exc
        if plan.get("ipv4") and self.dhcp_owner != "windows":
            self._open_dhcp(plan)
        self._open_dns(plan)
        self._open_ntp()
        self._open_http()
        if self.http_sockets and self.http_port not in STATUS_HTTP_PORTS[:3]:
            try:
                allow_lan(self.lan_name, http_port=(*STATUS_HTTP_PORTS[:3], self.http_port))
            except ShareError as exc:
                log(f"Could not update status firewall port {self.http_port}. {exc}")
        if plan.get("ipv6"):
            self._open_ipv6(plan)

    def _open_dhcp(self, plan):
        iface = ipaddress.ip_interface(plan["address"])
        dns = self.dns_v4 or [self.gateway]
        try:
            sock = bind_udp("0.0.0.0", 67)
            sock.setblocking(False)
        except OSError as exc:
            raise ShareError(f"Connectite could not listen for DHCP on port 67. {exc}") from exc
        try:
            pktinfo.enable(sock)
            self.pkt = True
        except OSError as exc:
            self.pkt = False
            log(f"DHCP cannot see which adapter a request came from. {exc}")
        self.dhcp_sock = sock
        self.sockets.append(sock)
        self.dhcp = dhcp4.Server(
            self.gateway,
            iface.network.prefixlen,
            plan["dhcp_start"],
            plan["dhcp_end"],
            dns,
            domain="lan",
            ntp=self.gateway,
            reservations=plan.get("reservations") or [],
            ifindex=self.lan_index,
        )
        self.dhcp_owner = "connectite"
        self.records = landns.local_records(self.gateway, self._gateway_v6(), plan.get("reservations") or [])

    def _gateway_v6(self):
        if not self.prefix_text:
            return ""
        return str(ipaddress.ip_interface(self.prefix_text).ip)

    def _open_dns(self, plan):
        if self.gateway:
            if self.dns_pool is None:
                workers = min(64, max(16, (os.cpu_count() or 4) * 8))
                self.dns_pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="connectite-dns")
            sock = self._optional_udp(self.gateway, 53)
            if sock is None:
                # Windows keeps port 53 when it owns DHCP. The log is enough.
                if self.dhcp_owner != "windows":
                    self.page_error = self.page_error or "DNS could not use port 53."
            else:
                self.dns_sock = sock
            try:
                tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind((self.gateway, 53))
                tcp.listen(32)
                tcp.setblocking(False)
                self.dns_tcp_sock = tcp
                self.sockets.append(tcp)
            except OSError as exc:
                log(f"TCP port 53 on {self.gateway} is not available. {exc}")
        if not self.records:
            self.records = landns.local_records(self.gateway, self._gateway_v6(), plan.get("reservations") or [])

    def _open_ntp(self):
        if not self.gateway or self.dhcp_owner == "windows":
            host = self.gateway
        else:
            host = self.gateway
        if not host:
            return
        sock = self._optional_udp(host, 123)
        if sock is not None:
            self.ntp_sock = sock

    def _open_http(self):
        if not self.gateway:
            self.page_error = "The status page has no LAN address yet."
            return
        if self.lan_index:
            address_ready(self.lan_index, self.gateway, attempts=6)
        last_exc = None
        hosts = [self.gateway]
        if self.lan_index:
            hosts.append("0.0.0.0")
        for host in hosts:
            saw_10049 = False
            for port in STATUS_HTTP_PORTS:
                sock = None
                try:
                    sock = socket.socket()
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind((host, port))
                    self.http_port = sock.getsockname()[1]
                    sock.listen(32)
                    sock.setblocking(False)
                    if self.http_pool is None:
                        self.http_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="connectite-http")
                    self.http_sockets.append(sock)
                    self.sockets.append(sock)
                    self.page_error = ""
                    return
                except OSError as exc:
                    last_exc = exc
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                    if getattr(exc, "winerror", 0) == 10049:
                        saw_10049 = True
                        break
            if not saw_10049:
                break
        self.page_error = f"The status page could not open a listening port. {last_exc}"

    def _optional_udp(self, host, port):
        try:
            sock = bind_udp(host, port)
            sock.setblocking(False)
        except OSError as exc:
            log(f"Port {port} on {host} is not available. {exc}")
            return None
        self.sockets.append(sock)
        return sock

    def _open_ipv6(self, plan):
        local = ""
        for _ in range(8):
            local = link_local(self.lan_index)
            if local:
                break
            time.sleep(0.25)
        if not local:
            self.dhcp6_error = "This adapter has no IPv6 link-local address."
            return
        try:
            duid = ipv6core.server_duid(self._lan_mac())
        except ValueError:
            duid = ipv6core.server_duid("02:00:00:00:00:01")
        self.v6 = ipv6core.Engine(duid)
        self._configure_v6_engine(plan)
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            group = socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", self.lan_index)
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group)
            except OSError as exc:
                log(f"DHCPv6 could not join the server group. {exc}")
            sock.bind((local, 547, 0, self.lan_index))
            sock.setblocking(False)
        except OSError as exc:
            self.dhcp6_error = f"DHCPv6 could not listen. {exc}"
            sock = None
        if sock is not None:
            self.dhcp6_sock = sock
            self.sockets.append(sock)
        try:
            ra = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
            if hasattr(socket, "IPV6_MULTICAST_HOPS"):
                ra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            if hasattr(socket, "IPV6_UNICAST_HOPS"):
                ra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            ra.setblocking(False)
            self.ra_sock = ra
            self.sockets.append(ra)
        except OSError as exc:
            self.dhcp6_error = self.dhcp6_error or f"IPv6 router advertisements could not start. {exc}"

    def _lan_mac(self):
        return self.lan_mac

    def _configure_v6_engine(self, plan):
        dns = list(self.dns_v6)
        gateway = self._gateway_v6()
        if not dns and gateway:
            dns = [gateway]
        network = self.prefix_net
        reserved = set()
        if gateway:
            reserved.add(ipaddress.IPv6Address(gateway))
        # An automatic prefix is chosen later. Leave the pool empty until then
        # so a spare /64 is not given away before this computer uses it.
        pool = []
        if network is not None and self.cached_routes is not None:
            pool = self._pool_from(*self.cached_routes)
        elif network is not None:
            try:
                self.cached_routes = ipv6_routes(self.lan_index)
                pool = self._pool_from(*self.cached_routes)
            except ShareError as exc:
                log(str(exc))
        preferred = 3600 if network is not None else 0
        valid = 7200 if network is not None else 0
        self.v6.configure(
            network,
            preferred,
            valid,
            pool,
            reserved,
            [ipaddress.IPv6Address(addr) for addr in dns],
            plan.get("host_first") or ipv6core.HOST_FIRST,
            plan.get("host_last") or ipv6core.HOST_LAST,
        )

    def _pool_from(self, onlink, delegated):
        nets = list(onlink)
        if self.prefix_net is not None:
            nets.append(self.prefix_net)
        pool = ipv6core.spare_prefixes(delegated, nets)
        if self.prefix_net is None:
            return pool
        return [(parent, sub) for parent, sub in pool if sub != self.prefix_net]

    def refresh_prefix(self):
        if not self.running or not self.plan.get("ipv6") or self.v6 is None:
            return
        if self.cached_routes is None:
            return
        now = time.time()
        if now - self._last_prefix_poll < 5:
            return
        self._last_prefix_poll = now
        onlink, delegated = self.cached_routes
        if self.prefix_text:
            self.v6.pool = self._pool_from(onlink, delegated)
            return
        if not self.ipv6_auto:
            return
        pool = ipv6core.spare_prefixes(delegated, onlink)
        global_spares = [item for item in pool if item[1].is_global]
        chosen = global_spares or pool
        if not chosen:
            return
        _parent, sub = chosen[0]
        gateway = sub.network_address + 1
        text = f"{gateway}/64"
        from winnet import configure_ipv6

        configure_ipv6(self.lan_index, text)
        self.prefix_text = text
        self.prefix_net = sub
        self.state["our_ipv6"] = text
        self._commit()
        self.v6.na.clear()
        self.v6.pd.clear()
        self._configure_v6_engine(self.plan)
        self.records = landns.local_records(self.gateway, self._gateway_v6(), self.plan.get("reservations") or [])
        self._send_ra()
        log(f"IPv6 LAN prefix {sub}.")

    def tick(self):
        if not self.running:
            return
        self.refresh_prefix()
        self._sync_routes()
        now = time.time()
        if self.prefix_net is not None and now - self._last_ra >= 3:
            self._send_ra()

    def _sync_routes(self):
        if self.v6 is None:
            return
        wanted = {}
        for prefix, hop in self.v6.routes():
            wanted[str(prefix)] = hop
        current = list(self.state.get("pd_routes") or [])
        changed = False
        for prefix in current:
            if prefix not in wanted:
                try:
                    remove_prefix_route(self.lan_index, prefix)
                except ShareError as exc:
                    log(str(exc))
                changed = True
        for prefix, hop in wanted.items():
            if prefix not in current:
                try:
                    add_prefix_route(self.lan_index, prefix, hop)
                except ShareError as exc:
                    log(str(exc))
                    continue
                changed = True
        if changed:
            self.state["pd_routes"] = list(wanted)
            self._commit()

    def _send_ra(self, lifetime=1800):
        if self.ra_sock is None or self.prefix_net is None:
            return
        dns = []
        if self.v6 is not None:
            dns = list(self.v6.dns)
        try:
            packet = ipv6core.build_ra(self.prefix_net, 3600, 7200, dns, lifetime)
            self.ra_sock.sendto(packet, ("ff02::1", 0, 0, self.lan_index))
            self._last_ra = time.time()
        except OSError as exc:
            self.dhcp6_error = self.dhcp6_error or f"A router advertisement was not sent. {exc}"

    def _close_sockets(self):
        for sock in list(self.sockets):
            try:
                sock.close()
            except OSError:
                pass
        self.sockets.clear()
        self.http_sockets.clear()
        self.dhcp_sock = None
        self.dns_sock = None
        self.dns_tcp_sock = None
        if self.dns_pool is not None:
            self.dns_pool.shutdown(wait=False)
            self.dns_pool = None
        if self.http_pool is not None:
            self.http_pool.shutdown(wait=False)
            self.http_pool = None
        with self._dns_cache_lock:
            self._dns_cache.clear()
        self.ntp_sock = None
        self.dhcp6_sock = None
        self.ra_sock = None

    def on_readable(self, sock):
        if sock is self.dhcp_sock:
            self._on_dhcp()
        elif sock is self.dns_sock:
            self._on_dns(sock)
        elif sock is self.dns_tcp_sock:
            self._on_dns_tcp(sock)
        elif sock is self.ntp_sock:
            self._on_ntp()
        elif sock in self.http_sockets:
            self._on_http(sock)
        elif sock is self.dhcp6_sock:
            self._on_dhcp6()
        elif sock is self.ra_sock:
            self._on_ra()

    def _on_dhcp(self):
        try:
            if self.pkt:
                data, addr, ifindex, _dest = pktinfo.recvfrom_iface(self.dhcp_sock)
            else:
                data, addr = self.dhcp_sock.recvfrom(4096)
                ifindex = None
        except OSError as exc:
            log(f"DHCP receive failed. {exc}")
            return
        if not ifindex:
            if not self._logged_unknown_iface:
                log("A DHCP request did not name its adapter. Answering it.")
                self._logged_unknown_iface = True
            ifindex = None
        if self.dhcp is None:
            return
        reply = self.dhcp.handle(data, ifindex)
        if not reply:
            return
        packet = dhcp4.Packet(data)
        if packet.flags & 0x8000 or packet.ciaddr in {"", "0.0.0.0"}:
            dest = ("255.255.255.255", 68)
        else:
            dest = (packet.ciaddr, 68)
        try:
            if self.pkt:
                pktinfo.sendto_iface(self.dhcp_sock, reply, dest, self.gateway, self.lan_index)
            else:
                self.dhcp_sock.sendto(reply, dest)
        except OSError as exc:
            log(f"DHCP reply was not sent. {exc}")

    def _dns_cache_get(self, data):
        decoded = landns.decode_query(data)
        if not decoded or not decoded["name"] or len(data) < 2:
            return None
        key = (decoded["name"], decoded["type"], decoded["class"])
        now = time.monotonic()
        with self._dns_cache_lock:
            entry = self._dns_cache.get(key)
            if not entry:
                return None
            expires, payload = entry
            if now >= expires:
                self._dns_cache.pop(key, None)
                return None
        return data[:2] + payload[2:]

    def _dns_cache_put(self, data, payload):
        if len(payload) < 12 or (payload[3] & 0x0F) != 0:
            return
        ancount = struct.unpack_from("!H", payload, 6)[0]
        if ancount <= 0:
            return
        decoded = landns.decode_query(data)
        if not decoded or not decoded["name"]:
            return
        key = (decoded["name"], decoded["type"], decoded["class"])
        now = time.monotonic()
        with self._dns_cache_lock:
            if len(self._dns_cache) >= DNS_CACHE_MAX and key not in self._dns_cache:
                oldest = next(iter(self._dns_cache))
                self._dns_cache.pop(oldest, None)
            self._dns_cache[key] = (now + DNS_CACHE_TTL, payload)

    def _on_dns(self, sock):
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            return
        reply = landns.local_reply(data, self.records)
        if reply is None:
            reply = self._dns_cache_get(data)
        if reply is not None:
            try:
                sock.sendto(reply, addr)
            except OSError:
                return
            return
        if self.dns_pool is not None:
            self.dns_pool.submit(self._forward_dns, sock, data, addr, list(self.upstream))
        else:
            threading.Thread(target=self._forward_dns, args=(sock, data, addr, list(self.upstream)), daemon=True).start()

    def _on_dns_tcp(self, sock):
        try:
            conn, _addr = sock.accept()
        except OSError:
            return
        servers = list(self.upstream)
        if self.dns_pool is not None:
            self.dns_pool.submit(self._serve_dns_tcp, conn, servers)
        else:
            threading.Thread(target=self._serve_dns_tcp, args=(conn, servers), daemon=True).start()

    def _serve_dns_tcp(self, conn, servers):
        try:
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            conn.settimeout(3)
            header = _recv_exact(conn, 2)
            if len(header) != 2:
                return
            length = struct.unpack("!H", header)[0]
            if length < 12 or length > 4096:
                return
            query = _recv_exact(conn, length)
            if len(query) != length:
                return
            reply = landns.local_reply(query, self.records)
            if reply is None:
                reply = self._dns_cache_get(query)
            if reply is not None:
                conn.sendall(struct.pack("!H", len(reply)) + reply)
                return
            per_server_timeout = 0.8 if len(servers) > 1 else 1.5
            for server in servers:
                try:
                    family = socket.AF_INET6 if ":" in server else socket.AF_INET
                    with socket.socket(family, socket.SOCK_STREAM) as remote:
                        remote.settimeout(per_server_timeout)
                        remote.connect((server, 53))
                        remote.sendall(struct.pack("!H", len(query)) + query)
                        r_hdr = _recv_exact(remote, 2)
                        if len(r_hdr) != 2:
                            continue
                        r_len = struct.unpack("!H", r_hdr)[0]
                        if r_len < 12 or r_len > 65535:
                            continue
                        payload = _recv_exact(remote, r_len)
                        if len(payload) != r_len:
                            continue
                    self._dns_cache_put(query, payload)
                    conn.sendall(struct.pack("!H", len(payload)) + payload)
                    return
                except OSError:
                    continue
            decoded = landns.decode_query(query)
            if decoded:
                hdr = struct.pack("!HHHHHH", decoded["id"], 0x8002, 1, 0, 0, 0)
                question = landns._labels(decoded["name"]) + struct.pack("!HH", decoded["type"], 1)
                fail_pkt = hdr + question
                conn.sendall(struct.pack("!H", len(fail_pkt)) + fail_pkt)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _forward_dns(self, sock, data, addr, servers):
        decoded = landns.decode_query(data)
        per_server_timeout = 0.8 if len(servers) > 1 else 1.5
        for server in servers:
            try:
                family = socket.AF_INET6 if ":" in server else socket.AF_INET
                with socket.socket(family, socket.SOCK_DGRAM) as remote:
                    remote.settimeout(per_server_timeout)
                    remote.sendto(data, (server, 53))
                    payload, _who = remote.recvfrom(4096)
                self._dns_cache_put(data, payload)
                sock.sendto(payload, addr)
                return
            except OSError:
                continue
        if not decoded:
            return
        header = struct.pack("!HHHHHH", decoded["id"], 0x8002, 1, 0, 0, 0)
        question = landns._labels(decoded["name"]) + struct.pack("!HH", decoded["type"], 1)
        try:
            sock.sendto(header + question, addr)
        except OSError:
            return

    def _on_ntp(self):
        try:
            data, addr = self.ntp_sock.recvfrom(512)
        except OSError:
            return
        reply = ipv6core.ntp_reply(data, time.time())
        if not reply:
            return
        try:
            self.ntp_sock.sendto(reply, addr)
        except OSError:
            return

    def _on_http(self, sock):
        try:
            conn, _addr = sock.accept()
        except OSError:
            return
        if self.http_pool is not None:
            self.http_pool.submit(self._serve_page, conn)
        else:
            threading.Thread(target=self._serve_page, args=(conn,), daemon=True).start()

    def _serve_page(self, conn):
        try:
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            conn.settimeout(3)
            try:
                conn.recv(4096)
            except OSError:
                return
            conn.sendall(
                lanpage.page(self._page_gateway(), self._battery(), self.wan_label, self.clients(), port=self.http_port)
            )
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _on_dhcp6(self):
        try:
            data, addr = self.dhcp6_sock.recvfrom(4096)
        except OSError:
            return
        if self.v6 is None:
            return
        link = addr[0].split("%")[0] if addr else ""
        reply = self.v6.handle(data, link, "")
        if not reply:
            return
        try:
            self.dhcp6_sock.sendto(reply, addr)
        except OSError as exc:
            log(f"DHCPv6 reply was not sent. {exc}")

    def _on_ra(self):
        try:
            data, _addr = self.ra_sock.recvfrom(1500)
        except OSError:
            return
        if data and data[0] == 133:
            self._send_ra()

    def _page_gateway(self):
        if self.gateway and self.prefix_text:
            return f"{self.gateway}  {self._gateway_v6()}"
        return self.gateway or self._gateway_v6()

    def _battery(self):
        from winnet import battery_line

        try:
            return battery_line()
        except OSError:
            return ""

    def clients(self):
        rows = {}
        if self.dhcp is not None:
            for row in self.dhcp.clients():
                rows[row["mac"]] = {
                    "mac": row["mac"],
                    "ipv4": row.get("ipv4") or "",
                    "ipv6": "",
                    "name": row.get("name") or "",
                }
        if self.v6 is not None:
            now = time.time()
            for lease in self.v6.na.values():
                if lease.get("expires", 0) <= now or not lease.get("mac"):
                    continue
                item = rows.setdefault(
                    lease["mac"],
                    {"mac": lease["mac"], "ipv4": "", "ipv6": "", "name": ""},
                )
                item["ipv6"] = str(lease.get("address") or "")
        for row in self._neighbors:
            item = rows.setdefault(
                row["mac"],
                {"mac": row["mac"], "ipv4": "", "ipv6": "", "name": row.get("name") or ""},
            )
            if row.get("ipv4") and not item["ipv4"]:
                item["ipv4"] = row["ipv4"]
            if row.get("ipv6") and not item["ipv6"]:
                item["ipv6"] = row["ipv6"]
            if row.get("name") and not item["name"]:
                item["name"] = row["name"]
        found = []
        for item in rows.values():
            found.append(
                {
                    "device": item["name"] or "Device",
                    "address": " ".join(part for part in (item["ipv4"], item["ipv6"]) if part),
                    "mac": item["mac"],
                }
            )
        return found

    def _lan_line(self):
        chip = (self.lan_chip or self.lan_name or "").strip()
        if not chip:
            return ""
        head = "Wi-Fi hotspot" if self.mode == "wifi" else "Ethernet"
        text = f"LAN       {head} · {chip}"
        bus = (self.lan_bus or "").strip()
        if bus and bus not in text:
            text = f"{text} · {bus}"
        return text

    def lines(self):
        lines = []
        if self.wan_index:
            lines.append(f"WAN       {self.wan_label}")
        else:
            lines.append("WAN       local network only")
        lan_line = self._lan_line()
        if lan_line:
            lines.append(lan_line)
        if self.plan.get("ipv4"):
            lines.append(f"Gateway   {self.plan.get('address') or self.gateway}")
            if self.dhcp_owner == "windows":
                if self.mode == "wifi":
                    lines.append("DHCP      Windows is handing out addresses for this hotspot.")
                else:
                    lines.append("DHCP      Windows is handing out addresses on this network.")
            elif self.plan.get("dhcp_start"):
                lines.append(f"DHCP      {self.plan['dhcp_start']} – {self.plan['dhcp_end']}")
        lines.append(f"DNS       {format_dns_choice(self.dns_v4, self.dns_v6)}")
        if self.plan.get("ipv6"):
            if self.prefix_text:
                lines.append(f"IPv6      {self.prefix_text}")
                first = self.plan.get("host_first") or ipv6core.HOST_FIRST
                last = self.plan.get("host_last") or ipv6core.HOST_LAST
                lines.append(f"DHCPv6    {ipv6core.format_address_range(self.prefix_net, first, last)}")
            else:
                lines.append("IPv6      waiting for a prefix from upstream")
                if self.dhcp6_error:
                    lines.append(f"DHCPv6    {self.dhcp6_error}")
                else:
                    lines.append("DHCPv6    waiting for a prefix from upstream")
            prefixes = ""
            if self.v6 is not None:
                prefixes = ipv6core.format_prefixes([sub for _parent, sub in self.v6.pool])
            if prefixes:
                lines.append(f"Prefixes  {prefixes}")
        if self.ssid:
            lines.append(f"Network   {self.ssid}")
            lines.append(f"Security  {describe_security(self.security)}")
            lines.append(f"Frequency {describe_frequency(self.band, self.channel, pinned=False)}")
        if self.speed_note:
            lines.append(f"Hotspot   {self.speed_note}")
        if self.traffic:
            lines.append(self.traffic)
        parts = []
        if self.stay and self.awake.active:
            parts.append("awake")
        page = self.page_url()
        if page:
            parts.append(f"status page {page}")
        if parts:
            lines.append("Router    " + ", ".join(parts))
        if self.page_error:
            lines.append(f"Status    {self.page_error}")
        return lines

    def page_url(self):
        if not self.http_sockets:
            return ""
        suffix = "" if int(self.http_port or 53902) == 80 else f":{int(self.http_port)}"
        if self.dhcp_owner == "windows" and self.gateway:
            return f"http://{self.gateway}{suffix}/"
        return f"http://connectite.lan{suffix}/"

    def note_traffic(self):
        if not self.lan_name:
            return
        try:
            counts = adapter_bytes(self.lan_name)
        except ShareError:
            return
        if not counts:
            return
        now = time.monotonic()
        rx = int(counts["received"])
        tx = int(counts["sent"])
        rate_text = ""
        prev = self._last_traffic_sample
        if prev is not None:
            dt = now - prev[0]
            if dt > 0.2 and rx >= prev[1] and tx >= prev[2]:
                down_bps = (tx - prev[2]) * 8.0 / dt
                up_bps = (rx - prev[1]) * 8.0 / dt
                rate_text = f"↓ {format_rate(down_bps)}, ↑ {format_rate(up_bps)}  "
        self._last_traffic_sample = (now, rx, tx)
        self.traffic = (
            f"LAN data  {rate_text}(received {format_bytes(rx)}, sent {format_bytes(tx)} since boot)"
            if rate_text
            else f"LAN data  received {format_bytes(rx)}, sent {format_bytes(tx)} since boot"
        )
        self.status_dirty = True

    def refresh_neighbors(self):
        if not self.lan_index:
            return
        try:
            self._neighbors = group_neighbors(neighbors(self.lan_index))
            self.status_dirty = True
        except ShareError as exc:
            log(str(exc))


class EngineProcess:
    def __init__(self, settings_path):
        self.settings_path = settings_path
        self.share = Share()
        self.exit = False
        self.lock = threading.Lock()
        self.control = None
        self.error = ""

    def serve(self):
        self._listen()
        self._publish("Starting", ready=False, sharing=False, error="")
        settings = {}
        try:
            settings = load_settings(self.settings_path)
            with self.lock:
                self.share.start(settings)
        except ShareError as exc:
            secret = self.share.plan.get("password") or settings.get("password") or ""
            self.error = str(exc).replace(secret, "********") if secret else str(exc)
            log(self.error)
        except Exception as exc:
            self.error = "Connectite could not start the share."
            log(f"{self.error} {exc}", self.share.plan.get("password") or settings.get("password") or "")
        self._publish(
            "Sharing" if self.share.running else "Error",
            ready=True,
            sharing=self.share.running,
            error="" if self.share.running else self.error,
        )
        threading.Thread(target=self._slow, daemon=True).start()
        last_publish = time.monotonic()
        while not self.exit:
            sockets = [self.control]
            with self.lock:
                sockets.extend(self.share.sockets)
            try:
                readable, _w, _e = select_sockets(sockets, 1.0)
            except OSError:
                if self.exit:
                    break
                continue
            if self.exit:
                break
            for sock in readable:
                if sock is self.control:
                    self._accept()
                    continue
                with self.lock:
                    if self.exit:
                        break
                    try:
                        self.share.on_readable(sock)
                    except Exception as exc:
                        log(f"A LAN packet was not handled. {exc}")
            with self.lock:
                if self.share.running and not self.exit:
                    try:
                        self.share.tick()
                    except Exception as exc:
                        log(str(exc))
                    now = time.monotonic()
                    if self.share.status_dirty or (now - last_publish >= 1.5):
                        self.share.status_dirty = False
                        last_publish = now
                        self._publish("Sharing", ready=True, sharing=True, error="")
        self._publish("Stopped", ready=True, sharing=False, error="")

    def _slow(self):
        while not self.exit:
            share = self.share
            if share.running:
                try:
                    share.note_traffic()
                except Exception as exc:
                    log(str(exc))
                try:
                    share.refresh_neighbors()
                except Exception as exc:
                    log(str(exc))
                if share.plan.get("ipv6") and share.lan_index:
                    try:
                        share.cached_routes = ipv6_routes(share.lan_index)
                    except Exception as exc:
                        log(str(exc))
            time.sleep(2)

    def _listen(self):
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", CONTROL_PORT))
        sock.listen(4)
        sock.setblocking(False)
        self.control = sock

    def _accept(self):
        try:
            conn, _addr = self.control.accept()
        except OSError:
            return
        threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn):
        try:
            conn.settimeout(5)
            message = _read_json(conn)
            reply = self._command(message)
            conn.sendall(json.dumps(reply).encode("utf-8"))
        except OSError as exc:
            log(f"The window request failed. {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _command(self, message):
        if not isinstance(message, dict):
            return {"ok": False, "error": "Connectite could not read that request."}
        token_dir = Path(self.settings_path).parent if self.settings_path else None
        token = ensure_token(token_dir)
        given = str(message.get("token") or "")
        if not secrets.compare_digest(given, token):
            return {"ok": False, "error": "Connectite could not confirm this request."}
        command = message.get("command")
        if command == "status":
            return {"ok": True, "status": self._body()}
        if command == "stay":
            with self.lock:
                self.share.set_stay(bool(message.get("enabled")))
            return {"ok": True, "status": self._body()}
        if command == "start":
            if self.share.running:
                return {"ok": True, "status": self._body()}
            settings = {}
            try:
                settings = load_settings(self.settings_path)
                if message.get("password"):
                    settings["password"] = str(message.get("password"))
                    settings.pop("_password_unreadable", None)
                with self.lock:
                    self.share.start(settings)
                self.error = ""
            except ShareError as exc:
                secret = settings.get("password") or ""
                self.error = str(exc).replace(secret, "********") if secret else str(exc)
                return {"ok": False, "error": self.error, "status": self._body()}
            return {"ok": True, "status": self._body()}
        if command == "stop":
            try:
                with self.lock:
                    self.share.stop()
            except ShareError as exc:
                self.error = str(exc)
                self.exit = True
                return {"ok": False, "error": self.error}
            self.exit = True
            return {"ok": True, "status": {"ready": True, "sharing": False, "phase": "Stopped", "error": ""}}
        return {"ok": False, "error": "Connectite does not know that request."}

    def _body(self):
        share = self.share
        return {
            "ready": True,
            "sharing": bool(share.running),
            "error": "" if share.running else self.error,
            "phase": "Sharing" if share.running else ("Error" if self.error else "Stopped"),
            "pid": os.getpid(),
            "lines": share.lines() if share.running else [],
            "clients": share.clients() if share.running else [],
            "kind": share.mode,
            "ssid": share.ssid,
            "page_url": share.page_url() if share.running else "",
        }

    def _publish(self, phase, ready, sharing, error):
        body = self._body()
        body["phase"] = phase
        body["ready"] = ready
        body["sharing"] = sharing
        body["error"] = error
        if not sharing:
            body["lines"] = []
            body["clients"] = []
        try:
            publish_status(body)
        except OSError as exc:
            log(str(exc))


def _recv_exact(conn, count):
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_json(conn):
    buf = b""
    while len(buf) < 1_000_000:
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        try:
            return json.loads(buf.decode("utf-8"))
        except json.JSONDecodeError:
            continue
    return None


def select_sockets(sockets, timeout):
    import select

    watched = [sock for sock in sockets if sock is not None]
    if not watched:
        time.sleep(timeout)
        return [], [], []
    return select.select(watched, [], [], timeout)


def engine_main(settings_path=None):
    if not is_admin():
        log("The share engine needs administrator approval.")
        raise SystemExit(1)
    if not hold_mutex():
        log("The share engine is already running.")
        raise SystemExit(0)
    _boost_process_performance()
    existing = load_saved_state()
    if existing and existing.get("active"):
        log("Restoring a share that was still marked active.")
        try:
            restore_saved(existing)
        except ShareError as exc:
            log(str(exc))
    path = settings_path or None
    EngineProcess(path).serve()
