"""Hands out IPv4 addresses on the LAN.

The server object does not bind a socket. The share process asks it what to
send, and drops a packet that arrived on another adapter.
"""

from __future__ import annotations

import ipaddress
import struct
import time

MAGIC = b"\x63\x82\x53\x63"
DISCOVER = 1
OFFER = 2
REQUEST = 3
DECLINE = 4
ACK = 5
NAK = 6
RELEASE = 7
INFORM = 8
LEASE_SECONDS = 7200
CONFLICT_SECONDS = 300


def _mac_bytes(text):
    return bytes(int(part, 16) for part in text.split(":"))


def _pack_ip(text):
    return socket_inet(text)


def socket_inet(text):
    return ipaddress.IPv4Address(text).packed


class Packet:
    def __init__(self, data):
        self.ok = False
        self.op = 0
        self.xid = b"\0\0\0\0"
        self.flags = 0
        self.ciaddr = "0.0.0.0"
        self.chaddr = ""
        self.options = {}
        self.types = {}
        if len(data) < 240 or data[236:240] != MAGIC:
            return
        self.op = data[0]
        self.xid = data[4:8]
        self.flags = struct.unpack_from("!H", data, 10)[0]
        self.ciaddr = str(ipaddress.IPv4Address(data[12:16]))
        self.giaddr = str(ipaddress.IPv4Address(data[24:28]))
        hlen = data[2]
        if hlen != 6 or len(data) < 34:
            return
        self.chaddr = ":".join(f"{byte:02x}" for byte in data[28:34])
        self.options = {}
        index = 240
        while index < len(data):
            code = data[index]
            if code == 255:
                break
            if code == 0:
                index += 1
                continue
            if index + 1 >= len(data):
                break
            length = data[index + 1]
            if index + 2 + length > len(data):
                break
            payload = data[index + 2 : index + 2 + length]
            self.options[code] = payload
            index += 2 + length
        self.ok = bool(self.chaddr) and 53 in self.options and bool(self.options[53])

    @property
    def message_type(self):
        raw = self.options.get(53) or b""
        return raw[0] if raw else 0

    @property
    def requested(self):
        raw = self.options.get(50)
        if raw and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if self.ciaddr != "0.0.0.0":
            return self.ciaddr
        return ""

    @property
    def server_id(self):
        raw = self.options.get(54)
        if raw and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        return ""

    @property
    def hostname(self):
        raw = self.options.get(12) or b""
        try:
            return raw.decode("ascii", "ignore").strip()
        except Exception:
            return ""


def build_reply(request, yiaddr, server_ip, mask, router, dns, domain, ntp, message_type, lease=LEASE_SECONDS):
    packet = bytearray(240)
    packet[0] = 2
    packet[1] = 1
    packet[2] = 6
    packet[4:8] = request.xid
    packet[10:12] = struct.pack("!H", request.flags)
    if yiaddr:
        packet[16:20] = socket_inet(yiaddr)
    packet[20:24] = socket_inet(server_ip)
    packet[28:34] = _mac_bytes(request.chaddr)
    packet[236:240] = MAGIC
    options = bytearray()

    def add(code, payload):
        if len(payload) > 255:
            raise ValueError("DHCP option exceeds 255 bytes")
        options.extend(bytes([code, len(payload)]) + payload)

    add(53, bytes([message_type]))
    add(54, socket_inet(server_ip))
    if message_type != NAK:
        if yiaddr:
            add(1, socket_inet(mask))
            if router:
                add(3, socket_inet(router))
            add(51, struct.pack("!I", lease))
            add(58, struct.pack("!I", max(60, lease // 2)))
            add(59, struct.pack("!I", max(60, lease * 7 // 8)))
        if dns:
            packed = b"".join(socket_inet(addr) for addr in dns[:4])
            add(6, packed)
        if domain:
            add(15, domain.encode("ascii", "ignore")[:255])
        if ntp:
            add(42, socket_inet(ntp))
    options.append(255)
    return bytes(packet + options)


def build_client(mac, kind=DISCOVER, xid=1, requested="", server_id=""):
    packet = bytearray(240)
    packet[0] = 1
    packet[1] = 1
    packet[2] = 6
    packet[4:8] = struct.pack("!I", xid)
    packet[10:12] = struct.pack("!H", 0x8000)
    packet[28:34] = _mac_bytes(mac)
    packet[236:240] = MAGIC
    options = bytearray()
    options.extend(bytes([53, 1, kind]))
    if requested:
        options.extend(bytes([50, 4]) + socket_inet(requested))
    if server_id:
        options.extend(bytes([54, 4]) + socket_inet(server_id))
    options.append(255)
    return bytes(packet + options)


def build_discover(mac, xid=1, requested=""):
    return build_client(mac, DISCOVER, xid, requested)


class Server:
    def __init__(self, gateway, prefix, start, end, dns, domain="lan", ntp="", reservations=None, ifindex=0):
        self.gateway = str(ipaddress.IPv4Address(gateway))
        self.network = ipaddress.ip_network(f"{self.gateway}/{int(prefix)}", strict=False)
        self.mask = str(self.network.netmask)
        self.start = ipaddress.IPv4Address(start)
        self.end = ipaddress.IPv4Address(end)
        self.dns = [str(ipaddress.IPv4Address(addr)) for addr in (dns or [self.gateway])]
        self.domain = domain or "lan"
        self.ntp = str(ipaddress.IPv4Address(ntp or self.gateway))
        self.ifindex = int(ifindex)
        self.reservations = {}
        self.reserved_ips = set()
        for row in reservations or []:
            mac = str(row["mac"]).lower()
            ip = str(ipaddress.IPv4Address(row["ip"]))
            self.reservations[mac] = {"ip": ip, "name": row.get("name") or ""}
            self.reserved_ips.add(ip)
        self.leases = {}
        self.conflicts = {}

    def handle(self, data, ifindex=None):
        # ifindex 0 means Windows did not say which adapter. Treat that as unknown
        # and answer, or a machine with one NIC may never get an address.
        if ifindex and self.ifindex and int(ifindex) != self.ifindex:
            return None
        packet = Packet(data)
        if not packet.ok or packet.op != 1:
            return None
        kind = packet.message_type
        if kind == DISCOVER:
            ip = self._assign(packet.chaddr, "")
            if not ip:
                return None
            return self._ack(packet, ip, OFFER)
        if kind == REQUEST:
            if packet.server_id and packet.server_id != self.gateway:
                return None
            wanted = packet.requested
            ip = self._assign(packet.chaddr, wanted)
            if not ip or (wanted and wanted != ip and packet.server_id == self.gateway):
                return build_reply(packet, "", self.gateway, self.mask, "", [], "", "", NAK)
            return self._ack(packet, ip, ACK)
        if kind == INFORM:
            return build_reply(packet, "0.0.0.0", self.gateway, self.mask, self.gateway, self.dns, self.domain, self.ntp, ACK)
        if kind == RELEASE:
            lease = self.leases.get(packet.chaddr)
            if lease and packet.chaddr not in self.reservations:
                self.leases.pop(packet.chaddr, None)
            return None
        if kind == DECLINE:
            declined = packet.requested or self.leases.get(packet.chaddr, {}).get("ip", "")
            if declined and declined != self.gateway:
                self.conflicts[declined] = time.time() + CONFLICT_SECONDS
            if packet.chaddr not in self.reservations:
                self.leases.pop(packet.chaddr, None)
            return None
        return None

    def _ack(self, packet, ip, kind):
        lease = self.leases.setdefault(packet.chaddr, {})
        lease["ip"] = ip
        lease["expires"] = time.time() + LEASE_SECONDS
        if packet.hostname:
            lease["name"] = packet.hostname
        return build_reply(
            packet, ip, self.gateway, self.mask, self.gateway, self.dns, self.domain, self.ntp, kind
        )

    def _assign(self, mac, wanted):
        pin = self.reservations.get(mac)
        if pin:
            return pin["ip"]
        now = time.time()
        current = self.leases.get(mac)
        if current and current.get("expires", 0) > now and self._free(current["ip"], mac):
            if not wanted or wanted == current["ip"]:
                return current["ip"]
        if wanted and self._free(wanted, mac) and self._in_pool(wanted):
            return wanted
        address = self.start
        while address <= self.end:
            text = str(address)
            if self._free(text, mac):
                return text
            address += 1
        return ""

    def _in_pool(self, text):
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            return False
        return self.start <= address <= self.end and address != ipaddress.IPv4Address(self.gateway)

    def _free(self, text, mac):
        if text == self.gateway or text in self.reserved_ips:
            return text in self.reservations.get(mac, {}).values()
        if not self._in_pool(text) and text not in {row["ip"] for row in self.reservations.values()}:
            return False
        now = time.time()
        if self.conflicts.get(text, 0) > now:
            return False
        for other, lease in self.leases.items():
            if other != mac and lease.get("ip") == text and lease.get("expires", 0) > now:
                return False
        return True

    def clients(self):
        now = time.time()
        rows = []
        for mac, lease in self.leases.items():
            if lease.get("expires", 0) <= now:
                continue
            pin = self.reservations.get(mac) or {}
            rows.append(
                {
                    "mac": mac,
                    "ipv4": lease.get("ip") or "",
                    "name": pin.get("name") or lease.get("name") or "",
                }
            )
        return rows

