"""IPv6 addresses, router advertisements, and DHCPv6 replies.

The packet rules match Connectite for Linux 1.3. This module does not open
sockets or change Windows routes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import struct
import time

SOLICIT = 1
ADVERTISE = 2
REQUEST = 3
CONFIRM = 4
RENEW = 5
REBIND = 6
REPLY = 7
RELEASE = 8
DECLINE = 9
INFORMATION_REQUEST = 11

CLIENTID = 1
SERVERID = 2
IA_NA = 3
IAADDR = 5
ORO = 6
PREFERENCE = 7
STATUS = 13
RAPID_COMMIT = 14
DNS_SERVERS = 23
IA_PD = 25
IAPREFIX = 26
CLIENT_LINKLAYER = 79

SUCCESS = 0
NOADDRS = 2
NOBINDING = 3
NOTONLINK = 4
NOPREFIX = 6

HOST_FIRST = 0x100
HOST_LAST = 0x1FF
PREFIX_LIMIT = 16
NTP_UNIX = 2208988800
STATUS_CODE = {
    SUCCESS: "success",
    NOADDRS: "no addresses",
    NOBINDING: "no binding",
    NOTONLINK: "not on link",
    NOPREFIX: "no prefix",
}


def opt(code, payload):
    return struct.pack("!HH", code, len(payload)) + payload


def parse_options(data):
    found = []
    index = 0
    while index + 4 <= len(data):
        code, length = struct.unpack_from("!HH", data, index)
        index += 4
        if index + length > len(data):
            break
        found.append((code, data[index : index + length]))
        index += length
    return found


def option(options, code):
    for item_code, payload in options:
        if item_code == code:
            return payload
    return None


def duid_mac(duid):
    if len(duid) >= 8 and duid[0:2] == b"\x00\x03" and duid[2:4] == b"\x00\x01":
        return duid[4:10]
    if len(duid) >= 14 and duid[0:2] == b"\x00\x01" and duid[2:4] == b"\x00\x01":
        return duid[8:14]
    return b""


def mac_text(raw):
    if len(raw) != 6:
        return ""
    return ":".join(f"{byte:02x}" for byte in raw)


def mac_from_packet(options, duid):
    link = option(options, CLIENT_LINKLAYER)
    if link and len(link) >= 8 and link[0:2] == b"\x00\x01":
        return mac_text(link[2:8])
    return mac_text(duid_mac(duid))


def server_duid(mac):
    parts = [int(piece, 16) for piece in mac.replace("-", ":").split(":")]
    if len(parts) != 6:
        raise ValueError("invalid mac")
    return struct.pack("!HH", 3, 1) + bytes(parts)


def spare_prefixes(delegated, onlink, limit=PREFIX_LIMIT):
    onlink_nets = [ipaddress.ip_network(net, strict=False) for net in onlink]
    result = []
    for block in delegated:
        block = ipaddress.ip_network(block, strict=False)
        if block.prefixlen > 64:
            continue
        if block.prefixlen == 64:
            if any(block.overlaps(net) for net in onlink_nets):
                continue
            result.append((block, block))
            continue
        count = 0
        for sub in block.subnets(new_prefix=64):
            if any(sub.overlaps(net) for net in onlink_nets):
                continue
            result.append((block, sub))
            count += 1
            if count >= limit:
                break
    return result


def contiguous(networks):
    ordered = sorted(networks, key=lambda net: int(net.network_address))
    if len(ordered) < 2:
        return True
    step = 1 << (128 - ordered[0].prefixlen)
    for first, second in zip(ordered, ordered[1:]):
        if first.prefixlen != second.prefixlen:
            return False
        if int(second.network_address) != int(first.network_address) + step:
            return False
    return True


def format_prefixes(networks):
    if not networks:
        return ""
    parts = []
    for want_global in (True, False):
        group = [net for net in networks if net.is_global is want_global]
        if not group:
            continue
        group = sorted(group, key=lambda net: int(net.network_address))
        if len(group) == 1:
            parts.append(str(group[0]))
        elif contiguous(group):
            parts.append(f"{group[0]} – {group[-1]}")
        else:
            parts.append(f"{len(group)} prefixes from {group[0]}")
    return ", ".join(parts)


def format_address_range(network, first=HOST_FIRST, last=HOST_LAST):
    if network is None:
        return ""
    base = int(network.network_address)
    start = ipaddress.IPv6Address(base + first)
    end = ipaddress.IPv6Address(base + last)
    return f"{start} – {end}"


def build_ra(prefix, preferred, valid, dns, router_lifetime):
    flags = 0xC0
    packet = struct.pack("!BBHBBHII", 134, 0, 0, 64, flags, router_lifetime, 0, 0)
    prefix_bytes = socket.inet_pton(socket.AF_INET6, str(prefix.network_address))
    packet += struct.pack("!BBBBII4s16s", 3, 4, prefix.prefixlen, 0xC0, valid, preferred, b"\0\0\0\0", prefix_bytes)
    if dns:
        packed = b"".join(socket.inet_pton(socket.AF_INET6, str(addr)) for addr in dns)
        length = 1 + 2 * len(dns)
        packet += struct.pack("!BBHI", 25, length, 0, valid) + packed
    return packet


def ntp_reply(query, now):
    if len(query) < 48:
        return None
    version = (query[0] >> 3) & 7 or 4
    seconds = int(now + NTP_UNIX)
    fraction = int((now - int(now)) * 2**32) & 0xFFFFFFFF
    stamp = struct.pack("!II", seconds, fraction)
    packet = bytearray(48)
    packet[0] = (version << 3) | 4
    packet[1] = 4
    packet[2] = 6
    packet[3] = 0xE6
    packet[12:16] = b"LOCL"
    packet[16:24] = stamp
    packet[24:32] = query[40:48]
    packet[32:40] = stamp
    packet[40:48] = stamp
    return bytes(packet)


def _status_option(code):
    text = STATUS_CODE.get(code, "").encode()
    return opt(STATUS, struct.pack("!H", code) + text)


def _ia_container(code, iaid, t1, t2, nested):
    return opt(code, struct.pack("!III", iaid, t1, t2) + nested)


def _times(preferred, valid):
    preferred = max(0, min(int(preferred), int(valid)))
    valid = max(preferred, int(valid))
    if preferred <= 1:
        return 0, 0, preferred, valid
    t1 = max(1, preferred // 2)
    t2 = max(t1, min(valid, preferred * 4 // 5))
    return t1, t2, preferred, valid


def _parse_ia(payload):
    if len(payload) < 12:
        return None
    iaid, t1, t2 = struct.unpack_from("!III", payload)
    return iaid, t1, t2, parse_options(payload[12:])


def _ia_addresses(options):
    found = []
    for code, payload in options:
        if code == IAADDR and len(payload) >= 16:
            found.append(ipaddress.IPv6Address(payload[:16]))
    return found


def _prefix_hints(options):
    hints = []
    for code, payload in options:
        if code != IAPREFIX or len(payload) < 25:
            continue
        _preferred, _valid, plen = struct.unpack_from("!IIB", payload, 0)
        address = ipaddress.IPv6Address(payload[9:25])
        if int(address) == 0:
            hints.append(plen)
            continue
        try:
            hints.append(ipaddress.ip_network((address, plen), strict=False))
        except ValueError:
            continue
    return hints


def _hint_match(hints, parent, sub):
    for hint in hints:
        if isinstance(hint, int):
            if hint == sub.prefixlen:
                return sub
            continue
        if hint == sub or (hint.prefixlen == sub.prefixlen and hint.network_address == sub.network_address):
            return sub
        if hint.subnet_of(parent) and hint.prefixlen == 64 and hint == sub:
            return sub
    return None


def _in_network(address, network):
    try:
        return address in network
    except TypeError:
        return False


class Engine:
    """Assign IPv6 addresses and prefixes. It does not touch the network."""

    def __init__(self, server_id):
        self.server_id = server_id
        self.network = None
        self.preferred = 0
        self.valid = 0
        self.reserved = set()
        self.pool = []
        self.dns = []
        self.na = {}
        self.pd = {}
        self.host_first = HOST_FIRST
        self.host_last = HOST_LAST

    def configure(self, network, preferred, valid, pool, reserved, dns, host_first=HOST_FIRST, host_last=HOST_LAST):
        self.network = network
        self.preferred = preferred
        self.valid = valid
        self.pool = list(pool)
        self.reserved = set(reserved)
        self.dns = list(dns)
        self.host_first = int(host_first)
        self.host_last = int(host_last)

    def routes(self):
        now = time.time()
        found = []
        for lease in self.pd.values():
            if lease["expires"] <= now or not lease.get("link_local"):
                continue
            found.append((lease["prefix"], lease["link_local"]))
        return found

    def handle(self, data, link_local, mac=""):
        if len(data) < 4:
            return None
        msg_type = data[0]
        if msg_type not in {SOLICIT, REQUEST, CONFIRM, RENEW, REBIND, RELEASE, DECLINE, INFORMATION_REQUEST}:
            return None
        xid = data[1:4]
        options = parse_options(data[4:])
        client = option(options, CLIENTID)
        if client is None and msg_type != INFORMATION_REQUEST:
            return None
        server = option(options, SERVERID)
        if server is not None and server != self.server_id and msg_type in {REQUEST, RENEW, RELEASE, DECLINE}:
            return None
        if mac == "" and client:
            mac = mac_from_packet(options, client)
        rapid = option(options, RAPID_COMMIT) is not None
        reply_type = REPLY if msg_type != SOLICIT or rapid else ADVERTISE
        body = b""
        if client:
            body += opt(CLIENTID, client)
        body += opt(SERVERID, self.server_id)
        if reply_type == ADVERTISE:
            body += opt(PREFERENCE, bytes([255]))
        if rapid and msg_type == SOLICIT:
            body += opt(RAPID_COMMIT, b"")
        if self.dns:
            packed = b"".join(socket.inet_pton(socket.AF_INET6, str(addr)) for addr in self.dns[:4])
            if packed:
                body += opt(DNS_SERVERS, packed)
        if msg_type == INFORMATION_REQUEST:
            return bytes([REPLY]) + xid + body
        for code, payload in options:
            if code == IA_NA:
                body += self._ia_na(msg_type, client, payload, link_local, mac)
            elif code == IA_PD:
                body += self._ia_pd(msg_type, client, payload, link_local, mac)
        return bytes([reply_type]) + xid + body

    def _ia_na(self, msg_type, client, payload, link_local, mac):
        parsed = _parse_ia(payload)
        if parsed is None:
            return b""
        iaid, _t1, _t2, inner = parsed
        key = (client, iaid)
        now = time.time()
        if msg_type in {RELEASE, DECLINE}:
            self.na.pop(key, None)
            return _ia_container(IA_NA, iaid, 0, 0, _status_option(SUCCESS))
        wanted = _ia_addresses(inner)
        if self.network is None or self.valid <= 0:
            return _ia_container(IA_NA, iaid, 0, 0, _status_option(NOADDRS))
        if msg_type == CONFIRM:
            if wanted and all(_in_network(addr, self.network) for addr in wanted):
                return _ia_container(IA_NA, iaid, 0, 0, _status_option(SUCCESS))
            return _ia_container(IA_NA, iaid, 0, 0, _status_option(NOTONLINK))
        current = self.na.get(key)
        address = None
        if wanted:
            for candidate in wanted:
                if _in_network(candidate, self.network) and self._na_free(candidate, key):
                    address = candidate
                    break
        if address is None and current and current["expires"] > now and self._na_free(current["address"], key):
            address = current["address"]
        if address is None and msg_type in {RENEW, REBIND}:
            return _ia_container(IA_NA, iaid, 0, 0, _status_option(NOBINDING))
        if address is None:
            address = self._pick_address(client, iaid)
        if address is None:
            return _ia_container(IA_NA, iaid, 0, 0, _status_option(NOADDRS))
        t1, t2, preferred, valid = _times(self.preferred, self.valid)
        self.na[key] = {
            "address": address,
            "expires": now + max(valid, 1),
            "mac": mac,
            "link_local": link_local,
        }
        raw = socket.inet_pton(socket.AF_INET6, str(address))
        nested = opt(IAADDR, raw + struct.pack("!II", preferred, valid))
        return _ia_container(IA_NA, iaid, t1, t2, nested)

    def _ia_pd(self, msg_type, client, payload, link_local, mac):
        parsed = _parse_ia(payload)
        if parsed is None:
            return b""
        iaid, _t1, _t2, inner = parsed
        now = time.time()
        owned = [key for key in self.pd if key[0] == client and key[1] == iaid]
        if msg_type in {RELEASE, DECLINE}:
            for key in owned:
                del self.pd[key]
            return _ia_container(IA_PD, iaid, 0, 0, _status_option(SUCCESS))
        if not self.pool or self.valid <= 0:
            return _ia_container(IA_PD, iaid, 0, 0, _status_option(NOPREFIX))
        hints = _prefix_hints(inner)
        chosen = {}
        for parent, sub in self.pool:
            parent_key = str(parent)
            if parent_key in chosen:
                continue
            hinted = _hint_match(hints, parent, sub)
            if hinted is not None:
                holder = self._pd_holder(sub)
                if holder is None or holder == (client, iaid):
                    chosen[parent_key] = sub
        for parent, sub in self.pool:
            parent_key = str(parent)
            if parent_key in chosen:
                continue
            existing = self.pd.get((client, iaid, parent_key))
            if existing and existing["prefix"] == sub and existing["expires"] > now:
                chosen[parent_key] = sub
                continue
            if self._pd_holder(sub) is None and parent_key not in chosen:
                chosen[parent_key] = sub
        if not chosen and msg_type in {RENEW, REBIND}:
            return _ia_container(IA_PD, iaid, 0, 0, _status_option(NOBINDING))
        if not chosen:
            return _ia_container(IA_PD, iaid, 0, 0, _status_option(NOPREFIX))
        for key in owned:
            if key[2] not in chosen:
                del self.pd[key]
        t1, t2, preferred, valid = _times(self.preferred, self.valid)
        nested = b""
        for parent_key, sub in chosen.items():
            self.pd[(client, iaid, parent_key)] = {
                "prefix": sub,
                "expires": now + max(valid, 1),
                "mac": mac,
                "link_local": link_local,
            }
            raw = socket.inet_pton(socket.AF_INET6, str(sub.network_address))
            nested += opt(IAPREFIX, struct.pack("!IIB", preferred, valid, sub.prefixlen) + raw)
        return _ia_container(IA_PD, iaid, t1, t2, nested)

    def _in_pool(self, address):
        if self.network is None or not _in_network(address, self.network):
            return False
        host = int(address) - int(self.network.network_address)
        return self.host_first <= host <= self.host_last

    def _na_free(self, address, key):
        if address in self.reserved or not self._in_pool(address):
            return False
        now = time.time()
        for other, lease in self.na.items():
            if other != key and lease["address"] == address and lease["expires"] > now:
                return False
        return True

    def _pd_holder(self, prefix):
        now = time.time()
        for (duid, iaid, _parent), lease in self.pd.items():
            if lease["prefix"] == prefix and lease["expires"] > now:
                return duid, iaid
        return None

    def _pick_address(self, duid, iaid):
        span = self.host_last - self.host_first + 1
        if span <= 0 or self.network is None:
            return None
        digest = hashlib.sha256(duid + struct.pack("!I", iaid)).digest()
        offset = int.from_bytes(digest[:4], "big") % span
        base = int(self.network.network_address)
        for step in range(span):
            host = self.host_first + (offset + step) % span
            address = ipaddress.IPv6Address(base + host)
            if self._na_free(address, (duid, iaid)):
                return address
        return None


def self_test():
    delegated = [
        ipaddress.ip_network("2000:db8:0:d614::/62"),
        ipaddress.ip_network("fd04:1305:1778:14::/62"),
    ]
    onlink = [ipaddress.ip_network("2000:db8:0:d614::/64")]
    spares = spare_prefixes(delegated, onlink)
    global_spares = [sub for _parent, sub in spares if sub.is_global]
    assert [str(net) for net in global_spares] == [
        "2000:db8:0:d615::/64",
        "2000:db8:0:d616::/64",
        "2000:db8:0:d617::/64",
    ]
    assert all(not sub.overlaps(onlink[0]) for _parent, sub in spares)
    assert "d615::/64" in format_prefixes([sub for _parent, sub in spares])
    network = ipaddress.ip_network("2000:db8:0:d614::/64")
    assert format_address_range(network).startswith("2000:db8:0:d614::100")
    reply = ntp_reply(b"\x23" + b"\x00" * 47, 1_700_000_000.5)
    assert reply is not None and len(reply) == 48 and reply[0] & 7 == 4
    packet = build_ra(network, 120, 280, [ipaddress.IPv6Address("2001:db8::53")], 180)
    assert packet[0] == 134
    assert packet[5] & 0xC0 == 0xC0
    assert packet[16] == 3 and packet[19] & 0xC0 == 0xC0

    engine = Engine(server_duid("00:e0:4c:6d:4e:16"))
    engine.configure(network, 120, 280, spares, {ipaddress.IPv6Address("2000:db8:0:d614::1")}, [])
    client = b"\x00\x03\x00\x01\xf0\x2f\x74\x91\x43\x50"
    solicit = bytes([SOLICIT, 0, 0, 7]) + opt(CLIENTID, client) + opt(IA_NA, struct.pack("!III", 1, 0, 0))
    solicit += opt(IA_PD, struct.pack("!III", 2, 0, 0)) + opt(RAPID_COMMIT, b"")
    reply = engine.handle(solicit, "fe80::1")
    assert reply[0] == REPLY
    options = parse_options(reply[4:])
    na = option(options, IA_NA)
    iaid, _t1, _t2, inner = _parse_ia(na)
    assert iaid == 1
    address = _ia_addresses(inner)[0]
    assert address in network
    assert address != ipaddress.IPv6Address("2000:db8:0:d614::1")
    host = int(address) - int(network.network_address)
    assert HOST_FIRST <= host <= HOST_LAST
    limited = Engine(engine.server_id)
    limited.configure(network, 120, 280, [], set(), [], host_first=0x10, host_last=0x12)
    limited_reply = limited.handle(
        bytes([SOLICIT, 0, 0, 11])
        + opt(CLIENTID, client)
        + opt(IA_NA, struct.pack("!III", 9, 0, 0))
        + opt(RAPID_COMMIT, b""),
        "fe80::9",
    )
    limited_address = _ia_addresses(_parse_ia(option(parse_options(limited_reply[4:]), IA_NA))[3])[0]
    limited_host = int(limited_address) - int(network.network_address)
    assert 0x10 <= limited_host <= 0x12
    pd = option(options, IA_PD)
    _iaid, _t1, _t2, pd_inner = _parse_ia(pd)
    given = []
    for code, payload in pd_inner:
        if code == IAPREFIX:
            given.append(ipaddress.ip_network((ipaddress.IPv6Address(payload[9:25]), payload[8]), strict=False))
    assert ipaddress.ip_network("2000:db8:0:d615::/64") in given
    assert network not in given
    renew = bytes([RENEW, 0, 0, 8]) + opt(CLIENTID, client) + opt(SERVERID, engine.server_id)
    renew += opt(
        IA_NA,
        struct.pack("!III", 1, 0, 0)
        + opt(IAADDR, socket.inet_pton(socket.AF_INET6, str(address)) + struct.pack("!II", 0, 0)),
    )
    renewed = engine.handle(renew, "fe80::1")
    assert _ia_addresses(_parse_ia(option(parse_options(renewed[4:]), IA_NA))[3]) == [address]
    other = b"\x00\x03\x00\x01\x02\x00\x00\x00\x00\x02"
    second = bytes([SOLICIT, 0, 0, 9]) + opt(CLIENTID, other) + opt(IA_PD, struct.pack("!III", 2, 0, 0))
    second_reply = engine.handle(second, "fe80::2")
    second_pd = _parse_ia(option(parse_options(second_reply[4:]), IA_PD))[3]
    second_prefixes = [
        ipaddress.ip_network((ipaddress.IPv6Address(payload[9:25]), payload[8]), strict=False)
        for code, payload in second_pd
        if code == IAPREFIX and payload[8] == 64 and ipaddress.IPv6Address(payload[9:25]).is_global
    ]
    assert second_prefixes and second_prefixes[0] not in given
    release = bytes([RELEASE, 0, 0, 1]) + opt(CLIENTID, client) + opt(IA_PD, struct.pack("!III", 2, 0, 0))
    assert engine.handle(release, "fe80::1")[0] == REPLY
    assert engine.handle(b"\x01\x00", "fe80::1") is None
    assert engine.handle(bytes([ADVERTISE, 0, 0, 1]) + opt(CLIENTID, client), "fe80::1") is None
    empty = Engine(engine.server_id)
    empty.configure(network, 120, 280, [], set(), [])
    no_prefix = empty.handle(
        bytes([SOLICIT, 1, 2, 3]) + opt(CLIENTID, client) + opt(IA_PD, struct.pack("!III", 4, 0, 0)),
        "fe80::1",
    )
    status = option(_parse_ia(option(parse_options(no_prefix[4:]), IA_PD))[3], STATUS)
    assert status[:2] == struct.pack("!H", NOPREFIX)
