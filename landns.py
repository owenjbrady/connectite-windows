"""Answers connectite.lan and pinned device names.

Other names are left for the share process to forward.
"""

from __future__ import annotations

import ipaddress
import struct


def _labels(name):
    name = (name or "").strip(".").lower()
    if not name:
        return b"\x00"
    parts = []
    for label in name.split("."):
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise ValueError("label too long")
        parts.append(bytes([len(raw)]) + raw)
    return b"".join(parts) + b"\x00"


def _read_name(data, offset, seen=None, hops=0):
    labels = []
    if seen is None:
        seen = set()
    while offset < len(data) and hops < 32:
        length = data[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer in seen or pointer >= len(data):
                break
            seen.add(pointer)
            pointed, _next = _read_name(data, pointer, seen, hops + 1)
            if pointed:
                labels.append(pointed)
            return ".".join(labels), offset + 2
        if length & 0xC0 != 0:
            break
        offset += 1
        if offset + length > len(data):
            break
        labels.append(data[offset : offset + length].decode("ascii", "ignore"))
        offset += length
        hops += 1
    return ".".join(labels), offset


def decode_query(data):
    if len(data) < 12:
        return None
    qid, flags, qdcount, _an, _ns, _ar = struct.unpack_from("!HHHHHH", data)
    if qdcount < 1:
        return None
    name, offset = _read_name(data, 12)
    if offset + 4 > len(data):
        return None
    qtype, qclass = struct.unpack_from("!HH", data, offset)
    return {"id": qid, "flags": flags, "name": name.lower().rstrip("."), "type": qtype, "class": qclass}


def _answer(name, qtype, payload, ttl=60):
    body = _labels(name) + struct.pack("!HHIH", qtype, 1, ttl, len(payload)) + payload
    return body


def local_records(gateway_v4, gateway_v6, reservations):
    records = {}

    def add(name, kind, value):
        records.setdefault(name.lower().rstrip("."), {}).setdefault(kind, []).append(value)

    if gateway_v4:
        add("connectite.lan", "A", gateway_v4)
        add(_ptr(gateway_v4), "PTR", "connectite.lan")
    if gateway_v6:
        add("connectite.lan", "AAAA", gateway_v6)
    for row in reservations or []:
        ip = str(row.get("ip") or "")
        name = str(row.get("name") or "")
        if name and ip:
            add(f"{name}.lan", "A", ip)
            add(_ptr(ip), "PTR", f"{name}.lan")
    return records


def _ptr(ipv4):
    parts = str(ipaddress.IPv4Address(ipv4)).split(".")
    return ".".join(reversed(parts)) + ".in-addr.arpa"


def local_reply(query, records):
    """A response packet when this name belongs to the LAN, else None."""
    decoded = query if isinstance(query, dict) else decode_query(query)
    if not decoded or decoded["class"] not in {1, 255}:
        return None
    name = decoded["name"]
    qtype = decoded["type"]
    owned = records.get(name)
    if owned is None and not name.endswith(".lan"):
        return None
    answers = []
    kinds = {"A": 1, "PTR": 12, "AAAA": 28}
    if owned:
        for kind, values in owned.items():
            code = kinds[kind]
            if qtype not in {code, 255}:
                continue
            for value in values:
                if kind == "A":
                    payload = ipaddress.IPv4Address(value).packed
                elif kind == "AAAA":
                    payload = ipaddress.IPv6Address(value).packed
                else:
                    payload = _labels(value)
                answers.append(_answer(name, code, payload))
    if answers:
        flags = 0x8400
    elif owned is not None:
        flags = 0x8400
    else:
        flags = 0x8403
    header = struct.pack("!HHHHHH", decoded["id"], flags, 1, len(answers), 0, 0)
    question = _labels(name) + struct.pack("!HH", qtype, 1)
    return header + question + b"".join(answers)


def forward_query(data):
    """The same question, safe to send to an upstream resolver."""
    decoded = decode_query(data)
    if not decoded:
        return None
    return data

