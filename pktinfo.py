"""UDP receive and send that stay on one Windows adapter.

DHCP broadcasts arrive on every adapter. Replies have to leave on the LAN
adapter, with the LAN address as their source.
"""

from __future__ import annotations

import ctypes
import socket
import struct
from ctypes import wintypes

IP_PKTINFO = 19
SIO_GET_EXTENSION = 0xC8000006

_ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WSABUF(ctypes.Structure):
    _fields_ = [("len", wintypes.ULONG), ("buf", ctypes.c_void_p)]


class SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", wintypes.USHORT),
        ("sin_port", wintypes.USHORT),
        ("sin_addr", wintypes.ULONG),
        ("sin_zero", ctypes.c_char * 8),
    ]


class WSAMSG(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p),
        ("namelen", ctypes.c_int),
        ("lpBuffers", ctypes.POINTER(WSABUF)),
        ("dwBufferCount", wintypes.DWORD),
        ("Control", WSABUF),
        ("dwFlags", wintypes.DWORD),
    ]


class CMSG(ctypes.Structure):
    _fields_ = [
        ("cmsg_len", ctypes.c_size_t),
        ("cmsg_level", ctypes.c_int),
        ("cmsg_type", ctypes.c_int),
    ]


class PKTINFO(ctypes.Structure):
    _fields_ = [("addr", wintypes.ULONG), ("ifindex", wintypes.ULONG)]


_RECV = ctypes.WINFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.POINTER(WSAMSG),
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
    ctypes.c_void_p,
)
_SEND = ctypes.WINFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.POINTER(WSAMSG),
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.c_void_p,
    ctypes.c_void_p,
)

_recv_ptr = None
_send_ptr = None


def _guid(data1, data2, data3, data4):
    item = GUID()
    item.Data1 = data1
    item.Data2 = data2
    item.Data3 = data3
    item.Data4[:] = data4
    return item


def _load(sock, guid):
    found = ctypes.c_void_p()
    returned = wintypes.DWORD()
    ok = _ws2.WSAIoctl(
        ctypes.c_void_p(sock.fileno()),
        SIO_GET_EXTENSION,
        ctypes.byref(guid),
        ctypes.sizeof(guid),
        ctypes.byref(found),
        ctypes.sizeof(found),
        ctypes.byref(returned),
        None,
        None,
    )
    if ok != 0 or not found.value:
        raise OSError(ctypes.get_last_error() or ok, "Windows did not provide packet information.")
    return found.value


def _recv():
    global _recv_ptr
    if _recv_ptr is None:
        raise OSError("packet information is not ready")
    return _RECV(_recv_ptr)


def _send():
    global _send_ptr
    if _send_ptr is None:
        raise OSError("packet information is not ready")
    return _SEND(_send_ptr)


def enable(sock):
    """Turn on interface information for this datagram socket."""
    global _recv_ptr, _send_ptr
    sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    if _recv_ptr is None:
        _recv_ptr = _load(sock, _guid(0xF689D7C8, 0x6F1F, 0x436B, (0x8A, 0x53, 0xE5, 0x4F, 0xE3, 0x51, 0xC3, 0x22)))
        _send_ptr = _load(sock, _guid(0xA441E712, 0x754F, 0x43CA, (0x84, 0xA7, 0x0D, 0xEE, 0x44, 0xCF, 0x60, 0x6D)))


def _ip(value):
    return socket.inet_ntoa(struct.pack("<I", value))


def recvfrom_iface(sock):
    """Return data, (ip, port), interface index, destination ip."""
    payload = ctypes.create_string_buffer(4096)
    control = ctypes.create_string_buffer(256)
    addr = SOCKADDR_IN()
    buf = WSABUF(4096, ctypes.cast(payload, ctypes.c_void_p))
    msg = WSAMSG()
    msg.name = ctypes.cast(ctypes.byref(addr), ctypes.c_void_p)
    msg.namelen = ctypes.sizeof(addr)
    msg.lpBuffers = ctypes.pointer(buf)
    msg.dwBufferCount = 1
    msg.Control = WSABUF(256, ctypes.cast(control, ctypes.c_void_p))
    got = wintypes.DWORD()
    result = _recv()(ctypes.c_void_p(sock.fileno()), ctypes.byref(msg), ctypes.byref(got), None, None)
    if result != 0:
        raise OSError(ctypes.get_last_error() or result, "DHCP receive failed.")
    ifindex = 0
    dest = ""
    offset = 0
    used = int(msg.Control.len)
    while offset + ctypes.sizeof(CMSG) <= used:
        header = CMSG.from_buffer_copy(control.raw[offset : offset + ctypes.sizeof(CMSG)])
        if header.cmsg_len < ctypes.sizeof(CMSG):
            break
        if header.cmsg_level == socket.IPPROTO_IP and header.cmsg_type == IP_PKTINFO:
            start = offset + ctypes.sizeof(CMSG)
            info = PKTINFO.from_buffer_copy(control.raw[start : start + ctypes.sizeof(PKTINFO)])
            ifindex = int(info.ifindex)
            dest = _ip(info.addr)
        step = int((header.cmsg_len + 7) & ~7)
        if step <= 0:
            break
        offset += step
    source = (_ip(addr.sin_addr), socket.ntohs(addr.sin_port))
    return payload.raw[: got.value], source, ifindex, dest


def sendto_iface(sock, data, dest, src_ip, ifindex):
    """Send one datagram from src_ip on ifindex."""
    payload = ctypes.create_string_buffer(data)
    host, port = dest
    addr = SOCKADDR_IN()
    addr.sin_family = socket.AF_INET
    addr.sin_port = socket.htons(port)
    addr.sin_addr = struct.unpack("<I", socket.inet_aton(host))[0]
    info = bytearray(ctypes.sizeof(CMSG) + ctypes.sizeof(PKTINFO))
    struct.pack_into("Q", info, 0, len(info))
    struct.pack_into("i", info, 8, socket.IPPROTO_IP)
    struct.pack_into("i", info, 12, IP_PKTINFO)
    info[16:20] = socket.inet_aton(src_ip)
    struct.pack_into("<I", info, 20, int(ifindex))
    control = ctypes.create_string_buffer(bytes(info))
    buf = WSABUF(len(data), ctypes.cast(payload, ctypes.c_void_p))
    msg = WSAMSG()
    msg.name = ctypes.cast(ctypes.byref(addr), ctypes.c_void_p)
    msg.namelen = ctypes.sizeof(addr)
    msg.lpBuffers = ctypes.pointer(buf)
    msg.dwBufferCount = 1
    msg.Control = WSABUF(len(info), ctypes.cast(control, ctypes.c_void_p))
    sent = wintypes.DWORD()
    result = _send()(ctypes.c_void_p(sock.fileno()), ctypes.byref(msg), 0, ctypes.byref(sent), None, None)
    if result != 0:
        raise OSError(ctypes.get_last_error() or result, "DHCP send failed.")
    return int(sent.value)
