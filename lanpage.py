"""The status page served on the LAN."""

from __future__ import annotations

import html


def page(gateway, battery, wan, devices, port=53902):
    gateway = html.escape(gateway or "")
    battery = html.escape(battery or "")
    wan = html.escape(wan or "No internet. This computer is the network.")
    if devices:
        lines = []
        for row in devices:
            bits = [row.get("name") or "Device", row.get("ipv4") or "", row.get("ipv6") or "", row.get("mac") or ""]
            lines.append("  ".join(bit for bit in bits if bit))
        clients = html.escape("\n".join(lines))
    else:
        clients = "No devices yet."
    port_suffix = "" if int(port or 53902) == 80 else f":{int(port)}"
    body = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Connectite</title></head><body>"
        "<h1>Connectite</h1>"
        f"<p>Gateway {gateway}</p>"
        f"<p>{battery}</p>"
        f"<p>WAN</p><pre>{wan}</pre>"
        f"<p>Devices</p><pre>{clients}</pre>"
        f"<p>Names such as connectite.lan (status page http://connectite.lan{port_suffix}/) work after a device takes a new address.</p>"
        "</body></html>"
    )
    payload = body.encode("utf-8")
    header = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Connection: close\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "\r\n"
    ).encode("ascii")
    return header + payload

