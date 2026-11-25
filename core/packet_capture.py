# -*- coding: utf-8 -*-
"""Minimal Ethernet/IPv4/UDP decoder for RouterOS policy-route capture."""

from __future__ import annotations

import socket
import struct
from typing import Optional, Tuple


UdpPacket = Tuple[str, int, str, int, bytes]


def parse_ethernet_ipv4_udp(frame: bytes) -> Optional[UdpPacket]:
    """Return (src_ip, src_port, dst_ip, dst_port, payload), if applicable."""
    if len(frame) < 14:
        return None

    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8):
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    if ethertype != 0x0800 or len(frame) < offset + 20:
        return None

    version_ihl = frame[offset]
    if version_ihl >> 4 != 4:
        return None
    ip_header_len = (version_ihl & 0x0F) * 4
    if ip_header_len < 20 or len(frame) < offset + ip_header_len + 8:
        return None
    if frame[offset + 9] != socket.IPPROTO_UDP:
        return None

    fragment = struct.unpack_from("!H", frame, offset + 6)[0]
    if fragment & 0x1FFF:
        return None

    total_len = struct.unpack_from("!H", frame, offset + 2)[0]
    ip_end = min(len(frame), offset + total_len)
    udp_offset = offset + ip_header_len
    src_port, dst_port, udp_len = struct.unpack_from("!HHH", frame, udp_offset)
    if udp_len < 8 or udp_offset + udp_len > ip_end:
        return None

    src_ip = socket.inet_ntoa(frame[offset + 12:offset + 16])
    dst_ip = socket.inet_ntoa(frame[offset + 16:offset + 20])
    payload = frame[udp_offset + 8:udp_offset + udp_len]
    return src_ip, int(src_port), dst_ip, int(dst_port), payload
