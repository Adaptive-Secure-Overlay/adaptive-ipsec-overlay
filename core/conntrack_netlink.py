"""Small conntrack netlink helpers used by the IKE/NAT-T adapter."""

from __future__ import annotations

import os
import socket
import struct


NETLINK_NETFILTER = 12
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_DELETE = 2
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLMSG_ERROR = 0x02
NLA_F_NESTED = 0x8000

CTA_TUPLE_ORIG = 1
CTA_TUPLE_IP = 1
CTA_TUPLE_PROTO = 2
CTA_IP_V4_SRC = 1
CTA_IP_V4_DST = 2
CTA_PROTO_NUM = 1
CTA_PROTO_SRC_PORT = 2
CTA_PROTO_DST_PORT = 3


def _nla(kind: int, payload: bytes, *, nested: bool = False) -> bytes:
    attr_type = kind | (NLA_F_NESTED if nested else 0)
    length = 4 + len(payload)
    padding = b"\x00" * ((4 - (length % 4)) % 4)
    return struct.pack("=HH", length, attr_type) + payload + padding


def build_delete_udp4_request(
    sequence: int,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> bytes:
    """Build a request that deletes one original-direction IPv4 UDP tuple."""
    ip_tuple = b"".join(
        (
            _nla(CTA_IP_V4_SRC, socket.inet_aton(src_ip)),
            _nla(CTA_IP_V4_DST, socket.inet_aton(dst_ip)),
        )
    )
    proto_tuple = b"".join(
        (
            _nla(CTA_PROTO_NUM, struct.pack("=B", socket.IPPROTO_UDP)),
            _nla(CTA_PROTO_SRC_PORT, struct.pack("!H", int(src_port))),
            _nla(CTA_PROTO_DST_PORT, struct.pack("!H", int(dst_port))),
        )
    )
    tuple_orig = _nla(
        CTA_TUPLE_ORIG,
        _nla(CTA_TUPLE_IP, ip_tuple, nested=True)
        + _nla(CTA_TUPLE_PROTO, proto_tuple, nested=True),
        nested=True,
    )
    nfgen = struct.pack("!BBH", socket.AF_INET, 0, 0)
    length = 16 + len(nfgen) + len(tuple_orig)
    header = struct.pack(
        "=IHHII",
        length,
        (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE,
        NLM_F_REQUEST | NLM_F_ACK,
        sequence,
        0,
    )
    return header + nfgen + tuple_orig


def _check_ack(reply: bytes, sequence: int) -> None:
    offset = 0
    while offset + 16 <= len(reply):
        length, message_type, _flags, reply_sequence, _pid = struct.unpack_from(
            "=IHHII", reply, offset
        )
        if length < 16 or offset + length > len(reply):
            raise RuntimeError("Malformed netlink response")
        if reply_sequence == sequence and message_type == NLMSG_ERROR:
            error = struct.unpack_from("=i", reply, offset + 16)[0]
            if error:
                raise OSError(-error, os.strerror(-error))
            return
        offset += (length + 3) & ~3
    raise RuntimeError("No netlink ACK for conntrack tuple delete")


def delete_udp4_conntrack(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> None:
    sequence = os.getpid() & 0xFFFFFFFF
    request = build_delete_udp4_request(
        sequence, src_ip, dst_ip, src_port, dst_port
    )
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
        sock.bind((0, 0))
        sock.sendto(request, (0, 0))
        reply = sock.recv(65535)
    _check_ack(reply, sequence)
