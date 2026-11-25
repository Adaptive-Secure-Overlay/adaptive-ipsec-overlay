# -*- coding: utf-8 -*-
"""Linux TUN adapter for end-to-end encrypted universal-cascade IP data."""

from __future__ import annotations

import ipaddress
import os
import re
import select
import struct
import subprocess
import threading
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Mapping, Optional, Tuple


FRAME_MAGIC = b"CDP1"
FRAME_HEADER = struct.Struct("!4sH")
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class CascadeDataPlaneError(ValueError):
    pass


@dataclass(frozen=True)
class IPv4PacketInfo:
    source: str
    destination: str
    protocol: int
    total_length: int


def parse_ipv4_packet(packet: bytes) -> Tuple[IPv4PacketInfo, bytes]:
    raw = bytes(packet)
    if len(raw) < 20:
        raise CascadeDataPlaneError("IPv4 packet is shorter than 20 bytes")
    version = raw[0] >> 4
    header_length = (raw[0] & 0x0F) * 4
    if version != 4 or header_length < 20 or header_length > len(raw):
        raise CascadeDataPlaneError("invalid IPv4 header")
    total_length = int.from_bytes(raw[2:4], "big")
    if total_length < header_length or total_length > len(raw):
        raise CascadeDataPlaneError("invalid IPv4 total length")
    info = IPv4PacketInfo(
        source=str(ipaddress.IPv4Address(raw[12:16])),
        destination=str(ipaddress.IPv4Address(raw[16:20])),
        protocol=int(raw[9]),
        total_length=total_length,
    )
    return info, raw[:total_length]


def encode_data_frame(
    packet: bytes,
    pad_block: int = 0,
    random_bytes: Callable[[int], bytes] = os.urandom,
) -> bytes:
    _info, normalized = parse_ipv4_packet(packet)
    if len(normalized) > 65535:
        raise CascadeDataPlaneError("IPv4 packet is too large")
    frame = FRAME_HEADER.pack(FRAME_MAGIC, len(normalized)) + normalized
    block = max(0, int(pad_block))
    if block:
        padded_length = ((len(frame) + block - 1) // block) * block
        frame += random_bytes(padded_length - len(frame))
    return frame


def decode_data_frame(frame: bytes) -> bytes:
    raw = bytes(frame)
    if len(raw) < FRAME_HEADER.size:
        raise CascadeDataPlaneError("cascade data frame is truncated")
    magic, packet_length = FRAME_HEADER.unpack(raw[:FRAME_HEADER.size])
    if magic != FRAME_MAGIC:
        raise CascadeDataPlaneError("invalid cascade data frame magic")
    end = FRAME_HEADER.size + int(packet_length)
    if packet_length < 20 or end > len(raw):
        raise CascadeDataPlaneError("invalid cascade data frame length")
    _info, packet = parse_ipv4_packet(raw[FRAME_HEADER.size:end])
    if len(packet) != packet_length:
        raise CascadeDataPlaneError("cascade data frame contains a partial packet")
    return packet


def _member_sort_key(name: str) -> Tuple[str, int, str]:
    match = re.match(r"^(.*?)(\d+)$", str(name))
    if match:
        return match.group(1), int(match.group(2)), str(name)
    return str(name), 0, str(name)


def build_user_ip_map(
    members: Iterable[str],
    prefix: str,
    overrides: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    network = ipaddress.ip_network(str(prefix), strict=False)
    if network.version != 4:
        raise CascadeDataPlaneError("cascade data prefix must be IPv4")
    names = sorted({str(name) for name in members}, key=_member_sort_key)
    hosts = network.hosts()
    result: Dict[str, str] = {}
    for name in names:
        try:
            result[name] = str(next(hosts))
        except StopIteration as exc:
            raise CascadeDataPlaneError("cascade data prefix has too few addresses") from exc
    for name, value in dict(overrides or {}).items():
        if name not in result:
            raise CascadeDataPlaneError(f"unknown cascade data member {name}")
        address = ipaddress.ip_address(str(value))
        if address.version != 4 or address not in network:
            raise CascadeDataPlaneError(
                f"cascade data address for {name} is outside {network}"
            )
        result[name] = str(address)
    if len(set(result.values())) != len(result):
        raise CascadeDataPlaneError("cascade data addresses must be unique")
    return result


class CascadeTunDataPlane:
    """Move protected IPv4 packets between a Linux TUN and a cascade route."""

    def __init__(
        self,
        name: str,
        members: Iterable[str],
        prefix: str,
        send_packet: Callable[[str, bytes, Mapping[str, object]], bool],
        interface_name: str = "cascade0",
        mtu: int = 1180,
        pad_block: int = 256,
        user_ips: Optional[Mapping[str, str]] = None,
        logger=None,
        command_runner: Optional[Callable[[list], None]] = None,
        packet_writer: Optional[Callable[[bytes], int]] = None,
    ):
        self.name = str(name)
        self.network = ipaddress.ip_network(str(prefix), strict=False)
        self.user_ips = build_user_ip_map(members, str(self.network), user_ips)
        if self.name not in self.user_ips:
            raise CascadeDataPlaneError(f"no cascade data address for {self.name}")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(interface_name)):
            raise CascadeDataPlaneError("invalid Linux interface name")
        self.interface_name = str(interface_name)
        self.local_ip = self.user_ips[self.name]
        self.peer_by_ip = {address: peer for peer, address in self.user_ips.items()}
        self.mtu = max(576, min(9000, int(mtu)))
        self.pad_block = max(0, min(4096, int(pad_block)))
        self.send_packet = send_packet
        self.logger = logger
        self.command_runner = command_runner or self._run_command
        self.packet_writer = packet_writer
        self._fd: Optional[int] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._write_lock = threading.Lock()
        self.stats = {
            "outbound_packets": 0,
            "inbound_packets": 0,
            "outbound_drops": 0,
            "inbound_drops": 0,
        }

    @property
    def running(self) -> bool:
        return self._running

    @staticmethod
    def _run_command(argv: list) -> None:
        subprocess.run(argv, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def _log(self, level: str, message: str) -> None:
        if self.logger is not None:
            getattr(self.logger, level, self.logger.info)(message)

    def _open_linux_tun(self) -> int:
        if os.name != "posix":
            raise RuntimeError("cascade TUN data plane is supported only on Linux")
        import fcntl

        fd = os.open("/dev/net/tun", os.O_RDWR)
        request = struct.pack("16sH", self.interface_name.encode("ascii"), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, request)
        return fd

    def start(self) -> None:
        if self._running:
            return
        fd = self._open_linux_tun()
        try:
            self.command_runner([
                "ip", "addr", "replace", f"{self.local_ip}/32",
                "dev", self.interface_name,
            ])
            self.command_runner([
                "ip", "link", "set", "dev", self.interface_name,
                "mtu", str(self.mtu), "up",
            ])
            self.command_runner([
                "ip", "route", "replace", str(self.network),
                "dev", self.interface_name, "src", self.local_ip,
            ])
        except Exception:
            os.close(fd)
            raise
        self._fd = fd
        self._running = True
        self._thread = threading.Thread(
            target=self._read_loop,
            daemon=True,
            name=f"cascade-tun-{self.name}",
        )
        self._thread.start()
        self._log(
            "info",
            f"[CASCADE/DATA] TUN ready dev={self.interface_name} "
            f"local={self.local_ip} prefix={self.network} mtu={self.mtu} "
            f"pad_block={self.pad_block}",
        )

    def stop(self) -> None:
        self._running = False
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        self._thread = None

    def _read_loop(self) -> None:
        while self._running:
            fd = self._fd
            if fd is None:
                return
            try:
                readable, _writable, _exceptional = select.select([fd], [], [], 0.5)
                if not readable:
                    continue
                packet = os.read(fd, self.mtu + 256)
                if packet:
                    self.process_outbound(packet)
            except (OSError, ValueError):
                if self._running:
                    self._log("exception", "[CASCADE/DATA] TUN read failed")
                return
            except Exception:
                self.stats["outbound_drops"] += 1
                self._log("exception", "[CASCADE/DATA] outbound packet failed")

    def process_outbound(self, packet: bytes) -> bool:
        try:
            info, normalized = parse_ipv4_packet(packet)
            if info.source != self.local_ip:
                raise CascadeDataPlaneError(
                    f"outbound source {info.source} is not local {self.local_ip}"
                )
            remote_peer = self.peer_by_ip.get(info.destination)
            if not remote_peer or remote_peer == self.name:
                raise CascadeDataPlaneError(
                    f"outbound destination {info.destination} is not a remote member"
                )
            frame = encode_data_frame(normalized, self.pad_block)
            sent = bool(self.send_packet(
                remote_peer,
                frame,
                {"kind": "ip_data_v1", "ip_version": 4},
            ))
            if not sent:
                raise CascadeDataPlaneError("cascade rejected outbound packet")
            self.stats["outbound_packets"] += 1
            return True
        except Exception as exc:
            self.stats["outbound_drops"] += 1
            self._log("warning", f"[CASCADE/DATA] outbound drop: {exc}")
            return False

    def inject_from_cascade(
        self,
        remote_peer: str,
        frame: bytes,
        metadata: Mapping[str, object],
    ) -> bool:
        try:
            if str(metadata.get("kind", "")) != "ip_data_v1":
                raise CascadeDataPlaneError("unexpected cascade data kind")
            if remote_peer not in self.user_ips or remote_peer == self.name:
                raise CascadeDataPlaneError("invalid remote cascade data peer")
            packet = decode_data_frame(frame)
            info, normalized = parse_ipv4_packet(packet)
            expected_source = self.user_ips[remote_peer]
            if info.source != expected_source or info.destination != self.local_ip:
                raise CascadeDataPlaneError(
                    f"inner address mismatch {info.source}->{info.destination}; "
                    f"expected {expected_source}->{self.local_ip}"
                )
            with self._write_lock:
                if self.packet_writer is not None:
                    written = int(self.packet_writer(normalized))
                elif self._fd is not None:
                    written = int(os.write(self._fd, normalized))
                else:
                    raise CascadeDataPlaneError("TUN interface is not running")
            if written != len(normalized):
                raise CascadeDataPlaneError("short TUN write")
            self.stats["inbound_packets"] += 1
            return True
        except Exception as exc:
            self.stats["inbound_drops"] += 1
            self._log("warning", f"[CASCADE/DATA] inbound drop: {exc}")
            return False
