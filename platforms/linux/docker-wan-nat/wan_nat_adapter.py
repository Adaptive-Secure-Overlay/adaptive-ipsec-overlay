# -*- coding: utf-8 -*-
"""Docker / Dual-NAT wrapper around the Python IPsec control-plane NodeDaemon.

Adds two WAN/Docker deployment capabilities without modifying MCC cryptography,
Ed25519 Trust Registry verification, or Universal Cascade state transitions:
1. Authenticated NAT endpoint roaming: updates a peer's active UDP address only
   after AES-GCM link authentication succeeds (or after MGMT_AUTH completes),
   while using a temporary per-reply override for initial MGMT_INIT responses
   so unauthenticated spoofed packets cannot overwrite a live session endpoint.
2. Container-local raw IKE injection (--ike-local-ip): injects overlay-delivered
   IKE datagrams to the container's bridge IP while preserving the node's public
   underlay IP inside signed overlay metadata.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

CORE_DIR = Path(__file__).resolve().parents[3] / "core"
if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

import config  # noqa: E402
from ike_proxy import IkeProxy, SO_MARK  # noqa: E402
from node_daemon import NodeDaemon, T_LINK_FRAG  # noqa: E402
from protocol import (  # noqa: E402
    T_CASCADE_ABORT,
    T_CASCADE_ACCEPT,
    T_CASCADE_BACK,
    T_CASCADE_BUILD,
    T_CASCADE_CLOSE,
    T_CASCADE_DATA,
    T_CASCADE_PROBE,
    T_CASCADE_REJECT,
    T_ERROR,
    T_I1,
    T_I2,
    T_LOCAL_CONNECT,
    T_LOCAL_MCC_CONTROL,
    T_MCC_ACCEPT,
    T_MCC_ACK,
    T_MCC_OFFER,
    T_MCC_START,
    T_MCC_X2,
    T_MGMT_AUTH,
    T_MGMT_AUTH_RESP,
    T_MGMT_INIT,
    T_MGMT_INIT_RESP,
    T_OKX2,
    T_PRIV_BACK,
    T_PRIV_BKEY_REQ,
    T_PRIV_BKEY_RESP,
    T_PRIV_DELIVER,
    T_PRIV_FWD,
    T_PRIV_INLINE_START,
    T_PRIV_INLINE_X2,
    T_PRIV_X1B_SEAL,
    T_PROXY_BLOB,
)

SECURE_TYPES = (
    T_I1, T_I2, T_OKX2, T_PROXY_BLOB,
    T_PRIV_FWD, T_PRIV_DELIVER, T_PRIV_BACK,
    T_PRIV_BKEY_REQ, T_PRIV_BKEY_RESP, T_PRIV_X1B_SEAL,
    T_PRIV_INLINE_START, T_PRIV_INLINE_X2,
    T_MCC_START, T_MCC_X2, T_MCC_OFFER, T_MCC_ACCEPT, T_MCC_ACK,
    T_CASCADE_BUILD, T_CASCADE_REJECT, T_CASCADE_ABORT,
    T_CASCADE_PROBE, T_CASCADE_ACCEPT,
    T_CASCADE_DATA, T_CASCADE_BACK, T_CASCADE_CLOSE,
)


def map_ike_source_ip(
    ike_src_ip: str,
    ike_local_ip: str,
    underlay_ip: str,
) -> str:
    """Translate container-local source IP back to the node's underlay identity."""
    local = ike_local_ip.strip()
    if local and ike_src_ip == local:
        return underlay_ip
    return ike_src_ip


def resolve_injection_target_ip(ike_local_ip: str, underlay_ip: str) -> str:
    """Select the destination IPv4 address for raw charon injection."""
    local = ike_local_ip.strip()
    return local or underlay_ip


class WanNatIkeProxy(IkeProxy):
    """IkeProxy subclass that injects raw IPv4/UDP IKE datagrams to --ike-local-ip."""

    def __init__(self, daemon: "WanNatNodeDaemon", ike_local_ip: str = ""):
        super().__init__(daemon)
        self.ike_local_ip = ike_local_ip.strip()

    def _raw_inject_ipv4_udp(
        self,
        payload: bytes,
        remote_ip: str,
        remote_port: int,
        local_port: int,
    ) -> None:
        local_ip = resolve_injection_target_ip(
            self.ike_local_ip,
            config.USERS[self.daemon.name]["ip"],
        )
        src_b = socket.inet_aton(remote_ip)
        dst_b = socket.inet_aton(local_ip)

        udp_len = 8 + len(payload)
        ip_len = 20 + udp_len

        ip_header0 = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_len,
            os.getpid() & 0xFFFF,
            0,
            64,
            socket.IPPROTO_UDP,
            0,
            src_b,
            dst_b,
        )
        ip_sum = self._ip_checksum(ip_header0)
        ip_header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_len,
            os.getpid() & 0xFFFF,
            0,
            64,
            socket.IPPROTO_UDP,
            ip_sum,
            src_b,
            dst_b,
        )

        udp_header = struct.pack("!HHHH", int(remote_port), int(local_port), udp_len, 0)
        packet = ip_header + udp_header + payload

        rs = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        try:
            try:
                rs.setsockopt(socket.SOL_SOCKET, SO_MARK, int(config.IKE_SOCKET_MARK))
            except OSError as exc:
                self.logger.warning(
                    f"[IKE-PROXY] raw socket cannot set SO_MARK={hex(config.IKE_SOCKET_MARK)}: {exc}"
                )
            try:
                rs.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            except OSError:
                pass
            rs.sendto(packet, (local_ip, int(local_port)))
            self.logger.info(
                f"[IKE-PROXY] RAW-INJECT len={len(payload)} "
                f"as {remote_ip}:{remote_port} -> local {local_ip}:{local_port}"
            )
        finally:
            try:
                rs.close()
            except OSError:
                pass


class WanNatNodeDaemon(NodeDaemon):
    """NodeDaemon subclass with authenticated NAT roaming and Docker IP mapping."""

    def __init__(self, name: str, ike_local_ip: str = ""):
        self._nat_addrs: Dict[str, Tuple[str, int]] = {}
        self._pending_nat_addrs: Dict[str, Tuple[str, Tuple[str, int]]] = {}
        self._reply_override_addr: Optional[Tuple[str, Tuple[str, int]]] = None
        self._current_rx_src: Optional[Tuple[str, int]] = None
        self._ike_local_ip = ike_local_ip.strip()
        super().__init__(name)
        self.logger.info(
            f"[WAN-NAT] initialized node={self.name} "
            f"python={sys.version.split()[0]} ike_local_ip={self._ike_local_ip or '-'}"
        )

    def start_ike_proxy(self):
        if self.ike_proxy is None:
            self.ike_proxy = WanNatIkeProxy(self, ike_local_ip=self._ike_local_ip)
            self.ike_proxy.start()

    def send_ike_datagram(
        self,
        dst_user,
        ike_src_ip,
        ike_src_port,
        ike_dst_ip,
        ike_dst_port,
        payload,
        udp_port,
    ):
        mapped_src_ip = map_ike_source_ip(
            ike_src_ip,
            self._ike_local_ip,
            config.USERS[self.name]["ip"],
        )
        return super().send_ike_datagram(
            dst_user,
            mapped_src_ip,
            ike_src_port,
            ike_dst_ip,
            ike_dst_port,
            payload,
            udp_port,
        )

    def peer_addr(self, peer: str) -> Tuple[str, int]:
        override = self._reply_override_addr
        if override is not None and override[0] == peer:
            return override[1]
        with self.lock:
            roamed = self._nat_addrs.get(peer)
        if roamed is not None:
            return roamed
        return super().peer_addr(peer)

    def peer_from_src(self, src: Tuple[str, int]) -> Optional[str]:
        with self.lock:
            for user, addr in self._nat_addrs.items():
                if addr == src:
                    return user
        return super().peer_from_src(src)

    def _remember_nat_addr(self, peer: str, src: Tuple[str, int], reason: str) -> None:
        if not peer or peer == self.name or peer not in config.USERS:
            return
        with self.lock:
            prev = self._nat_addrs.get(peer)
            if prev != src:
                self._nat_addrs[peer] = src
                static_addr = super().peer_addr(peer)
                if src != static_addr:
                    self.logger.info(
                        f"[NAT-ROAM] peer={peer} addr={src[0]}:{src[1]} "
                        f"(static={static_addr[0]}:{static_addr[1]}) reason={reason}"
                    )

    def link_decrypt(self, msg: dict) -> bytes:
        plain = super().link_decrypt(msg)
        # Only update the peer's live NAT binding after AES-GCM verification succeeds.
        src = self._current_rx_src
        peer = msg.get("from", "")
        if src is not None and peer in config.USERS:
            self._remember_nat_addr(peer, src, reason=f"aead:{msg.get('t')}")
        return plain

    def on_mgmt_init(self, p: dict, peer: Optional[str]):
        if not peer:
            return
        src = self._current_rx_src
        sid = str(p.get("sid", ""))
        if src is not None and sid:
            with self.lock:
                self._pending_nat_addrs[sid] = (peer, src)
        prev_override = self._reply_override_addr
        if src is not None:
            self._reply_override_addr = (peer, src)
        try:
            super().on_mgmt_init(p, peer)
        finally:
            self._reply_override_addr = prev_override

    def on_mgmt_auth(self, p: dict, peer: Optional[str]):
        if not peer:
            return
        sid = str(p.get("sid", ""))
        src = self._current_rx_src
        prev_override = self._reply_override_addr
        if src is not None:
            self._reply_override_addr = (peer, src)
        try:
            super().on_mgmt_auth(p, peer)
        finally:
            self._reply_override_addr = prev_override

        with self.lock:
            sess = self.sessions.get(peer)
            pending = self._pending_nat_addrs.pop(sid, None)
        if sess is not None and sess.sid == sid:
            confirmed_src = src or (pending[1] if pending and pending[0] == peer else None)
            if confirmed_src is not None:
                self._remember_nat_addr(peer, confirmed_src, reason="mgmt_auth")

    def handle_packet(self, data: bytes, src: Tuple[str, int]):
        peer = self.peer_from_src(src)
        p = self.safe_load(data)
        if not p or not isinstance(p, dict):
            return

        t = p.get("t")
        if peer is None:
            cand = p.get("from")
            if isinstance(cand, str) and cand in config.USERS and cand != self.name:
                peer = cand

        if t == T_LINK_FRAG:
            full = self._handle_link_frag(p, peer)
            if full:
                self.handle_packet(full, src)
            return

        if t == T_LOCAL_CONNECT:
            self.on_local_connect(p, src)
            return
        if t == T_LOCAL_MCC_CONTROL:
            self.on_local_mcc_control(p, src)
            return

        prev_src = self._current_rx_src
        self._current_rx_src = src
        try:
            if t == T_MGMT_INIT:
                self.on_mgmt_init(p, peer)
                return

            if t == T_MGMT_AUTH:
                self.on_mgmt_auth(p, peer)
                return

            if t == T_MGMT_INIT_RESP:
                sid = p.get("sid")
                if sid:
                    with self.lock:
                        ev = self.hs_init_ev.get(sid)
                        if ev:
                            self.hs_initresp[sid] = p
                    if ev:
                        if peer:
                            self._remember_nat_addr(peer, src, reason="mgmt_init_resp")
                        ev.set()
                return

            if t == T_MGMT_AUTH_RESP:
                sid = p.get("sid")
                if sid:
                    with self.lock:
                        ev = self.hs_auth_ev.get(sid)
                        if ev:
                            self.hs_authresp[sid] = p
                    if ev:
                        if peer:
                            self._remember_nat_addr(peer, src, reason="mgmt_auth_resp")
                        ev.set()
                return

            if t == T_ERROR:
                self.on_error(p, peer)
                return

            if t in SECURE_TYPES:
                if not peer:
                    self.logger.warning(f"[DROP] secure t={t} from unknown src={src}")
                    return
                self.on_secure_msg(p, peer)
                return
        finally:
            self._current_rx_src = prev_src

        self.logger.info(f"[DROP] unknown t={t} from={peer}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Docker / Dual-NAT wrapper for Python IPsec NodeDaemon")
    ap.add_argument("--name", required=True, choices=list(config.USERS.keys()))
    ap.add_argument("--ike-proxy", action="store_true")
    ap.add_argument("--ike-default-dst", choices=list(config.USERS.keys()), default="")
    ap.add_argument(
        "--ike-local-ip",
        default="",
        help="Container bridge IPv4 address for raw charon injection (RFC 5737 e.g. 198.51.100.10)",
    )
    args = ap.parse_args()

    if args.ike_default_dst:
        os.environ["IKE_PROXY_DEFAULT_DST_USER"] = args.ike_default_dst

    daemon = WanNatNodeDaemon(args.name, ike_local_ip=args.ike_local_ip)
    if args.ike_proxy:
        daemon.start_ike_proxy()
    try:
        daemon.serve_forever()
    except KeyboardInterrupt:
        daemon.stop()


if __name__ == "__main__":
    main()
