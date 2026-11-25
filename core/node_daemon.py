# -*- coding: utf-8 -*-
"""
node_daemon.py (stable build)

Current route-selection mode:
- A picks X1 randomly from all known participants except A.
- X1 picks X2 randomly from all known participants except X1.
- Repeated logical roles are valid, e.g. A->B->A->B or A->X->B->B.
- PROXY hop ensures session to next hop on-demand (ensure_session) instead of hard-failing.

Requires: config.py, crypto_util.py, logging_util.py, protocol.py
"""

import argparse
import base64
import hashlib
import hmac
import os
import random
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, List

from cryptography.hazmat.primitives.asymmetric import x25519

from config import (
    USERS, ACTIVE_USERS, UDP_TIMEOUT_S, RETRIES, I3_LEN, PRECONNECT_ENABLED,
    IKE_PROXY_ENABLED, IKE_ROUTE_TIMEOUT_S, IKE_ROUTE_CACHE_TTL_S,
    IKE_INLINE_ROUTE_TIMEOUT_S, IKE_ROUTE_COOLDOWN_S,
    IKE_PRIVACY_OVERLAY, IKE_PRIVACY_INLINE,
    IKE_MCC_ENABLED, IKE_MCC_FANOUT, IKE_MCC_X1_FANOUT, IKE_MCC_X2_FANOUT,
    IKE_MCC_IKE_FANOUT, IKE_MCC_ROUTE_TIMEOUT_S, IKE_MCC_ACCEPT_WINDOW_S,
    IKE_MCC_WAIT_ALL_COPIES, IKE_MCC_LINK_RETRIES, IKE_MCC_LINK_RETRY_DELAY_S,
    IKE_MCC_LINK_ACK_TIMEOUT_S, IKE_MCC_LATE_RETRIES,
    IKE_MCC_LATE_RETRY_MAX_INFLIGHT, IKE_MCC_LATE_RETRY_BACKOFF,
    IKE_MCC_START_BRANCH_CHUNK,
    IKE_MCC_ACCEPT_MODE, IKE_MCC_ADAPTIVE_ACCEPT, IKE_MCC_ACCEPT_MIN_COPIES,
    IKE_MCC_ACCEPT_QUIET_S, IKE_MCC_ACCEPT_MAX_CANDIDATES,
    IKE_MCC_PENDING_SUPPRESS_BASE_S, IKE_MCC_PENDING_SUPPRESS_PER_COPY_S,
    IKE_MCC_PENDING_SUPPRESS_MAX_S, IKE_MCC_PENDING_SUPPRESS_MARGIN_S,
    IKE_MCC_ASYNC_FANOUT,
    IKE_CASCADE_ENABLED, IKE_CASCADE_HOPS, IKE_CASCADE_MAX_HOPS,
    IKE_CASCADE_ROUTE_TTL_S, IKE_CASCADE_PRIVATE_KEY_HEX,
    IKE_CASCADE_PUBLIC_KEYS, IKE_CASCADE_TRUST_STATUS, IKE_CASCADE_FIRST_HOP,
    IKE_CASCADE_DEBUG_FORCE_NEXT,
    IKE_CASCADE_DATA_ENABLED, IKE_CASCADE_DATA_INTERFACE,
    IKE_CASCADE_DATA_PREFIX, IKE_CASCADE_DATA_MTU,
    IKE_CASCADE_DATA_PAD_BLOCK, IKE_CASCADE_DATA_USER_IPS,
    MCC_CONTROL_ENABLED, MCC_CONTROL_SHARED_SECRET, MCC_CONTROL_ALLOWED_IPS,
    MCC_CONTROL_DELIVERY_HOST, MCC_CONTROL_DELIVERY_PORT,
    MCC_CONTROL_DELIVERY_TIMEOUT_S, MCC_CONTROL_REQUEST_TTL_S,
)
from logging_util import setup_logger
from crypto_util import (
    aesgcm_encrypt, aesgcm_decrypt,
    hkdf_sha256,
    xpub_bytes, xpub_from_bytes,
)
from protocol import (
    jdump, jload, err,
    T_MGMT_INIT, T_MGMT_INIT_RESP, T_MGMT_AUTH, T_MGMT_AUTH_RESP,
    T_I1, T_I2, T_OKX2,
    T_PROXY_BLOB, T_PRIV_FWD, T_PRIV_DELIVER, T_PRIV_BACK,
    T_PRIV_BKEY_REQ, T_PRIV_BKEY_RESP, T_PRIV_X1B_SEAL,
    T_PRIV_INLINE_START, T_PRIV_INLINE_X2,
    T_MCC_START, T_MCC_X2, T_MCC_OFFER, T_MCC_ACCEPT, T_MCC_ACK,
    T_CASCADE_BUILD, T_CASCADE_REJECT, T_CASCADE_ABORT,
    T_CASCADE_PROBE, T_CASCADE_ACCEPT,
    T_CASCADE_DATA, T_CASCADE_BACK, T_CASCADE_CLOSE,
    T_LOCAL_CONNECT, T_LOCAL_MCC_CONTROL,
    T_ERROR,
)
from universal_cascade import (
    CASCADE_MESSAGE_TYPES,
    CascadeIdentity,
    CascadeProtocolError,
    DeliverAction as CascadeDeliverAction,
    RouteReadyAction as CascadeRouteReadyAction,
    SendAction as CascadeSendAction,
    UniversalCascade,
)
from cascade_data_plane import CascadeTunDataPlane

T_LINK_FRAG = "LINK_FRAG"
LINK_FRAG_MAX_WIRE = max(400, int(os.environ.get("OVERLAY_LINK_FRAG_MAX_WIRE", "1200")))
LINK_FRAG_CHUNK_BYTES = max(256, int(os.environ.get("OVERLAY_LINK_FRAG_CHUNK_BYTES", "700")))
LINK_FRAG_TTL_S = max(2.0, float(os.environ.get("OVERLAY_LINK_FRAG_TTL_S", "15")))
MCC_CONTROL_RESPONSE_MAGIC = b"MCCCTRL1\x00"


def build_authenticated_cascade_identity(name: str) -> CascadeIdentity:
    """Create an identity only from the authenticated, versioned registry."""

    if not IKE_CASCADE_TRUST_STATUS.get("authenticated"):
        raise RuntimeError("cascade trust registry is not authenticated")
    authenticated_nodes = set(IKE_CASCADE_TRUST_STATUS.get("nodes", ()))
    expected_nodes = set(ACTIVE_USERS)
    if authenticated_nodes != expected_nodes:
        raise RuntimeError("cascade trust registry membership is not exact")
    if int(IKE_CASCADE_TRUST_STATUS.get("version", 0)) < 1:
        raise RuntimeError("cascade trust registry has no accepted version")
    return CascadeIdentity.from_hex(
        name,
        IKE_CASCADE_PRIVATE_KEY_HEX,
        IKE_CASCADE_PUBLIC_KEYS,
    )

try:
    from ike_proxy import IkeProxy
except Exception:  # pragma: no cover - daemon can run demo mode without Linux IKE adapter
    IkeProxy = None

# =========================
# Structures
# =========================

@dataclass
class PendingHS:
    priv: x25519.X25519PrivateKey
    nr: bytes
    ni: bytes
    i_pub: bytes
    label: str

@dataclass
class MgmtSession:
    peer: str
    sid: str
    key: bytes

@dataclass
class ConnState:
    conn_id: str
    src: str
    dst: str
    x1: str
    x2: str
    ike_init_len: int
    ike_auth_len: int
    retries_left: int
    okx2_event: threading.Event
    done_event: threading.Event
    okx2_payload: Optional[bytes] = None
    last_error: Optional[dict] = None


@dataclass
class OverlayRoute:
    conn_id: str
    src: str
    dst: str
    x1: str
    x2: str
    created_at: float
    privacy: bool = False
    x2_pub: str = ""
    ab_pub: str = ""
    inline: bool = False
    mcc_session_id: str = ""
    mcc_branch_id: str = ""
    mcc_fanout: int = 0


# =========================
# Daemon
# =========================

class NodeDaemon:
    def __init__(self, name: str):
        self.name = name
        self.logger = setup_logger(name)

        if name not in USERS:
            raise RuntimeError(f"Unknown user {name} in config USERS")

        port = USERS[name]["port"]

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # REUSEADDR helps after crashes; does not allow two active binds reliably on same IP:port (good).
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.bind_host = os.environ.get("OVERLAY_BIND_HOST", "0.0.0.0").strip() or "0.0.0.0"
        self.sock.bind((self.bind_host, port))
        self.sock.settimeout(0.2)

        self.lock = threading.Lock()
        self.running = True

        # sessions / pending responder state
        self.sessions: Dict[str, MgmtSession] = {}
        self.pending: Dict[str, PendingHS] = {}

        # ---- Mailboxes (only receiver thread reads socket) ----
        self.hs_initresp: Dict[str, dict] = {}
        self.hs_authresp: Dict[str, dict] = {}
        self.hs_init_ev: Dict[str, threading.Event] = {}
        self.hs_auth_ev: Dict[str, threading.Event] = {}

        # OKX2 mailbox by conn_id
        self.okx2_ev: Dict[str, threading.Event] = {}
        self.okx2_data: Dict[str, bytes] = {}
        self.okx2_x2name: Dict[str, str] = {}

        # active connections (initiator only)
        self.conns: Dict[str, ConnState] = {}
        self.ensure_inflight: Dict[str, threading.Event] = {}

        # Real-IKE overlay route cache. Key format: "SRC>DST" where SRC/DST are USERS keys.
        self.ike_routes: Dict[str, OverlayRoute] = {}
        self.ike_route_lock = threading.Lock()
        self.ike_proxy: Optional[object] = None
        self.route_cooldowns: Dict[str, float] = {}
        self.route_failure_counts: Dict[str, int] = {}

        # Experimental privacy/on-demand state. These maps deliberately keep only
        # local hop knowledge: X1 knows A/X2, X2 knows X1/B, B knows X2/A.
        self.priv_x1_state: Dict[str, dict] = {}
        self.priv_x2_state: Dict[str, dict] = {}
        self.priv_b_state: Dict[str, dict] = {}
        self.priv_ab_state: Dict[str, dict] = {}
        self.priv_x2_pub: Dict[str, str] = {}

        # MCC cascade selection state. A waits for MCC_ACCEPT by mcc_session_id;
        # B accepts only one equivalent start copy for that mcc_session_id.
        self.mcc_accept_ev: Dict[str, threading.Event] = {}
        self.mcc_accept_data: Dict[str, dict] = {}
        self.mcc_b_selected: Dict[str, str] = {}
        self.mcc_b_delivered: Dict[str, str] = {}
        self.mcc_b_pending: Dict[str, List[dict]] = {}
        self.mcc_b_reserve: Dict[str, List[dict]] = {}
        self.mcc_b_timers: Dict[str, threading.Timer] = {}
        self.mcc_b_quiet_timers: Dict[str, threading.Timer] = {}
        self.mcc_ike_pending: Dict[str, float] = {}
        self.mcc_start_seen: Dict[str, float] = {}
        self.mcc_x2_seen: Dict[str, float] = {}
        self.priv_control_seen: Dict[str, float] = {}
        self.mcc_ack_ev: Dict[str, threading.Event] = {}
        self.mcc_ack_data: Dict[str, dict] = {}
        self.mcc_control_clients: Dict[str, dict] = {}
        self.mcc_control_completed: Dict[str, dict] = {}
        self.mcc_late_retry_slots = threading.BoundedSemaphore(
            max(1, int(IKE_MCC_LATE_RETRY_MAX_INFLIGHT))
        )
        self.link_frag_buf: Dict[str, dict] = {}

        # The universal cascade is an independent opt-in path. It refuses to
        # start without node-specific X25519 material; legacy MCC never falls
        # back to repository-wide passwords for endpoint privacy.
        self.cascade: Optional[UniversalCascade] = None
        self.cascade_data_plane: Optional[CascadeTunDataPlane] = None
        if IKE_CASCADE_ENABLED:
            if IKE_MCC_ENABLED or IKE_PRIVACY_OVERLAY:
                raise RuntimeError(
                    "IKE_CASCADE_ENABLED is mutually exclusive with "
                    "IKE_MCC_ENABLED and IKE_PRIVACY_OVERLAY"
                )
            if not IKE_CASCADE_PRIVATE_KEY_HEX:
                raise RuntimeError(
                    "IKE_CASCADE_ENABLED requires IKE_CASCADE_PRIVATE_KEY_HEX"
                )
            missing_keys = [
                peer for peer in ACTIVE_USERS
                if peer not in IKE_CASCADE_PUBLIC_KEYS
            ]
            if missing_keys:
                raise RuntimeError(
                    "IKE_CASCADE_PUBLIC_KEYS_JSON has no keys for active users: "
                    + ", ".join(missing_keys)
                )
            identity = build_authenticated_cascade_identity(self.name)

            def cascade_chooser(_node, purpose, candidates):
                if IKE_CASCADE_DEBUG_FORCE_NEXT:
                    if IKE_CASCADE_DEBUG_FORCE_NEXT not in candidates:
                        raise CascadeProtocolError(
                            f"forced next hop {IKE_CASCADE_DEBUG_FORCE_NEXT} "
                            f"is invalid for {purpose}"
                        )
                    return IKE_CASCADE_DEBUG_FORCE_NEXT
                healthy = self._healthy_route_candidates(
                    list(candidates),
                    f"cascade-{purpose}",
                )
                return random.choice(healthy)

            self.cascade = UniversalCascade(
                identity=identity,
                members=ACTIVE_USERS,
                max_hops=IKE_CASCADE_MAX_HOPS,
                route_ttl_s=IKE_CASCADE_ROUTE_TTL_S,
                chooser=cascade_chooser,
            )
            self.logger.info(
                f"[CASCADE] enabled node={self.name} hops={IKE_CASCADE_HOPS} "
                f"max_hops={IKE_CASCADE_MAX_HOPS} ttl={IKE_CASCADE_ROUTE_TTL_S:.1f}s "
                f"members={len(ACTIVE_USERS)}"
            )
        if IKE_CASCADE_DATA_ENABLED:
            if self.cascade is None:
                raise RuntimeError(
                    "IKE_CASCADE_DATA_ENABLED requires IKE_CASCADE_ENABLED"
                )
            self.cascade_data_plane = CascadeTunDataPlane(
                name=self.name,
                members=ACTIVE_USERS,
                prefix=IKE_CASCADE_DATA_PREFIX,
                send_packet=self._send_ip_via_cascade,
                interface_name=IKE_CASCADE_DATA_INTERFACE,
                mtu=IKE_CASCADE_DATA_MTU,
                pad_block=IKE_CASCADE_DATA_PAD_BLOCK,
                user_ips=IKE_CASCADE_DATA_USER_IPS,
                logger=self.logger,
            )

        self.preconnect_thread: Optional[threading.Thread] = None

    # ---------- address book ----------
    def peer_addr(self, peer: str) -> Tuple[str, int]:
        rec = USERS[peer]
        return rec.get("overlay_ip", rec["ip"]), rec["port"]

    def _send_peer_raw(self, peer: str, payload: bytes):
        ip, port = self.peer_addr(peer)
        self.sock.sendto(payload, (ip, port))

    def send_peer(self, peer: str, payload: bytes):
        if peer == self.name:
            self.logger.error(f"[BUG] attempt to send to self peer={peer} DROP")
            return
        if len(payload) <= LINK_FRAG_MAX_WIRE:
            self._send_peer_raw(peer, payload)
            return
        frag_id = secrets.token_hex(8)
        chunks = [payload[i:i + LINK_FRAG_CHUNK_BYTES] for i in range(0, len(payload), LINK_FRAG_CHUNK_BYTES)]
        total = len(chunks)
        self.logger.debug(
            f"[LINK/FRAG] send peer={peer} bytes={len(payload)} fragments={total} "
            f"chunk={LINK_FRAG_CHUNK_BYTES} frag={frag_id}"
        )
        for seq, chunk in enumerate(chunks):
            frag = {
                "t": T_LINK_FRAG,
                "from": self.name,
                "to": peer,
                "frag_id": frag_id,
                "seq": seq,
                "total": total,
                "data": base64.b64encode(chunk).decode("ascii"),
            }
            self._send_peer_raw(peer, jdump(frag))

    def _handle_link_frag(self, p: dict, peer: str) -> Optional[bytes]:
        if not peer or p.get("from") != peer or p.get("to") != self.name:
            self.logger.warning(f"[LINK/FRAG] drop invalid endpoint peer={peer} from={p.get('from')} to={p.get('to')}")
            return None
        try:
            frag_id = str(p.get("frag_id", ""))
            seq = int(p.get("seq", -1))
            total = int(p.get("total", 0))
            data = base64.b64decode(str(p.get("data", "")).encode("ascii"), validate=True)
        except Exception as e:
            self.logger.warning(f"[LINK/FRAG] bad fragment from={peer}: {e}")
            return None
        if not frag_id or total <= 0 or seq < 0 or seq >= total or total > 256:
            self.logger.warning(f"[LINK/FRAG] invalid fragment header from={peer} frag={frag_id} seq={seq}/{total}")
            return None
        now = time.time()
        key = f"{peer}:{frag_id}"
        with self.lock:
            for old_key, entry in list(self.link_frag_buf.items()):
                if now - float(entry.get("created_at", now)) > LINK_FRAG_TTL_S:
                    self.link_frag_buf.pop(old_key, None)
            entry = self.link_frag_buf.setdefault(key, {"created_at": now, "total": total, "parts": {}})
            if int(entry.get("total", total)) != total:
                self.link_frag_buf.pop(key, None)
                self.logger.warning(f"[LINK/FRAG] total mismatch from={peer} frag={frag_id}")
                return None
            entry["parts"][seq] = data
            if len(entry["parts"]) < total:
                return None
            parts = entry["parts"]
            self.link_frag_buf.pop(key, None)
        try:
            assembled = b"".join(parts[i] for i in range(total))
        except KeyError:
            return None
        self.logger.debug(f"[LINK/FRAG] reassembled from={peer} bytes={len(assembled)} fragments={total} frag={frag_id}")
        return assembled

    def peer_from_src(self, src: Tuple[str, int]) -> Optional[str]:
        sip, sport = src
        for u, rec in USERS.items():
            if rec.get("overlay_ip", rec["ip"]) == sip and rec["port"] == sport:
                return u
        return None

    def user_by_ip(self, ip: str) -> Optional[str]:
        for u, rec in USERS.items():
            if rec.get("ip") == ip:
                return u
        return None

    # ---------- JSON ----------
    def safe_load(self, data: bytes) -> Optional[dict]:
        try:
            return jload(data)
        except Exception:
            self.logger.warning("Malformed packet (non-json)")
            return None

    # ---------- mgmt KDF ----------
    def mgmt_kdf(self, shared: bytes, ni: bytes, nr: bytes, label: str) -> bytes:
        salt = ni + nr
        info = b"mgmt|ikev2-like|" + label.encode("utf-8")
        return hkdf_sha256(shared, salt=salt, info=info, length=32)

    # ---------- recv ----------
    def recv_one(self) -> Optional[Tuple[bytes, Tuple[str, int]]]:
        try:
            data, src = self.sock.recvfrom(65535)
            return data, src
        except socket.timeout:
            return None
        except (ConnectionResetError, OSError) as exc:
            # Windows UDP sockets can surface ICMP port-unreachable/reset as
            # WinError 10054 on recvfrom().  The overlay must keep listening:
            # a transient unreachable peer should not kill the whole daemon.
            self.logger.warning(f"[UDP] recv ignored {type(exc).__name__}: {exc}")
            return None

    # =========================
    # Link crypto
    # =========================

    def link_send(self, peer: str, mtype: str, payload: bytes, meta: dict = None):
        with self.lock:
            sess = self.sessions.get(peer)
        if not sess:
            raise RuntimeError(f"No session to {peer}")

        aad = f"{mtype}:{self.name}->{peer}:{sess.sid}".encode()
        nonce, ct = aesgcm_encrypt(sess.key, payload, aad=aad)

        msg = {"t": mtype, "sid": sess.sid, "from": self.name, "to": peer,
               "nonce": nonce.hex(), "ct": ct.hex(), "meta": meta or {}}
        self.send_peer(peer, jdump(msg))

    def _mcc_ack_key(self, peer: str, ack_type: str, delivery_id: str) -> str:
        return f"{peer}:{ack_type}:{delivery_id}"

    def _mcc_delivery_id(self, peer: str, mtype: str, payload: bytes, meta: dict) -> str:
        given = str(meta.get("delivery_id", "") or "")
        if given:
            return given
        mcc_session_id = str(meta.get("mcc_session_id", "") or "")
        conn_id = str(meta.get("conn_id", "") or "")
        branch_id = str(meta.get("branch_id", "") or "")
        digest = hashlib.sha256(payload).hexdigest()[:16]
        return f"{self.name}->{peer}:{mtype}:{mcc_session_id}:{conn_id}:{branch_id}:{digest}"

    def _mcc_ack_enabled(self, mtype: str) -> bool:
        return mtype in (
            T_MCC_START, T_MCC_X2, T_MCC_OFFER, T_MCC_ACCEPT,
            T_PRIV_BKEY_REQ, T_PRIV_BKEY_RESP, T_PRIV_X1B_SEAL,
            T_CASCADE_BUILD, T_CASCADE_REJECT, T_CASCADE_ABORT,
            T_CASCADE_PROBE, T_CASCADE_ACCEPT,
            T_CASCADE_DATA, T_CASCADE_BACK, T_CASCADE_CLOSE,
        )

    def _mcc_pending_suppress_ttl(self) -> float:
        copies = max(1, int(IKE_MCC_X1_FANOUT) * int(IKE_MCC_X2_FANOUT) * int(IKE_MCC_IKE_FANOUT))
        if IKE_MCC_WAIT_ALL_COPIES:
            estimated = IKE_MCC_PENDING_SUPPRESS_BASE_S + copies * IKE_MCC_PENDING_SUPPRESS_PER_COPY_S
            estimated = max(estimated, float(IKE_MCC_ACCEPT_WINDOW_S))
        elif IKE_MCC_ACCEPT_WINDOW_S > 0:
            # In finite-window/adaptive MCC the first branch is selected before all
            # physical copies arrive. Suppressing retransmits for n^3 copies makes
            # one unlucky branch cost a full strongSwan retry cycle (~24-30s).
            estimated = float(IKE_MCC_ACCEPT_WINDOW_S) + float(IKE_MCC_PENDING_SUPPRESS_MARGIN_S)
        elif IKE_MCC_ADAPTIVE_ACCEPT:
            estimated = float(IKE_MCC_ACCEPT_QUIET_S) + float(IKE_MCC_PENDING_SUPPRESS_MARGIN_S)
        else:
            estimated = IKE_MCC_PENDING_SUPPRESS_BASE_S
        return max(1.0, min(float(IKE_MCC_PENDING_SUPPRESS_MAX_S), float(IKE_MCC_ROUTE_TIMEOUT_S), estimated))
    def _clear_mcc_ike_pending_for_dst(self, dst_user: str, reason: str):
        if not dst_user:
            return
        prefix = f"{self.name}>{dst_user}:"
        dropped = 0
        with self.lock:
            for key in list(self.mcc_ike_pending.keys()):
                if key.startswith(prefix):
                    self.mcc_ike_pending.pop(key, None)
                    dropped += 1
        if dropped:
            self.logger.info(f"[MCC/IKE] cleared {dropped} pending retransmit suppressor(s) dst={dst_user} reason={reason}")

    def _link_send_mcc_reliable(self, peer: str, mtype: str, payload: bytes,
                                meta: dict = None, reason: str = "",
                                wait_ack: bool = True,
                                allow_late_retry: bool = True) -> bool:
        meta = dict(meta or {})
        if self._mcc_ack_enabled(mtype):
            if not wait_ack:
                threading.Thread(
                    target=self._link_send_mcc_with_ack,
                    args=(peer, mtype, payload, meta, reason, allow_late_retry),
                    daemon=True,
                    name=f"mcc-ack-retry-{self.name}-{peer}-{mtype}",
                ).start()
                return True
            return self._link_send_mcc_with_ack(
                peer, mtype, payload, meta, reason, allow_late_retry
            )

        self.link_send(peer, mtype, payload, meta=meta)
        attempts = max(1, int(IKE_MCC_LINK_RETRIES))
        if attempts <= 1:
            return True
        threading.Thread(
            target=self._retry_link_send_mcc,
            args=(peer, mtype, payload, meta, reason, attempts),
            daemon=True,
            name=f"mcc-retry-{self.name}-{peer}-{mtype}",
        ).start()
        return True

    def _link_send_mcc_with_ack(self, peer: str, mtype: str, payload: bytes,
                                meta: dict, reason: str,
                                allow_late_retry: bool = True) -> bool:
        attempts = max(1, int(IKE_MCC_LINK_RETRIES))
        timeout_s = max(0.05, float(IKE_MCC_LINK_ACK_TIMEOUT_S))
        delivery_id = self._mcc_delivery_id(peer, mtype, payload, meta)
        meta["delivery_id"] = delivery_id
        ack_key = self._mcc_ack_key(peer, mtype, delivery_id)
        ev = threading.Event()
        keep_ack_state = False
        with self.lock:
            self.mcc_ack_ev[ack_key] = ev
            self.mcc_ack_data.pop(ack_key, None)
        try:
            for attempt in range(1, attempts + 1):
                with self.lock:
                    has_session = peer in self.sessions
                if not has_session and not self.ensure_session(
                    peer,
                    reason=f"{reason} reconnect attempt={attempt}/{attempts}",
                ):
                    self.logger.warning(
                        f"[MCC/RETRY] cannot re-establish session to {peer} "
                        f"attempt={attempt}/{attempts} reason={reason}"
                    )
                    continue
                try:
                    self.link_send(peer, mtype, payload, meta=meta)
                    if attempt > 1:
                        self.logger.info(
                            f"[MCC/RETRY] resent {mtype} to {peer} "
                            f"attempt={attempt}/{attempts} reason={reason}"
                        )
                except Exception as e:
                    self.logger.warning(
                        f"[MCC/RETRY] failed {mtype} to {peer} "
                        f"attempt={attempt}/{attempts} reason={reason}: {e}"
                    )
                if ev.wait(timeout_s):
                    return True
            self.logger.warning(
                f"[MCC/ACK] no ack for {mtype} to {peer} after {attempts} attempts "
                f"reason={reason} delivery={delivery_id}"
            )
            late_attempts = max(0, int(IKE_MCC_LATE_RETRIES)) if allow_late_retry else 0
            if late_attempts <= 0:
                return False
            if not self.mcc_late_retry_slots.acquire(blocking=False):
                self.logger.warning(
                    f"[MCC/ACK] late retry skipped for {mtype} to {peer}; "
                    f"limit={IKE_MCC_LATE_RETRY_MAX_INFLIGHT} reason={reason}"
                )
                return False
            keep_ack_state = True
            threading.Thread(
                target=self._late_retry_mcc_with_ack,
                args=(peer, mtype, payload, dict(meta), reason, ack_key, ev, late_attempts),
                daemon=True,
                name=f"mcc-late-retry-{self.name}-{peer}-{mtype}",
            ).start()
            return False
        finally:
            if not keep_ack_state:
                with self.lock:
                    self.mcc_ack_ev.pop(ack_key, None)
                    self.mcc_ack_data.pop(ack_key, None)

    def _late_retry_mcc_with_ack(self, peer: str, mtype: str, payload: bytes,
                                 meta: dict, reason: str, ack_key: str,
                                 ev: threading.Event, max_attempts: int):
        base_interval_s = max(0.5, float(IKE_MCC_LINK_ACK_TIMEOUT_S))
        backoff = max(1.0, float(IKE_MCC_LATE_RETRY_BACKOFF))
        deadline = time.time() + max(1.0, float(IKE_MCC_ROUTE_TIMEOUT_S))
        try:
            for attempt in range(1, max(0, int(max_attempts)) + 1):
                remaining_s = deadline - time.time()
                if remaining_s <= 0:
                    break
                interval_s = min(remaining_s, base_interval_s * (backoff ** (attempt - 1)))
                if ev.wait(interval_s):
                    self.logger.info(f"[MCC/ACK] late ack received for {mtype} to {peer} reason={reason}")
                    return
                try:
                    self.link_send(peer, mtype, payload, meta=meta)
                    self.logger.info(
                        f"[MCC/LATE-RETRY] resent {mtype} to {peer} "
                        f"late_attempt={attempt}/{max_attempts} reason={reason}"
                    )
                except Exception as e:
                    self.logger.warning(
                        f"[MCC/LATE-RETRY] failed {mtype} to {peer} "
                        f"late_attempt={attempt}/{max_attempts} reason={reason}: {e}"
                    )
            self.logger.warning(f"[MCC/ACK] late retry exhausted for {mtype} to {peer} reason={reason}")
        finally:
            with self.lock:
                self.mcc_ack_ev.pop(ack_key, None)
                self.mcc_ack_data.pop(ack_key, None)
            self.mcc_late_retry_slots.release()
    def _retry_link_send_mcc(self, peer: str, mtype: str, payload: bytes,
                             meta: dict, reason: str, attempts: int):
        delay = max(0.0, float(IKE_MCC_LINK_RETRY_DELAY_S))
        for attempt in range(2, attempts + 1):
            if delay > 0:
                time.sleep(delay)
            try:
                self.link_send(peer, mtype, payload, meta=meta)
                self.logger.info(
                    f"[MCC/RETRY] resent {mtype} to {peer} "
                    f"attempt={attempt}/{attempts} reason={reason}"
                )
            except Exception as e:
                self.logger.warning(
                    f"[MCC/RETRY] failed {mtype} to {peer} "
                    f"attempt={attempt}/{attempts} reason={reason}: {e}"
                )

    def _send_mcc_ack(self, peer: str, ack_type: str, delivery_id: str,
                      mcc_session_id: str = "", conn_id: str = "",
                      branch_id: str = ""):
        if not peer or not delivery_id:
            return
        ack = {
            "ack_type": ack_type,
            "delivery_id": delivery_id,
            "mcc_session_id": mcc_session_id,
            "conn_id": conn_id,
            "branch_id": branch_id,
        }
        try:
            self.link_send(peer, T_MCC_ACK, jdump(ack), meta={"delivery_id": delivery_id})
        except Exception as e:
            self.logger.warning(
                f"[MCC/ACK] failed sending ack to {peer} type={ack_type} "
                f"delivery={delivery_id}: {e}"
            )

    def _ack_priv_control_once(self, peer: str, mtype: str, meta: dict,
                               conn_id: str) -> bool:
        """ACK each hop delivery, but apply one PRIV control message once.

        Reliable retransmits reuse delivery_id. ACK is deliberately sent before
        deduplication so a lost ACK can be recovered without replaying state
        transitions or multiplying the next control hop.
        """
        meta = dict(meta or {})
        delivery_id = str(meta.get("delivery_id", "") or "")
        self._send_mcc_ack(
            peer,
            mtype,
            delivery_id,
            conn_id=conn_id,
        )
        if not delivery_id:
            return True
        seen_key = f"{peer}:{mtype}:{delivery_id}"
        first = self._mark_mcc_once(
            self.priv_control_seen,
            seen_key,
            IKE_MCC_ROUTE_TIMEOUT_S + 30.0,
        )
        if not first:
            self.logger.info(
                f"[PRIV/DEDUP] ignored duplicate {mtype} from={peer} "
                f"CONN={conn_id} delivery={delivery_id}"
            )
        return first

    def handle_MCC_ACK(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.warning(f"[MCC/ACK] bad json from={peer}: {e}")
            return
        ack_type = str(msg.get("ack_type", "") or "")
        delivery_id = str(msg.get("delivery_id", "") or "")
        if not ack_type or not delivery_id:
            return
        ack_key = self._mcc_ack_key(peer, ack_type, delivery_id)
        with self.lock:
            self.mcc_ack_data[ack_key] = msg
            ev = self.mcc_ack_ev.get(ack_key)
        if ev:
            ev.set()

    def _mark_mcc_once(self, table: Dict[str, float], key: str, ttl_s: float) -> bool:
        now = time.time()
        with self.lock:
            for old_key, expires_at in list(table.items()):
                if expires_at <= now:
                    table.pop(old_key, None)
            if table.get(key, 0.0) > now:
                return False
            table[key] = now + max(1.0, ttl_s)
            return True

    def link_decrypt(self, msg: dict) -> bytes:
        peer = msg["from"]
        with self.lock:
            sess = self.sessions.get(peer)
        if not sess:
            raise RuntimeError(f"No session from {peer}")
        msg_sid = msg.get("sid", "")
        if msg_sid and msg_sid != sess.sid:
            raise RuntimeError(f"Stale session from {peer}: got sid={msg_sid}, current sid={sess.sid}")

        aad = f"{msg['t']}:{peer}->{self.name}:{sess.sid}".encode()
        return aesgcm_decrypt(sess.key, bytes.fromhex(msg["nonce"]), bytes.fromhex(msg["ct"]), aad=aad)

    # =========================
    # One and only packet dispatcher
    # =========================

    def handle_packet(self, data: bytes, src: Tuple[str, int]):
        peer = self.peer_from_src(src)
        p = self.safe_load(data)
        if not p:
            return

        t = p.get("t")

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

        # mgmt responder
        if t == T_MGMT_INIT:
            self.on_mgmt_init(p, peer)
            return
        if t == T_MGMT_AUTH:
            self.on_mgmt_auth(p, peer)
            return

        # mgmt initiator mailbox
        if t == T_MGMT_INIT_RESP:
            sid = p.get("sid")
            if sid:
                with self.lock:
                    self.hs_initresp[sid] = p
                    ev = self.hs_init_ev.get(sid)
                if ev:
                    ev.set()
            return

        if t == T_MGMT_AUTH_RESP:
            sid = p.get("sid")
            if sid:
                with self.lock:
                    self.hs_authresp[sid] = p
                    ev = self.hs_auth_ev.get(sid)
                if ev:
                    ev.set()
            return

        # errors are plaintext
        if t == T_ERROR:
            self.on_error(p, peer)
            return

        # secure messages
        if t in (
            T_I1, T_I2, T_OKX2, T_PROXY_BLOB,
            T_PRIV_FWD, T_PRIV_DELIVER, T_PRIV_BACK,
            T_PRIV_BKEY_REQ, T_PRIV_BKEY_RESP, T_PRIV_X1B_SEAL,
            T_PRIV_INLINE_START, T_PRIV_INLINE_X2,
            T_MCC_START, T_MCC_X2, T_MCC_OFFER, T_MCC_ACCEPT, T_MCC_ACK,
            T_CASCADE_BUILD, T_CASCADE_REJECT, T_CASCADE_ABORT,
            T_CASCADE_PROBE, T_CASCADE_ACCEPT,
            T_CASCADE_DATA, T_CASCADE_BACK, T_CASCADE_CLOSE,
        ):
            if not peer:
                self.logger.warning(f"[DROP] secure t={t} from unknown src={src}")
                return
            self.on_secure_msg(p, peer)
            return

        self.logger.info(f"[DROP] unknown t={t} from={peer}")

    # =========================
    # MGMT responder
    # =========================

    def on_mgmt_init(self, p: dict, peer: Optional[str]):
        if not peer:
            # unknown sender endpoint (ip:port not in USERS)
            return
        sid = p["sid"]
        i_pub = bytes.fromhex(p["ke"])
        ni = bytes.fromhex(p["ni"])

        r_priv = x25519.X25519PrivateKey.generate()
        r_pub = xpub_bytes(r_priv.public_key())
        nr = secrets.token_bytes(16)

        label = f"{peer}-{self.name}"  # initiator-responder
        with self.lock:
            self.pending[sid] = PendingHS(priv=r_priv, nr=nr, ni=ni, i_pub=i_pub, label=label)

        resp = jdump({
            "t": T_MGMT_INIT_RESP, "sid": sid, "from": self.name, "to": peer,
            "nr": nr.hex(), "ke": r_pub.hex()
        })
        self.send_peer(peer, resp)
        self.logger.info(f"[MGMT] <- {peer} INIT; -> INIT_RESP sid={sid}")

    def on_mgmt_auth(self, p: dict, peer: Optional[str]):
        if not peer:
            return
        sid = p["sid"]

        with self.lock:
            st = self.pending.get(sid)
        if not st:
            self.logger.warning(f"[MGMT] AUTH unknown sid={sid}")
            return

        shared = st.priv.exchange(xpub_from_bytes(st.i_pub))
        kd = self.mgmt_kdf(shared, st.ni, st.nr, label=st.label)

        aad = f"AUTH:{st.label}:{peer}->{self.name}:{sid}".encode()
        try:
            _ = aesgcm_decrypt(kd, bytes.fromhex(p["nonce"]), bytes.fromhex(p["ct"]), aad=aad)
        except Exception as e:
            self.logger.error(f"[MGMT] AUTH decrypt fail sid={sid}: {e}")
            self.send_peer(peer, err("AUTH_FAIL", "mgmt auth decrypt failed"))
            return

        aad2 = f"AUTH:{st.label}:{self.name}->{peer}:{sid}".encode()
        auth_plain = b"ID=" + self.name.encode() + b"|AUTH=" + secrets.token_bytes(16)
        n2, c2 = aesgcm_encrypt(kd, auth_plain, aad=aad2)

        resp = jdump({"t": T_MGMT_AUTH_RESP, "sid": sid, "from": self.name, "to": peer,
                      "nonce": n2.hex(), "ct": c2.hex()})
        self.send_peer(peer, resp)

        with self.lock:
            self.sessions[peer] = MgmtSession(peer=peer, sid=sid, key=kd)
            self.pending.pop(sid, None)

        self.logger.info(f"[MGMT] EST {self.name}<->{peer} sid={sid}")

    # =========================
    # MGMT initiator (ensure_session)
    # =========================

    def ensure_session(self, peer: str, reason: str = "") -> bool:
        if peer == self.name:
            self.logger.error(f"[MGMT] ensure_session to self is forbidden, reason={reason}")
            return False
        with self.lock:
            if peer in self.sessions:
                return True
            inflight = self.ensure_inflight.get(peer)
            if inflight:
                wait_ev = inflight
            else:
                wait_ev = threading.Event()
                self.ensure_inflight[peer] = wait_ev

        if inflight:
            wait_ev.wait(UDP_TIMEOUT_S * RETRIES)
            with self.lock:
                return peer in self.sessions

        label = f"{self.name}-{peer}"  # initiator-responder

        for attempt in range(RETRIES):
            if attempt == 0:
                self.logger.info(f"[MGMT] ensure_session start {self.name}->{peer} reason={reason or 'unspecified'}")

            sid = secrets.token_hex(8)
            init_ev = threading.Event()
            auth_ev = threading.Event()
            with self.lock:
                self.hs_init_ev[sid] = init_ev
                self.hs_auth_ev[sid] = auth_ev
                self.hs_initresp.pop(sid, None)
                self.hs_authresp.pop(sid, None)

            i_priv = x25519.X25519PrivateKey.generate()
            i_pub = xpub_bytes(i_priv.public_key())
            ni = secrets.token_bytes(16)

            init_msg = jdump({
                "t": T_MGMT_INIT, "sid": sid, "from": self.name, "to": peer,
                "ni": ni.hex(), "ke": i_pub.hex()
            })
            self.send_peer(peer, init_msg)
            self.logger.info(f"[MGMT] -> {peer} INIT sid={sid} attempt={attempt+1}")

            if not init_ev.wait(UDP_TIMEOUT_S):
                self.logger.warning(f"[MGMT] timeout INIT_RESP from {peer} sid={sid} reason={reason or 'unspecified'}")
                self._cleanup_hs(sid)
                continue

            with self.lock:
                resp = self.hs_initresp.get(sid)

            if not resp or resp.get("from") != peer or resp.get("to") != self.name:
                self.logger.warning(f"[MGMT] bad INIT_RESP mailbox sid={sid} reason={reason or 'unspecified'}")
                self._cleanup_hs(sid)
                continue

            nr = bytes.fromhex(resp["nr"])
            r_pub = bytes.fromhex(resp["ke"])
            shared = i_priv.exchange(xpub_from_bytes(r_pub))
            kd = self.mgmt_kdf(shared, ni, nr, label=label)

            aad = f"AUTH:{label}:{self.name}->{peer}:{sid}".encode()
            auth_plain = b"ID=" + self.name.encode() + b"|AUTH=" + secrets.token_bytes(16)
            n1, c1 = aesgcm_encrypt(kd, auth_plain, aad=aad)
            auth_msg = jdump({"t": T_MGMT_AUTH, "sid": sid, "from": self.name, "to": peer,
                              "nonce": n1.hex(), "ct": c1.hex()})
            self.send_peer(peer, auth_msg)

            if not auth_ev.wait(UDP_TIMEOUT_S):
                self.logger.warning(f"[MGMT] timeout AUTH_RESP from {peer} sid={sid} reason={reason or 'unspecified'}")
                self._cleanup_hs(sid)
                continue

            with self.lock:
                resp2 = self.hs_authresp.get(sid)

            if not resp2 or resp2.get("from") != peer or resp2.get("to") != self.name:
                self.logger.warning(f"[MGMT] bad AUTH_RESP mailbox sid={sid} reason={reason or 'unspecified'}")
                self._cleanup_hs(sid)
                continue

            aad2 = f"AUTH:{label}:{peer}->{self.name}:{sid}".encode()
            try:
                _ = aesgcm_decrypt(kd, bytes.fromhex(resp2["nonce"]), bytes.fromhex(resp2["ct"]), aad=aad2)
            except Exception as e:
                self.logger.error(f"[MGMT] AUTH_RESP decrypt fail: {e}")
                self._cleanup_hs(sid)
                continue

            with self.lock:
                self.sessions[peer] = MgmtSession(peer=peer, sid=sid, key=kd)

            self._cleanup_hs(sid)
            self.logger.info(f"[MGMT] EST {self.name}<->{peer} sid={sid} reason={reason or 'unspecified'}")
            with self.lock:
                self.ensure_inflight.pop(peer, None)
                wait_ev.set()
            return True

        with self.lock:
            self.ensure_inflight.pop(peer, None)
            wait_ev.set()
        return False

    def _cleanup_hs(self, sid: str):
        with self.lock:
            self.hs_init_ev.pop(sid, None)
            self.hs_auth_ev.pop(sid, None)
            self.hs_initresp.pop(sid, None)
            self.hs_authresp.pop(sid, None)

    # =========================
    # Secure messages
    # =========================

    def on_secure_msg(self, p: dict, peer: Optional[str]):
        if not peer:
            return
        t = p["t"]
        try:
            plain = self.link_decrypt(p)
        except Exception as e:
            self.logger.error(f"[SEC] decrypt fail t={t} from={peer}: {e}")
            bad_sid = str(p.get("sid", ""))
            with self.lock:
                sess = self.sessions.get(peer)
                if sess and (not bad_sid or sess.sid == bad_sid):
                    self.sessions.pop(peer, None)
            try:
                self.send_peer(peer, err(
                    "SESSION_RESET",
                    f"{self.name} could not decrypt {t}; re-establish management session",
                    meta={"bad_sid": bad_sid, "failed_t": t, "reset_by": self.name},
                ))
            except Exception:
                pass
            return

        if t == T_I1:
            self.handle_I1(peer, plain)
        elif t == T_I2:
            self.handle_I2(peer, plain)
        elif t == T_OKX2:
            self.handle_OKX2(peer, plain)
        elif t == T_PROXY_BLOB:
            self.handle_PROXY(peer, plain, p.get("meta") or {})
        elif t == T_PRIV_FWD:
            self.handle_PRIV_FWD(peer, plain)
        elif t == T_PRIV_DELIVER:
            self.handle_PRIV_DELIVER(peer, plain)
        elif t == T_PRIV_BACK:
            self.handle_PRIV_BACK(peer, plain)
        elif t == T_PRIV_BKEY_REQ:
            self.handle_PRIV_BKEY_REQ(peer, plain, p.get("meta") or {})
        elif t == T_PRIV_BKEY_RESP:
            self.handle_PRIV_BKEY_RESP(peer, plain, p.get("meta") or {})
        elif t == T_PRIV_X1B_SEAL:
            self.handle_PRIV_X1B_SEAL(peer, plain, p.get("meta") or {})
        elif t == T_PRIV_INLINE_START:
            self.handle_PRIV_INLINE_START(peer, plain)
        elif t == T_PRIV_INLINE_X2:
            self.handle_PRIV_INLINE_X2(peer, plain)
        elif t == T_MCC_START:
            self.handle_MCC_START(peer, plain, p.get("meta") or {})
        elif t == T_MCC_X2:
            self.handle_MCC_X2(peer, plain, p.get("meta") or {})
        elif t == T_MCC_OFFER:
            self.handle_MCC_OFFER(peer, plain, p.get("meta") or {})
        elif t == T_MCC_ACCEPT:
            self.handle_MCC_ACCEPT(peer, plain, p.get("meta") or {})
        elif t == T_MCC_ACK:
            self.handle_MCC_ACK(peer, plain)
        elif t in CASCADE_MESSAGE_TYPES:
            self.handle_CASCADE(peer, t, plain, p.get("meta") or {})

    @staticmethod
    def _kv_parse(s: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for part in s.split("|"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _seal_key_for_user(self, user: str) -> bytes:
        # Prototype recipient seal. In production this should be replaced by a
        # per-node private key / X25519 session so intermediate nodes cannot
        # derive recipient keys from the shared lab config.
        secret = USERS[user]["password"].encode("utf-8")
        return hkdf_sha256(secret, salt=b"overlay-recipient-seal-v1", info=f"seal:{user}".encode(), length=32)

    def _seal_for_user(self, user: str, conn_id: str, obj: dict) -> dict:
        aad = f"seal:{conn_id}:{user}".encode("utf-8")
        nonce, ct = aesgcm_encrypt(self._seal_key_for_user(user), jdump(obj), aad=aad)
        return {"to": user, "nonce": nonce.hex(), "ct": ct.hex()}

    def _open_seal_for_me(self, conn_id: str, sealed: dict) -> dict:
        if sealed.get("to") != self.name:
            raise RuntimeError(f"sealed payload is for {sealed.get('to')}, not {self.name}")
        aad = f"seal:{conn_id}:{self.name}".encode("utf-8")
        plain = aesgcm_decrypt(
            self._seal_key_for_user(self.name),
            bytes.fromhex(sealed["nonce"]),
            bytes.fromhex(sealed["ct"]),
            aad=aad,
        )
        return jload(plain)

    # =========================
    # Universal H-hop cascade
    # =========================

    def _send_cascade_action(self, action: CascadeSendAction):
        peer = action.peer
        handle = str(action.message.get("h", "") or "")
        if peer not in self.sessions and not self.ensure_session(
            peer,
            reason=f"CASCADE {action.message_type} handle={handle[:12]}",
        ):
            self.logger.error(
                f"[CASCADE] cannot ensure adjacent peer={peer} "
                f"type={action.message_type} handle={handle[:12]}"
            )
            delivered = False
        else:
            delivered = self._link_send_mcc_reliable(
                peer,
                action.message_type,
                jdump(action.message),
                meta={
                    "mode": "cascade",
                    "conn_id": handle,
                    "cascade_handle": handle,
                },
                reason=f"CASCADE {action.message_type} handle={handle[:12]}",
                wait_ack=True,
                allow_late_retry=False,
            )
        if delivered:
            return

        reason = (
            f"cascade delivery failed type={action.message_type} "
            f"handle={handle[:12]}"
        )
        with self.lock:
            self.sessions.pop(peer, None)
        self._mark_route_peer_bad(peer, reason)
        cascade = getattr(self, "cascade", None)
        if cascade is None:
            return
        try:
            recovery = cascade.handle_send_failure(
                peer,
                action.message_type,
                action.message,
            )
        except Exception:
            self.logger.exception(
                f"[CASCADE/RECOVERY] state repair failed peer={peer} "
                f"type={action.message_type} handle={handle[:12]}"
            )
            return
        self.logger.warning(
            f"[CASCADE/RECOVERY] peer={peer} type={action.message_type} "
            f"handle={handle[:12]} actions={len(recovery)}"
        )
        self._dispatch_cascade_actions(recovery)

    def _dispatch_cascade_actions(self, actions):
        for action in actions:
            if isinstance(action, CascadeSendAction):
                threading.Thread(
                    target=self._send_cascade_action,
                    args=(action,),
                    daemon=True,
                    name=(
                        f"cascade-{self.name}-{action.peer}-"
                        f"{action.message_type.lower()}"
                    ),
                ).start()
                continue
            if isinstance(action, CascadeDeliverAction):
                self.logger.info(
                    f"[CASCADE] deliver direction={action.direction} "
                    f"remote={action.remote_peer} len={len(action.payload)} "
                    f"route={action.local_route_ref}"
                )
                metadata = dict(action.metadata)
                if str(metadata.get("kind", "")) == "ip_data_v1":
                    if self.cascade_data_plane is None:
                        self.logger.error(
                            "[CASCADE/DATA] terminal packet dropped: data plane disabled"
                        )
                    else:
                        self.cascade_data_plane.inject_from_cascade(
                            action.remote_peer,
                            action.payload,
                            metadata,
                        )
                else:
                    self.deliver_ike_to_local_strongswan(
                        action.payload,
                        metadata,
                    )
                continue
            if isinstance(action, CascadeRouteReadyAction):
                self.logger.info(
                    f"[CASCADE] route ready remote={action.remote_peer} "
                    f"hops={action.hops} route={action.local_route_ref}"
                )

    def handle_CASCADE(self, peer: str, message_type: str,
                       plain: bytes, meta: dict = None):
        meta = dict(meta or {})
        try:
            message = jload(plain)
        except Exception as e:
            self.logger.warning(
                f"[CASCADE] bad json type={message_type} from={peer}: {e}"
            )
            return
        handle = str(message.get("h", "") or "")
        if message_type == T_CASCADE_ABORT:
            self.logger.warning(
                f"[CASCADE/ABORT] received from={peer} handle={handle[:12]}"
            )
        self._send_mcc_ack(
            peer,
            message_type,
            str(meta.get("delivery_id", "") or ""),
            conn_id=handle,
        )
        cascade = getattr(self, "cascade", None)
        if cascade is None:
            self.logger.warning(
                f"[CASCADE] ignored {message_type} from={peer}: mode disabled"
            )
            return
        try:
            actions = cascade.receive(
                peer,
                message_type,
                message,
                delivery_id=str(meta.get("delivery_id", "") or ""),
            )
        except CascadeProtocolError as e:
            self.logger.warning(
                f"[CASCADE] rejected type={message_type} from={peer} "
                f"handle={handle[:12]}: {e}"
            )
            return
        except Exception:
            self.logger.exception(
                f"[CASCADE] failed type={message_type} from={peer} "
                f"handle={handle[:12]}"
            )
            return
        for knowledge in cascade.relay_knowledge():
            if handle not in (
                knowledge.get("inbound_handle", ""),
                knowledge.get("outbound_handle", ""),
            ):
                continue
            self.logger.info(
                f"[CASCADE/KNOWLEDGE] prev={knowledge.get('previous_peer') or '-'} "
                f"next={knowledge.get('next_peer') or '-'} "
                f"in={str(knowledge.get('inbound_handle') or '')[:12]} "
                f"out={str(knowledge.get('outbound_handle') or '')[:12]} "
                f"state={knowledge.get('state') or '-'}"
            )
        self._dispatch_cascade_actions(actions)

    def _x1b_key(self, shared: bytes, conn_id: str) -> bytes:
        return hkdf_sha256(shared, salt=conn_id.encode("utf-8"), info=b"priv-x1-b-v1", length=32)

    def _ab_key(self, shared: bytes, conn_id: str) -> bytes:
        return hkdf_sha256(shared, salt=conn_id.encode("utf-8"), info=b"priv-b-a-v1", length=32)

    def _seal_x1b_locator(self, conn_id: str, b_pub_hex: str, req: str) -> dict:
        x1_priv = x25519.X25519PrivateKey.generate()
        x1_pub = xpub_bytes(x1_priv.public_key())
        shared = x1_priv.exchange(xpub_from_bytes(bytes.fromhex(b_pub_hex)))
        aad = f"priv-x1-b:{conn_id}".encode("utf-8")
        locator = {
            "src": req,
            "ike_src_ip": USERS[req]["ip"],
        }
        nonce, ct = aesgcm_encrypt(self._x1b_key(shared, conn_id), jdump(locator), aad=aad)
        return {
            "conn_id": conn_id,
            "x1ke": x1_pub.hex(),
            "nonce": nonce.hex(),
            "ct": ct.hex(),
        }

    def _open_x1b_locator_for_me(self, conn_id: str, sealed: dict) -> dict:
        if sealed.get("conn_id") != conn_id:
            raise RuntimeError(f"x1-b seal conn mismatch got={sealed.get('conn_id')} expected={conn_id}")
        with self.lock:
            st = self.priv_b_state.get(conn_id)
        if not st:
            raise RuntimeError(f"no B-side x1-b state for CONN={conn_id}")
        shared = st["priv"].exchange(xpub_from_bytes(bytes.fromhex(sealed["x1ke"])))
        aad = f"priv-x1-b:{conn_id}".encode("utf-8")
        plain = aesgcm_decrypt(
            self._x1b_key(shared, conn_id),
            bytes.fromhex(sealed["nonce"]),
            bytes.fromhex(sealed["ct"]),
            aad=aad,
        )
        return jload(plain)

    @staticmethod
    def _mcc_x1b_seal_id(mcc_session_id: str, branch_id: str, conn_id: str) -> str:
        """Group X1-B locator seals per MCC X1/X2 branch, not per IKE copy.

        The physical IKE copies are still delivered separately. Reusing the
        opaque locator seal only removes duplicate service handshakes that
        otherwise block fanouts like 4x4x4 and above.
        """
        parts = (branch_id or "").split(".")
        if mcc_session_id and len(parts) >= 2 and parts[0].startswith("x") and parts[1].startswith("y"):
            return f"{mcc_session_id}-{parts[0]}-{parts[1]}"
        return conn_id

    def _seal_back_for_a(self, route: OverlayRoute, payload: bytes,
                         ike_src_ip: str, ike_src_port: int,
                         ike_dst_ip: str, ike_dst_port: int,
                         udp_port: int) -> dict:
        if not route.ab_pub:
            return self._seal_for_user(route.src, route.conn_id, {
                "src": route.src,
                "dst": route.dst,
                "ike_payload": payload.hex(),
                "ike_src_ip": ike_src_ip,
                "ike_src_port": int(ike_src_port),
                "ike_dst_ip": ike_dst_ip,
                "ike_dst_port": int(ike_dst_port),
                "udp_port": int(udp_port),
            })

        b_priv = x25519.X25519PrivateKey.generate()
        b_pub = xpub_bytes(b_priv.public_key())
        shared = b_priv.exchange(xpub_from_bytes(bytes.fromhex(route.ab_pub)))
        aad = f"priv-b-a:{route.conn_id}".encode("utf-8")
        nonce, ct = aesgcm_encrypt(self._ab_key(shared, route.conn_id), jdump({
            "src": route.src,
            "dst": route.dst,
            "ike_payload": payload.hex(),
            "ike_src_ip": ike_src_ip,
            "ike_src_port": int(ike_src_port),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
        }), aad=aad)
        return {
            "mode": "x25519",
            "conn_id": route.conn_id,
            "bke": b_pub.hex(),
            "nonce": nonce.hex(),
            "ct": ct.hex(),
        }

    def _open_back_for_a(self, conn_id: str, sealed_a: dict) -> dict:
        if sealed_a.get("mode") != "x25519":
            return self._open_seal_for_me(conn_id, sealed_a)
        if sealed_a.get("conn_id") != conn_id:
            raise RuntimeError(f"back seal conn mismatch got={sealed_a.get('conn_id')} expected={conn_id}")
        with self.lock:
            st = self.priv_ab_state.get(conn_id)
        if not st:
            raise RuntimeError(f"no A-side B->A state for CONN={conn_id}")
        shared = st["priv"].exchange(xpub_from_bytes(bytes.fromhex(sealed_a["bke"])))
        aad = f"priv-b-a:{conn_id}".encode("utf-8")
        plain = aesgcm_decrypt(
            self._ab_key(shared, conn_id),
            bytes.fromhex(sealed_a["nonce"]),
            bytes.fromhex(sealed_a["ct"]),
            aad=aad,
        )
        return jload(plain)

    def _canonical_ike_ports(self, ike_src_port: int, ike_dst_port: int, udp_port: int) -> Tuple[int, int]:
        # nft REDIRECT / raw inject can expose transient local ports. For IKE
        # semantics and correct NAT-T/XFRM state, overlay metadata carries the
        # canonical IKE port matching the captured UDP service.
        if int(udp_port) in (500, 4500):
            return int(udp_port), int(udp_port)
        return int(ike_src_port), int(ike_dst_port)

    # I1: A->X1 (Enc_KD1): legacy "CONN=<id>|REQ=<A>|DST=<B>".
    # Privacy mode intentionally omits DST: "CONN=<id>|REQ=<A>|MODE=PRIV".
    def handle_I1(self, peer: str, plain: bytes):
        s = plain.rstrip(b"\x00").decode(errors="ignore")
        self.logger.info(f"[I1] from={peer} '{s}'")
        kv = self._kv_parse(s)
        conn_id = kv.get("CONN", "")
        req = kv.get("REQ", "")
        dst = kv.get("DST", "")
        mode = kv.get("MODE", "")
        mcc_session_id = kv.get("MCC", "")
        mcc_branch_id = kv.get("BR", "")

        if mode == "PRIV":
            if not conn_id or not req:
                self.logger.error("[I1/PRIV] bad fields")
                return
            if req not in USERS:
                self.logger.error("[I1/PRIV] unknown REQ")
                return

            cand_x2 = [u for u in ACTIVE_USERS if u != self.name]
            random.shuffle(cand_x2)
            if not cand_x2:
                self.logger.error("[I1/PRIV] no X2 candidates after exclusions")
                self.send_error_back(conn_id, req, self.name, phase="OKX2", code="NO_X2_CAND", msg="no X2 candidates")
                return

            self.logger.info(f"[ROLE] PRIV X1={self.name} selected by A={req}; DST hidden; CONN={conn_id}")
            th = threading.Thread(
                target=self._try_route_x2_priv,
                args=(conn_id, req, cand_x2),
                daemon=True,
            )
            th.start()
            return

        if not conn_id or not req or not dst:
            self.logger.error("[I1] bad fields")
            return
        if req not in USERS or dst not in USERS:
            self.logger.error("[I1] unknown REQ/DST")
            return

        # Dissertation mode: roles are allowed to repeat across logical hops.
        # X1 only excludes itself, so X2 may be the requester (A) or destination (B).
        cand_x2 = [u for u in ACTIVE_USERS if u != self.name]
        random.shuffle(cand_x2)
        if not cand_x2:
            self.logger.error("[I1] no X2 candidates after exclusions")
            self.send_error_back(conn_id, req, self.name, phase="OKX2", code="NO_X2_CAND", msg="no X2 candidates")
            return

        if mcc_session_id:
            self.logger.info(
                f"[MCC] X1={self.name} got branch={mcc_branch_id or '?'} "
                f"session={mcc_session_id} from A={req} for DST={dst} CONN={conn_id}"
            )
        self.logger.info(f"[ROLE] X1={self.name} selected by A={req} for DST={dst} CONN={conn_id}")
        th = threading.Thread(
            target=self._try_route_x2,
            args=(conn_id, req, dst, cand_x2),
            daemon=True,
        )
        th.start()

    # I2: X1->X2
    def handle_I2(self, peer: str, plain: bytes):
        s = plain.rstrip(b"\x00").decode(errors="ignore")
        self.logger.info(f"[I2] from={peer} '{s}'")
        kv = self._kv_parse(s)
        conn_id = kv.get("CONN", "")
        req = kv.get("REQ", "")
        dst = kv.get("DST", "")
        x2 = kv.get("X2", "")
        mode = kv.get("MODE", "")

        if mode == "PRIV":
            if not conn_id or not x2:
                self.logger.error("[I2/PRIV] bad fields")
                return
            if x2 != self.name:
                self.logger.error(f"[I2/PRIV] wrong X2={x2} on {self.name}")
                return

            x2_priv = x25519.X25519PrivateKey.generate()
            x2_pub = xpub_bytes(x2_priv.public_key())
            with self.lock:
                self.priv_x2_state[conn_id] = {
                    "x1": peer,
                    "priv": x2_priv,
                    "created_at": time.time(),
                }

            ok = secrets.token_bytes(32)
            header = f"CONN={conn_id}|MODE=PRIV|X2={x2}|KE={x2_pub.hex()}".encode()
            payload = header + b"|OK=" + ok
            self.link_send(peer, T_OKX2, payload)
            self.logger.info(f"[OKX2/PRIV] -> {peer} CONN={conn_id} X2={x2}; A/DST hidden from X2 at this stage")
            return

        if not conn_id or not req or not dst or not x2:
            self.logger.error("[I2] bad fields")
            return

        ok = secrets.token_bytes(32) + secrets.token_bytes(16)
        header = f"CONN={conn_id}|REQ={req}|DST={dst}|X2={x2}".encode()
        payload = header + b"|OK=" + ok

        self.link_send(peer, T_OKX2, payload)
        self.logger.info(f"[OKX2] -> {peer} CONN={conn_id} for REQ={req} ok_len={len(ok)}")

    # OKX2: X2->X1 (KD2) then X1->A (KD1)
    def handle_OKX2(self, peer: str, plain: bytes):
        marker = b"|OK="
        if marker not in plain:
            self.logger.warning("[OKX2] bad format (no |OK=)")
            return

        hdr_b, ok = plain.split(marker, 1)
        hdr_s = hdr_b.decode(errors="ignore")
        kv = self._kv_parse(hdr_s)

        conn_id = kv.get("CONN", "")
        req = kv.get("REQ", "")
        x2 = kv.get("X2", "")
        mode = kv.get("MODE", "")
        x2_pub = kv.get("KE", "")

        self.logger.info(f"[OKX2] from={peer} CONN={conn_id} REQ={req} X2={x2} ok_len={len(ok)}")

        if mode == "PRIV" and self.name != req:
            with self.lock:
                st = self.priv_x1_state.get(conn_id)
            if not st:
                self.logger.warning(f"[OKX2/PRIV] no X1 state CONN={conn_id}")
                return
            req = st.get("req", "")
            if not req or req not in USERS:
                self.logger.warning(f"[OKX2/PRIV] bad req in X1 state CONN={conn_id}")
                return
            if req not in self.sessions and not self.ensure_session(req, reason=f"OKX2/PRIV forward CONN={conn_id}"):
                self.logger.error(f"[OKX2/PRIV] cannot ensure session to {req}")
                return
            hdr_forward = f"CONN={conn_id}|MODE=PRIV|REQ={req}|X2={x2}|KE={x2_pub}".encode()
            self.link_send(req, T_OKX2, hdr_forward + b"|OK=" + ok)
            self.logger.info(f"[OKX2/PRIV] fwd {self.name}->{req} CONN={conn_id}; DST still hidden from X1")
            return

        # forward to requester if I'm not requester
        if self.name != req:
            if req not in USERS:
                return
            if req not in self.sessions and not self.ensure_session(req, reason=f"OKX2 forward CONN={conn_id}"):
                self.logger.error(f"[OKX2] cannot ensure session to {req}")
                return
            self.link_send(req, T_OKX2, plain)
            self.logger.info(f"[OKX2] fwd {self.name}->{req} CONN={conn_id}")
            return

        # I'm requester(A)
        with self.lock:
            ev = self.okx2_ev.get(conn_id)
            if not ev and conn_id not in self.conns:
                self.logger.info(f"[OKX2] late/expired CONN={conn_id} from X2={x2}; ignored")
                return
            self.okx2_data[conn_id] = ok
            self.okx2_x2name[conn_id] = x2
            if mode == "PRIV" and x2_pub:
                self.priv_x2_pub[conn_id] = x2_pub
        if ev:
            ev.set()
        if mode == "PRIV":
            self.logger.info(f"[ROLE] PRIV A={self.name} got X2={x2} pub via {peer} CONN={conn_id}")
        else:
            self.logger.info(f"[ROLE] A={self.name} got OKX2 from X2={x2} via {peer} CONN={conn_id}")

    # PROXY_BLOB forward path: src->x1->x2->dst; back path: dst->x2->x1->src
    def handle_PROXY(self, peer: str, plain: bytes, meta: dict):
        conn_id = meta.get("conn_id", "")
        src_u = meta.get("src", "")
        dst_u = meta.get("dst", "")
        x1_u = meta.get("x1", "")
        x2_u = meta.get("x2", "")
        idx = int(meta.get("idx", 0))
        direction = meta.get("dir", "fwd")
        phase = meta.get("phase", "UNK")

        route_fwd = [src_u, x1_u, x2_u, dst_u]
        route_back = [dst_u, x2_u, x1_u, src_u]
        route = route_fwd if direction == "fwd" else route_back

        if idx < 0 or idx >= len(route) or route[idx] != self.name:
            self.logger.warning(f"[PROXY] route mismatch idx={idx} dir={direction} route={route}")
            return

        # Repeated logical roles are valid in the dissertation model.  Example:
        # A->X->B->B means B is both X2 and final destination.  There is no network
        # hop between the adjacent B positions, so consume same-node hops locally.
        while idx + 1 < len(route) and route[idx + 1] == self.name:
            idx += 1
            meta = dict(meta)
            meta["idx"] = idx
            self.logger.info(
                f"[PROXY] local self-hop collapse idx={idx} dir={direction} "
                f"route={src_u}->{x1_u}->{x2_u}->{dst_u} CONN={conn_id}"
            )

        kind = meta.get("kind", "demo")

        # Real IKE mode: terminal nodes inject into local strongSwan/charon.
        # No echo is generated here; the real strongSwan response will be captured by IkeProxy
        # and sent back over the cached reverse route.
        if kind == "ike":
            if direction == "fwd" and self.name == dst_u and idx == 3:
                self.logger.info(f"[IKE-OVERLAY] ARRIVE DST={self.name} phase={phase} len={len(plain)} CONN={conn_id}")
                self.deliver_ike_to_local_strongswan(plain, meta)
                return
            if direction == "back" and self.name == src_u and idx == 3:
                self.logger.info(f"[IKE-OVERLAY] ARRIVE SRC={self.name} phase={phase} len={len(plain)} CONN={conn_id}")
                self.deliver_ike_to_local_strongswan(plain, meta)
                return
            self.forward_proxy(plain, meta)
            return

        # Demo mode retained for the old synthetic test: destination echoes payload back.
        if direction == "fwd" and self.name == dst_u and idx == 3:
            self.logger.info(f"[PROXY] ARRIVE DST={self.name} phase={phase} len={len(plain)} CONN={conn_id}")
            resp = plain
            meta2 = dict(meta)
            meta2["dir"] = "back"
            meta2["idx"] = 0
            self.forward_proxy(resp, meta2)
            return

        self.forward_proxy(plain, meta)

    def forward_proxy(self, payload: bytes, meta: dict):
        src_u = meta["src"]; dst_u = meta["dst"]; x1_u = meta["x1"]; x2_u = meta["x2"]
        idx = int(meta["idx"])
        direction = meta.get("dir", "fwd")
        phase = meta.get("phase", "UNK")
        conn_id = meta.get("conn_id", "")

        route_fwd = [src_u, x1_u, x2_u, dst_u]
        route_back = [dst_u, x2_u, x1_u, src_u]
        route = route_fwd if direction == "fwd" else route_back

        nxt_idx = idx + 1
        if nxt_idx >= len(route):
            return
        nxt = route[nxt_idx]

        meta2 = dict(meta)
        meta2["idx"] = nxt_idx
        if nxt == self.name:
            self.logger.info(
                f"[PROXY] local self-hop forward idx={nxt_idx} dir={direction} "
                f"route={src_u}->{x1_u}->{x2_u}->{dst_u} CONN={conn_id}"
            )
            self.handle_PROXY(self.name, payload, meta2)
            return

        # Do not run a blocking management handshake from inside the single UDP
        # receiver/dispatcher thread. If we block here waiting for INIT_RESP,
        # the same thread cannot receive INIT_RESP and we get the observed
        # false NO_SESSION_NEXT despite the peer sending a response.
        with self.lock:
            has_session = nxt in self.sessions
        if not has_session:
            self.logger.info(
                f"[PROXY] no session to {nxt}; async ensure before forwarding "
                f"phase={phase} CONN={conn_id}"
            )
            threading.Thread(
                target=self._ensure_and_link_send_proxy,
                args=(nxt, payload, meta2, src_u, x1_u, phase, conn_id, direction),
                daemon=True,
                name=f"proxy-ensure-{self.name}-{nxt}-{conn_id}",
            ).start()
            return

        self._link_send_proxy_checked(nxt, payload, meta2, direction, phase, conn_id)

    def _ensure_and_link_send_proxy(self, nxt: str, payload: bytes, meta2: dict,
                                    src_u: str, x1_u: str, phase: str,
                                    conn_id: str, direction: str):
        if not self.ensure_session(nxt, reason=f"PROXY {direction} phase={phase} CONN={conn_id}"):
            self.logger.error(f"[PROXY] cannot ensure session to {nxt}")
            self.send_error_back(conn_id, src_u, x1_u, phase, code="NO_SESSION_NEXT", msg=f"cannot ensure {nxt}")
            return
        self._link_send_proxy_checked(nxt, payload, meta2, direction, phase, conn_id)

    def _link_send_proxy_checked(self, nxt: str, payload: bytes, meta2: dict,
                                 direction: str, phase: str, conn_id: str):
        src_u = meta2.get("src", ""); dst_u = meta2.get("dst", "")
        x1_u = meta2.get("x1", ""); x2_u = meta2.get("x2", "")
        try:
            self.link_send(nxt, T_PROXY_BLOB, payload, meta=meta2)
        except Exception as e:
            self.logger.error(f"[PROXY] send to {nxt} failed phase={phase} CONN={conn_id}: {e}")
            return
        self.logger.info(
            f"[PROXY] {direction} {self.name}->{nxt} idx={meta2.get('idx')} phase={phase} "
            f"route={src_u}->{x1_u}->{x2_u}->{dst_u} CONN={conn_id}"
        )

    # =========================
    # Experimental privacy/on-demand IKE path
    # =========================

    def _ensure_priv_ab_pub(self, conn_id: str, dst: str) -> str:
        with self.lock:
            ab_state = self.priv_ab_state.get(conn_id)
            if not ab_state:
                ab_priv = x25519.X25519PrivateKey.generate()
                ab_pub = xpub_bytes(ab_priv.public_key()).hex()
                self.priv_ab_state[conn_id] = {
                    "priv": ab_priv,
                    "pub": ab_pub,
                    "dst": dst,
                    "created_at": time.time(),
                }
                return ab_pub
            return ab_state["pub"]

    def _build_inline_x2_capsule(self, x2: str, route: OverlayRoute, payload: bytes,
                                 ike_dst_ip: str, ike_dst_port: int, udp_port: int) -> dict:
        return self._seal_for_user(x2, route.conn_id, {
            "conn_id": route.conn_id,
            "dst": route.dst,
            "ike_payload": payload.hex(),
            "a_to_b_ke": self._ensure_priv_ab_pub(route.conn_id, route.dst),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
            "inline": True,
        })

    def _send_priv_inline_start(self, route: OverlayRoute, payload: bytes,
                                ike_src_ip: str, ike_src_port: int,
                                ike_dst_ip: str, ike_dst_port: int,
                                udp_port: int):
        if route.x1 not in self.sessions and not self.ensure_session(route.x1, reason=f"PRIV INLINE A->X1 start CONN={route.conn_id}"):
            raise RuntimeError(f"cannot ensure inline X1={route.x1} CONN={route.conn_id}")
        cand_x2 = [u for u in ACTIVE_USERS if u != route.x1]
        capsules = {
            x2: self._build_inline_x2_capsule(x2, route, payload, ike_dst_ip, ike_dst_port, udp_port)
            for x2 in cand_x2
        }
        msg = {
            "conn_id": route.conn_id,
            "req": route.src,
            "capsules": capsules,
            "inline": True,
            "ike_src_ip_hint": ike_src_ip,
            "ike_src_port_hint": int(ike_src_port),
        }
        self.link_send(route.x1, T_PRIV_INLINE_START, jdump(msg), meta={"conn_id": route.conn_id, "mode": "priv-inline"})
        self.logger.info(
            f"[IKE-OVERLAY/PRIV-INLINE] START sent first IKE len={len(payload)} "
            f"A={route.src}->X1={route.x1}->X2(on-demand)->DST(hidden from X1) CONN={route.conn_id}"
        )

    def _build_mcc_ike_x2_capsule(self, x2: str, conn_id: str, mcc_session_id: str,
                                  branch_id: str, x1b_seal_id: str,
                                  dst: str, x1: str, payload: bytes,
                                  ike_dst_ip: str, ike_dst_port: int, udp_port: int,
                                  payload_kind: str = "ike",
                                  control_request_id: str = "") -> dict:
        return self._seal_for_user(x2, conn_id, {
            "mcc_session_id": mcc_session_id,
            "conn_id": conn_id,
            "branch_id": branch_id,
            "x1b_seal_id": x1b_seal_id,
            "dst": dst,
            "x1": x1,
            "x2": x2,
            "ike_payload": payload.hex(),
            "a_to_b_ke": self._ensure_priv_ab_pub(conn_id, dst),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
            "inline": True,
            "mcc_carry_ike": True,
            "payload_kind": payload_kind,
            "control_request_id": control_request_id,
            "created_at": time.time(),
        })

    def _send_mcc_inline_ike_start(self, dst: str, payload: bytes,
                                   ike_src_ip: str, ike_src_port: int,
                                   ike_dst_ip: str, ike_dst_port: int,
                                   udp_port: int,
                                   payload_kind: str = "ike",
                                   control_request_id: str = ""):
        if dst not in USERS:
            raise RuntimeError(f"unknown MCC/IKE dst user {dst}")
        if dst == self.name:
            raise RuntimeError("cannot build MCC/IKE route to self")

        cand_x1 = [u for u in ACTIVE_USERS if u != self.name]
        if not cand_x1:
            raise RuntimeError("no X1 candidates for MCC/IKE")

        ordered_x1 = self._ordered_route_candidates(cand_x1, "IKE_DEBUG_FORCE_X1", "X1")
        x1_fanout = max(1, min(IKE_MCC_X1_FANOUT, len(ordered_x1)))
        x2_fanout = max(1, IKE_MCC_X2_FANOUT)
        ike_fanout = max(1, IKE_MCC_IKE_FANOUT)
        mcc_session_id = secrets.token_hex(8)
        sent_x1 = 0
        total_possible = 0
        plans: List[Tuple[int, str, List[str], int]] = []

        for x1_index, x1 in enumerate(ordered_x1[:x1_fanout], start=1):
            x2_candidates = [u for u in ACTIVE_USERS if u != x1]
            ordered_x2 = self._ordered_route_candidates(x2_candidates, "IKE_DEBUG_FORCE_X2", "X2")
            effective_x2 = min(x2_fanout, len(ordered_x2))
            if effective_x2 <= 0:
                continue
            plans.append((x1_index, x1, ordered_x2[:effective_x2], effective_x2))
            total_possible += effective_x2 * ike_fanout

        self.logger.info(
            f"[MCC/{payload_kind.upper()}] START session={mcc_session_id} A={self.name} DST(hidden from X1) "
            f"x1={x1_fanout} x2={x2_fanout} ike_copies={ike_fanout} "
            f"planned_copies={total_possible} payload_len={len(payload)} "
            f"request={control_request_id or '-'}"
        )

        last_error = ""
        for x1_index, x1, selected_x2, effective_x2 in plans:
            branches_by_x2: Dict[str, List[dict]] = {}
            for x2_index, x2 in enumerate(selected_x2, start=1):
                for ike_index in range(1, ike_fanout + 1):
                    conn_id = f"{mcc_session_id}{x1_index:02x}{x2_index:02x}{ike_index:02x}"
                    branch_id = f"x{x1_index}.y{x2_index}.z{ike_index}"
                    x1b_seal_id = self._mcc_x1b_seal_id(mcc_session_id, branch_id, conn_id)
                    branches_by_x2.setdefault(x2, []).append({
                        "conn_id": conn_id,
                        "branch_id": branch_id,
                        "x1b_seal_id": x1b_seal_id,
                        "x2": x2,
                        "ike_copy": ike_index,
                        "capsule": self._build_mcc_ike_x2_capsule(
                            x2, conn_id, mcc_session_id, branch_id, x1b_seal_id, dst, x1,
                            payload, ike_dst_ip, ike_dst_port, udp_port,
                            payload_kind, control_request_id,
                        ),
                    })

            if not self.ensure_session(x1, reason=f"MCC/IKE A->X1 session={mcc_session_id} X1={x1}"):
                last_error = f"cannot ensure session to X1={x1}"
                self._mark_route_peer_bad(x1, last_error)
                continue

            sent_x1 += 1
            sent_to_x1 = 0
            for x2, x2_branches in branches_by_x2.items():
                chunk_size = max(1, int(IKE_MCC_START_BRANCH_CHUNK))
                for chunk_offset in range(0, len(x2_branches), chunk_size):
                    branch_chunk = x2_branches[chunk_offset:chunk_offset + chunk_size]
                    msg = {
                        "mcc_session_id": mcc_session_id,
                        "req": self.name,
                        "x1": x1,
                        "x1_index": x1_index,
                        "x1_fanout": x1_fanout,
                        "x2_fanout": x2_fanout,
                        "ike_fanout": ike_fanout,
                        "total_possible": total_possible,
                        "mcc_carry_ike": True,
                        "payload_kind": payload_kind,
                        "control_request_id": control_request_id,
                        "ike_len": len(payload),
                        "ike_src_ip_hint": ike_src_ip,
                        "ike_src_port_hint": int(ike_src_port),
                        "branches": branch_chunk,
                        "branch_chunk": {
                            "offset": chunk_offset,
                            "size": len(branch_chunk),
                            "total_for_x2": len(x2_branches),
                        },
                        "expires_at": time.time() + max(0.1, IKE_MCC_ROUTE_TIMEOUT_S),
                    }
                    self._link_send_mcc_reliable(
                        x1,
                        T_MCC_START,
                        jdump(msg),
                        meta={
                            "mcc_session_id": mcc_session_id,
                            "mode": f"mcc-{payload_kind}",
                            "conn_id": branch_chunk[0].get("conn_id", "") if len(branch_chunk) == 1 else "",
                            "branch_id": branch_chunk[0].get("branch_id", "") if len(branch_chunk) == 1 else "",
                        },
                        reason=(
                            f"MCC_START session={mcc_session_id} X1={x1} X2={x2} "
                            f"chunk={chunk_offset // chunk_size + 1}"
                        ),
                    )
                sent_to_x1 += len(x2_branches)
                self.logger.info(
                    f"[MCC/IKE] A->{x1} sent {len(x2_branches)} IKE copies for X2={x2} "
                    f"session={mcc_session_id} x1_branch={x1_index}/{x1_fanout} "
                    f"ike_fanout={ike_fanout} start_chunk={chunk_size}; DST hidden from X1"
                )
            self.logger.info(
                f"[MCC/IKE] A->{x1} total sent {sent_to_x1} IKE copies "
                f"across {effective_x2} X2 groups session={mcc_session_id}"
            )

        if sent_x1 <= 0:
            raise RuntimeError(f"cannot send MCC/IKE start {self.name}->{dst}: {last_error or 'no X1 branch sent'}")
        return mcc_session_id

    def _send_priv_inline_ike_fwd(self, route: OverlayRoute, payload: bytes,
                                  ike_src_ip: str, ike_src_port: int,
                                  ike_dst_ip: str, ike_dst_port: int,
                                  udp_port: int):
        if not route.x2:
            self._send_priv_inline_start(route, payload, ike_src_ip, ike_src_port, ike_dst_ip, ike_dst_port, udp_port)
            return
        if route.x1 not in self.sessions and not self.ensure_session(route.x1, reason=f"PRIV INLINE A->X1 fwd CONN={route.conn_id}"):
            raise RuntimeError(f"cannot ensure inline X1={route.x1} CONN={route.conn_id}")
        capsule = self._build_inline_x2_capsule(route.x2, route, payload, ike_dst_ip, ike_dst_port, udp_port)
        msg = {"conn_id": route.conn_id, "x2": route.x2, "capsule": capsule, "inline": True}
        self.link_send(route.x1, T_PRIV_INLINE_X2, jdump(msg), meta={"conn_id": route.conn_id, "mode": "priv-inline"})
        self.logger.info(
            f"[IKE-OVERLAY/PRIV-INLINE] SEND fwd len={len(payload)} "
            f"A={route.src}->X1={route.x1}->X2={route.x2}->DST(hidden from X1, A-locator sealed by X1-B) CONN={route.conn_id}"
        )

    def _send_priv_ike_fwd(self, route: OverlayRoute, payload: bytes,
                           ike_src_ip: str, ike_src_port: int,
                           ike_dst_ip: str, ike_dst_port: int,
                           udp_port: int):
        a_priv = x25519.X25519PrivateKey.generate()
        a_pub = xpub_bytes(a_priv.public_key())
        shared = a_priv.exchange(xpub_from_bytes(bytes.fromhex(route.x2_pub)))
        k_ax2 = hkdf_sha256(shared, salt=route.conn_id.encode("utf-8"), info=b"priv-a-x2-v1", length=32)

        inner = {
            "conn_id": route.conn_id,
            "dst": route.dst,
            "ike_payload": payload.hex(),
            "a_to_b_ke": self._ensure_priv_ab_pub(route.conn_id, route.dst),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
            "mcc_session_id": route.mcc_session_id,
            "mcc_branch_id": route.mcc_branch_id,
            "mcc_fanout": int(route.mcc_fanout),
        }
        aad = f"priv-a-x2:{route.conn_id}:{route.x2}".encode("utf-8")
        nonce, ct = aesgcm_encrypt(k_ax2, jdump(inner), aad=aad)
        fwd = {
            "conn_id": route.conn_id,
            "x2": route.x2,
            "ake": a_pub.hex(),
            "nonce": nonce.hex(),
            "ct": ct.hex(),
        }
        self.link_send(route.x1, T_PRIV_FWD, jdump(fwd), meta={"conn_id": route.conn_id, "mode": "priv"})
        self.logger.info(
            f"[IKE-OVERLAY/PRIV] SEND fwd len={len(payload)} "
            f"A={route.src}->X1={route.x1}->X2={route.x2}->DST(hidden from X1, A-locator sealed by X1-B) CONN={route.conn_id}"
        )

    def _send_priv_ike_back(self, route: OverlayRoute, payload: bytes,
                            ike_src_ip: str, ike_src_port: int,
                            ike_dst_ip: str, ike_dst_port: int,
                            udp_port: int):
        if not route.x2:
            raise RuntimeError(f"privacy reverse route has no X2 CONN={route.conn_id}")
        sealed_a = self._seal_back_for_a(
            route, payload,
            ike_src_ip, ike_src_port,
            ike_dst_ip, ike_dst_port,
            udp_port,
        )
        back = {"conn_id": route.conn_id, "sealed_a": sealed_a, "inline": bool(route.inline)}
        if route.x2 == self.name:
            self.logger.info(f"[IKE-OVERLAY/PRIV] reverse local B==X2 on {self.name}; consume local hop CONN={route.conn_id}")
            self.handle_PRIV_BACK(self.name, jdump(back))
            return
        self.link_send(route.x2, T_PRIV_BACK, jdump(back), meta={"conn_id": route.conn_id, "mode": "priv"})
        self.logger.info(
            f"[IKE-OVERLAY/PRIV] SEND back len={len(payload)} "
            f"DST={route.dst}->X2={route.x2}->X1(hidden)->A(sealed) CONN={route.conn_id}"
        )

    def _prepare_priv_bkey_response(self, conn_id: str, x2_peer: str) -> dict:
        with self.lock:
            existing = self.priv_b_state.get(conn_id)
            if existing and existing.get("bke"):
                self.logger.info(f"[PRIV/BKEY] B={self.name} reused ephemeral X25519 key for duplicate BKEY_REQ CONN={conn_id}")
                return {"conn_id": conn_id, "bke": existing["bke"]}
        b_priv = x25519.X25519PrivateKey.generate()
        b_pub = xpub_bytes(b_priv.public_key())
        b_pub_hex = b_pub.hex()
        with self.lock:
            self.priv_b_state[conn_id] = {
                "priv": b_priv,
                "bke": b_pub_hex,
                "x2": x2_peer,
                "created_at": time.time(),
            }
        self.logger.info(f"[PRIV/BKEY] B={self.name} prepared ephemeral X25519 key for hidden X1-B locator seal CONN={conn_id}")
        return {"conn_id": conn_id, "bke": b_pub_hex}

    def _forward_priv_bkey_resp_as_x2(self, conn_id: str, resp: dict):
        with self.lock:
            st = self.priv_x2_state.get(conn_id)
            x1 = st.get("x1", "") if st else ""
        if not x1:
            self.logger.error(f"[PRIV/BKEY] X2={self.name} has no X1 state for CONN={conn_id}")
            return
        if x1 == self.name:
            self.handle_PRIV_BKEY_RESP(self.name, jdump(resp))
            return
        if x1 not in self.sessions and not self.ensure_session(x1, reason=f"PRIV BKEY_RESP X2->X1 CONN={conn_id}"):
            self.logger.error(f"[PRIV/BKEY] cannot ensure X1={x1} CONN={conn_id}")
            return
        self._link_send_mcc_reliable(
            x1,
            T_PRIV_BKEY_RESP,
            jdump(resp),
            meta={"conn_id": conn_id, "mode": "priv"},
            reason=f"BKEY_RESP X2->X1 CONN={conn_id}",
            wait_ack=False,
        )
        self.logger.info(f"[PRIV/BKEY] X2={self.name} forwarded B pubkey to hidden X1={x1}; A locator still absent CONN={conn_id}")

    def _request_priv_bkey(self, conn_id: str, dst: str):
        if dst == self.name:
            resp = self._prepare_priv_bkey_response(conn_id, self.name)
            self._forward_priv_bkey_resp_as_x2(conn_id, resp)
            return
        if not self.ensure_session(dst, reason=f"PRIV BKEY_REQ X2->B CONN={conn_id}"):
            self.logger.error(f"[PRIV/BKEY] cannot ensure B={dst} CONN={conn_id}")
            return
        self._link_send_mcc_reliable(
            dst,
            T_PRIV_BKEY_REQ,
            jdump({"conn_id": conn_id}),
            meta={"conn_id": conn_id, "mode": "priv"},
            reason=f"BKEY_REQ CONN={conn_id}",
            wait_ack=False,
        )
        self.logger.info(f"[PRIV/BKEY] X2={self.name}->B={dst} requested B pubkey; A hidden from X2 CONN={conn_id}")

    def _send_priv_deliver_to_dst(self, dst: str, deliver: dict, conn_id: str):
        if dst == self.name:
            self.logger.info(f"[PRIV/FWD] X2 is also B on {self.name}; consume local X2->B hop CONN={conn_id}")
            self.handle_PRIV_DELIVER(self.name, jdump(deliver))
            return
        if dst not in self.sessions and not self.ensure_session(dst, reason=f"PRIV X2->DST CONN={conn_id}"):
            self.logger.error(f"[PRIV/FWD] cannot ensure dst={dst}")
            return
        self.link_send(dst, T_PRIV_DELIVER, jdump(deliver), meta={"conn_id": conn_id, "mode": "priv"})
        self.logger.info(f"[PRIV/FWD] X2={self.name} delivered IKE to B={dst}; A locator is X1-B sealed and opaque to X2; CONN={conn_id}")

    def _flush_priv_deliveries(self, conn_id: str):
        with self.lock:
            st = self.priv_x2_state.get(conn_id)
            if not st:
                return
            dst = st.get("dst", "")
            seal = st.get("x1b_seal")
            queued = list(st.get("queued_deliveries", []))
            st["queued_deliveries"] = []
            queued_mcc = list(st.get("queued_mcc_offers", []))
            st["queued_mcc_offers"] = []
        if not dst or not seal:
            return
        for deliver in queued:
            deliver["x1b_seal"] = seal
            self._send_priv_deliver_to_dst(dst, deliver, conn_id)
        for offer in queued_mcc:
            offer["x1b_seal"] = seal
            offer.setdefault("x1b_seal_id", conn_id)
            offer_conn_id = offer.get("conn_id", conn_id)
            self._send_mcc_offer_to_dst(dst, offer, offer_conn_id)

    def _send_mcc_offer_to_dst(self, dst: str, offer: dict, conn_id: str):
        if dst == self.name:
            self.logger.info(
                f"[MCC/IKE] X2 is also B on {self.name}; local MCC_OFFER "
                f"branch={offer.get('branch_id')} CONN={conn_id}"
            )
            self.handle_MCC_OFFER(self.name, jdump(offer))
            return
        if not self.ensure_session(dst, reason=f"MCC/IKE X2->B session={offer.get('mcc_session_id')} branch={offer.get('branch_id')}"):
            self.logger.warning(f"[MCC/IKE] cannot ensure B={dst}, branch={offer.get('branch_id')} skipped")
            self._mark_route_peer_bad(dst, f"MCC/IKE cannot ensure B={dst}")
            return
        self._link_send_mcc_reliable(
            dst,
            T_MCC_OFFER,
            jdump(offer),
            meta={
                "mcc_session_id": offer.get("mcc_session_id", ""),
                "conn_id": conn_id,
                "branch_id": offer.get("branch_id", ""),
            },
            reason=f"MCC_OFFER session={offer.get('mcc_session_id')} branch={offer.get('branch_id')}",
            wait_ack=False,
        )
        self.logger.info(
            f"[MCC/IKE] X2={self.name}->B={dst} sent IKE copy "
            f"branch={offer.get('branch_id')} session={offer.get('mcc_session_id')} CONN={conn_id}; A hidden from X2"
        )

    def _queue_mcc_x2_ike_offer(self, conn_id: str, inner: dict, total_possible: int):
        dst = inner.get("dst", "")
        if dst not in USERS:
            self.logger.error(f"[MCC/IKE] X2 got unknown dst={dst} CONN={conn_id}")
            return
        mcc_session_id = inner.get("mcc_session_id", "")
        branch_id = inner.get("branch_id", "")
        x1b_seal_id = inner.get("x1b_seal_id") or self._mcc_x1b_seal_id(mcc_session_id, branch_id, conn_id)

        offer = {
            "mcc_session_id": mcc_session_id,
            "conn_id": conn_id,
            "branch_id": branch_id,
            "x1b_seal_id": x1b_seal_id,
            "x2": self.name,
            "dst": dst,
            "total_possible": int(total_possible or 0),
            "ike_payload": inner.get("ike_payload", ""),
            "a_to_b_ke": inner.get("a_to_b_ke", ""),
            "ike_dst_ip": inner.get("ike_dst_ip", ""),
            "ike_dst_port": int(inner.get("ike_dst_port", 0)),
            "udp_port": int(inner.get("udp_port", 0)),
            "inline": True,
            "mcc_carry_ike": True,
            "payload_kind": inner.get("payload_kind", "ike"),
            "control_request_id": inner.get("control_request_id", ""),
        }

        with self.lock:
            copy_st = self.priv_x2_state.get(conn_id)
            if not copy_st:
                self.logger.warning(f"[MCC/IKE] X2 has no state CONN={conn_id}")
                return
            copy_st["dst"] = dst
            copy_st["inline"] = True
            copy_st["mcc_carry_ike"] = True
            copy_st["x1b_seal_id"] = x1b_seal_id
            st = self.priv_x2_state.get(x1b_seal_id)
            if not st:
                st = {
                    "x1": copy_st.get("x1", ""),
                    "created_at": time.time(),
                    "inline": True,
                    "mcc": True,
                    "mcc_session_id": mcc_session_id,
                    "branch_id": branch_id,
                    "dst": dst,
                    "x1b_seal_group": True,
                }
                self.priv_x2_state[x1b_seal_id] = st
            st["dst"] = dst
            st["inline"] = True
            st["mcc_carry_ike"] = True
            seal = st.get("x1b_seal")
            if not seal:
                st.setdefault("queued_mcc_offers", []).append(offer)
                need_bkey = not st.get("bkey_requested")
                st["bkey_requested"] = True
            else:
                need_bkey = False

        if not seal:
            if need_bkey:
                threading.Thread(
                    target=self._request_priv_bkey,
                    args=(x1b_seal_id, dst),
                    daemon=True,
                    name=f"mcc-ike-bkey-{self.name}-{dst}-{x1b_seal_id}",
                ).start()
            self.logger.info(
                f"[MCC/IKE] X2={self.name} queued IKE copy for B={dst}; "
                f"waiting group X1-B seal={x1b_seal_id} branch={offer.get('branch_id')} CONN={conn_id}"
            )
            return

        offer["x1b_seal"] = seal
        self._send_mcc_offer_to_dst(dst, offer, conn_id)

    def _queue_priv_x2_inner(self, conn_id: str, inner: dict, log_prefix: str = "[PRIV/FWD]"):
        dst = inner.get("dst", "")
        if dst not in USERS:
            self.logger.error(f"{log_prefix} X2 got unknown dst={dst} CONN={conn_id}")
            return

        deliver = {
            "conn_id": conn_id,
            "ike_payload": inner.get("ike_payload", ""),
            "a_to_b_ke": inner.get("a_to_b_ke", ""),
            "ike_dst_ip": inner.get("ike_dst_ip", ""),
            "ike_dst_port": int(inner.get("ike_dst_port", 0)),
            "udp_port": int(inner.get("udp_port", 0)),
            "inline": bool(inner.get("inline", False)),
        }

        with self.lock:
            st = self.priv_x2_state.get(conn_id)
            if not st:
                self.logger.warning(f"{log_prefix} X2 has no state CONN={conn_id}")
                return
            st["dst"] = dst
            if inner.get("inline"):
                st["inline"] = True
            seal = st.get("x1b_seal")
            if not seal:
                st.setdefault("queued_deliveries", []).append(deliver)
                need_bkey = not st.get("bkey_requested")
                st["bkey_requested"] = True
            else:
                need_bkey = False

        if not seal:
            if need_bkey:
                threading.Thread(
                    target=self._request_priv_bkey,
                    args=(conn_id, dst),
                    daemon=True,
                    name=f"priv-bkey-{self.name}-{dst}-{conn_id}",
                ).start()
            self.logger.info(
                f"{log_prefix} X2={self.name} queued IKE for B={dst}; waiting X1-B seal so A locator stays hidden from X2 CONN={conn_id}"
            )
            return

        deliver["x1b_seal"] = seal
        threading.Thread(
            target=self._send_priv_deliver_to_dst,
            args=(dst, deliver, conn_id),
            daemon=True,
            name=f"priv-deliver-{self.name}-{dst}-{conn_id}",
        ).start()

    def handle_PRIV_FWD(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[PRIV/FWD] bad json from={peer}: {e}")
            return
        conn_id = msg.get("conn_id", "")
        x2 = msg.get("x2", "")
        if not conn_id or not x2:
            self.logger.error("[PRIV/FWD] bad fields")
            return

        if self.name != x2:
            with self.lock:
                st = self.priv_x1_state.get(conn_id)
            if not st:
                self.logger.warning(f"[PRIV/FWD] X1 has no state CONN={conn_id}")
                return
            if st.get("x2") != x2:
                self.logger.warning(f"[PRIV/FWD] X1 state x2 mismatch CONN={conn_id} got={x2} expected={st.get('x2')}")
                return
            if x2 not in self.sessions and not self.ensure_session(x2, reason=f"PRIV forward X1->X2 CONN={conn_id}"):
                self.logger.error(f"[PRIV/FWD] cannot ensure X2={x2}")
                return
            self.link_send(x2, T_PRIV_FWD, plain, meta={"conn_id": conn_id, "mode": "priv"})
            self.logger.info(f"[PRIV/FWD] X1={self.name} forwarded opaque A->X2 bundle to {x2}; DST hidden; CONN={conn_id}")
            return

        with self.lock:
            st = self.priv_x2_state.get(conn_id)
        if not st:
            self.logger.warning(f"[PRIV/FWD] X2 has no state CONN={conn_id}")
            return
        try:
            shared = st["priv"].exchange(xpub_from_bytes(bytes.fromhex(msg["ake"])))
            k_ax2 = hkdf_sha256(shared, salt=conn_id.encode("utf-8"), info=b"priv-a-x2-v1", length=32)
            aad = f"priv-a-x2:{conn_id}:{self.name}".encode("utf-8")
            inner = jload(aesgcm_decrypt(k_ax2, bytes.fromhex(msg["nonce"]), bytes.fromhex(msg["ct"]), aad=aad))
        except Exception as e:
            self.logger.error(f"[PRIV/FWD] X2 decrypt fail CONN={conn_id}: {e}")
            return

        self._queue_priv_x2_inner(conn_id, inner, log_prefix="[PRIV/FWD]")

    def handle_PRIV_INLINE_START(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[PRIV/INLINE_START] bad json from={peer}: {e}")
            return
        conn_id = msg.get("conn_id", "")
        req = msg.get("req", "")
        capsules = msg.get("capsules", {})
        if not conn_id or req not in USERS or not isinstance(capsules, dict):
            self.logger.error(f"[PRIV/INLINE_START] bad fields from={peer} CONN={conn_id}")
            return

        start_selector = False
        with self.lock:
            st = self.priv_x1_state.get(conn_id)
            if not st:
                st = {
                    "req": req,
                    "x2": "",
                    "inline": True,
                    "pending_inline": [],
                    "selecting": True,
                    "created_at": time.time(),
                }
                self.priv_x1_state[conn_id] = st
                start_selector = True
            st.setdefault("pending_inline", []).append(msg)
            x2 = st.get("x2", "")
            if x2:
                pending = list(st.get("pending_inline", []))
                st["pending_inline"] = []
            else:
                pending = []

        self.logger.info(f"[PRIV/INLINE_START] X1={self.name} got first IKE capsule from A={req}; DST hidden; CONN={conn_id}")
        if pending and x2:
            self._flush_priv_inline_to_x2(conn_id, pending, x2)
        if start_selector:
            cand_x2 = [u for u in capsules.keys() if u in USERS and u != self.name]
            threading.Thread(
                target=self._try_route_x2_priv_inline,
                args=(conn_id, req, cand_x2),
                daemon=True,
                name=f"priv-inline-x2-{self.name}-{conn_id}",
            ).start()

    def _try_route_x2_priv_inline(self, conn_id: str, req: str, cand_x2: List[str]):
        cand_x2 = self._ordered_route_candidates(cand_x2, "IKE_DEBUG_FORCE_X2", "X2")

        for x2 in cand_x2:
            self.logger.info(f"[PRIV/INLINE_START] X1={self.name} try X2={x2} for REQ={req}; DST hidden; CONN={conn_id}")
            if not self.ensure_session(x2, reason=f"PRIV INLINE X1->X2 CONN={conn_id} REQ={req}"):
                self.logger.warning(f"[PRIV/INLINE_START] cannot establish session to X2={x2}, trying next")
                self._mark_route_peer_bad(x2, f"cannot ensure session to X2={x2}")
                continue
            with self.lock:
                st = self.priv_x1_state.get(conn_id)
                if not st:
                    return
                st["x2"] = x2
                st["selecting"] = False
                pending = list(st.get("pending_inline", []))
                st["pending_inline"] = []
            self.logger.info(f"[PRIV/INLINE_START] choose X2={x2}; forwarding already captured IKE; REQ/DST hidden from X1 CONN={conn_id}")
            self._flush_priv_inline_to_x2(conn_id, pending, x2)
            return

        with self.lock:
            st = self.priv_x1_state.get(conn_id)
            if st:
                st["selecting"] = False
        self.logger.error(f"[PRIV/INLINE_START] cannot establish session to any X2 candidate CONN={conn_id}")
        self.send_error_back(conn_id, req, self.name, phase="INLINE_X2", code="NO_SESSION_X2", msg="cannot ensure any X2")

    def _flush_priv_inline_to_x2(self, conn_id: str, pending: List[dict], x2: str):
        if x2 not in self.sessions and not self.ensure_session(x2, reason=f"PRIV INLINE flush X1->X2 CONN={conn_id}"):
            self.logger.error(f"[PRIV/INLINE_START] cannot ensure X2={x2} for flush CONN={conn_id}")
            return
        for item in pending:
            capsules = item.get("capsules", {})
            capsule = capsules.get(x2)
            if not capsule:
                self.logger.warning(f"[PRIV/INLINE_START] no capsule for selected X2={x2} CONN={conn_id}")
                continue
            fwd = {"conn_id": conn_id, "x2": x2, "capsule": capsule, "inline": True}
            self.link_send(x2, T_PRIV_INLINE_X2, jdump(fwd), meta={"conn_id": conn_id, "mode": "priv-inline"})
            self.logger.info(f"[PRIV/INLINE_START] X1={self.name} forwarded selected sealed capsule to X2={x2}; DST hidden from X1 CONN={conn_id}")

    def handle_PRIV_INLINE_X2(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
            conn_id = msg.get("conn_id", "")
            x2 = msg.get("x2", "")
            capsule = msg.get("capsule", {})
        except Exception as e:
            self.logger.error(f"[PRIV/INLINE_X2] bad json from={peer}: {e}")
            return
        if not conn_id or not x2 or not capsule:
            self.logger.error(f"[PRIV/INLINE_X2] bad fields from={peer} CONN={conn_id} x2={x2}")
            return

        if self.name != x2:
            with self.lock:
                st = self.priv_x1_state.get(conn_id)
            if not st:
                self.logger.warning(f"[PRIV/INLINE_X2] X1 has no state CONN={conn_id}")
                return
            if st.get("x2") != x2:
                self.logger.warning(f"[PRIV/INLINE_X2] X1 state x2 mismatch CONN={conn_id} got={x2} expected={st.get('x2')}")
                return
            if x2 not in self.sessions and not self.ensure_session(x2, reason=f"PRIV INLINE forward X1->X2 CONN={conn_id}"):
                self.logger.error(f"[PRIV/INLINE_X2] cannot ensure X2={x2}")
                return
            self.link_send(x2, T_PRIV_INLINE_X2, plain, meta={"conn_id": conn_id, "mode": "priv-inline"})
            self.logger.info(f"[PRIV/INLINE_X2] X1={self.name} forwarded selected sealed capsule to X2={x2}; DST hidden from X1 CONN={conn_id}")
            return

        try:
            inner = self._open_seal_for_me(conn_id, capsule)
        except Exception as e:
            self.logger.error(f"[PRIV/INLINE_X2] capsule open fail from={peer} CONN={conn_id}: {e}")
            return
        with self.lock:
            st = self.priv_x2_state.get(conn_id)
            if not st:
                self.priv_x2_state[conn_id] = {
                    "x1": peer,
                    "created_at": time.time(),
                    "inline": True,
                }
            else:
                st["x1"] = st.get("x1") or peer
                st["inline"] = True
        self.logger.info(f"[PRIV/INLINE_X2] X2={self.name} opened selected capsule; B known only now, A locator still absent CONN={conn_id}")
        self._queue_priv_x2_inner(conn_id, inner, log_prefix="[PRIV/INLINE_X2]")

    def _ensure_and_priv_deliver(self, dst: str, deliver: dict, conn_id: str):
        self._send_priv_deliver_to_dst(dst, deliver, conn_id)

    def handle_PRIV_BKEY_REQ(self, peer: str, plain: bytes, meta: dict = None):
        try:
            msg = jload(plain)
            conn_id = msg.get("conn_id", "")
        except Exception as e:
            self.logger.error(f"[PRIV/BKEY_REQ] bad json from={peer}: {e}")
            return
        if not conn_id:
            self.logger.error("[PRIV/BKEY_REQ] missing conn_id")
            return
        if not self._ack_priv_control_once(peer, T_PRIV_BKEY_REQ, meta or {}, conn_id):
            return
        resp = self._prepare_priv_bkey_response(conn_id, peer)
        if peer not in self.sessions and not self.ensure_session(peer, reason=f"PRIV BKEY_RESP B->X2 CONN={conn_id}"):
            self.logger.error(f"[PRIV/BKEY_REQ] cannot ensure X2={peer} CONN={conn_id}")
            return
        self._link_send_mcc_reliable(
            peer,
            T_PRIV_BKEY_RESP,
            jdump(resp),
            meta={"conn_id": conn_id, "mode": "priv"},
            reason=f"BKEY_RESP B->X2 CONN={conn_id}",
            wait_ack=False,
        )
        self.logger.info(f"[PRIV/BKEY_REQ] B={self.name}->X2={peer} returned B pubkey; A still unknown here CONN={conn_id}")

    def handle_PRIV_BKEY_RESP(self, peer: str, plain: bytes, meta: dict = None):
        try:
            msg = jload(plain)
            conn_id = msg.get("conn_id", "")
            bke = msg.get("bke", "")
        except Exception as e:
            self.logger.error(f"[PRIV/BKEY_RESP] bad json from={peer}: {e}")
            return
        if not conn_id or not bke:
            self.logger.error("[PRIV/BKEY_RESP] bad fields")
            return
        if not self._ack_priv_control_once(peer, T_PRIV_BKEY_RESP, meta or {}, conn_id):
            return

        with self.lock:
            x2_state = self.priv_x2_state.get(conn_id)
            x1_state = self.priv_x1_state.get(conn_id)

        if x2_state and not x1_state:
            self._forward_priv_bkey_resp_as_x2(conn_id, msg)
            return

        if not x1_state:
            self.logger.warning(f"[PRIV/BKEY_RESP] no X1 state on {self.name} CONN={conn_id}")
            return

        req = x1_state.get("req", "")
        x2 = x1_state.get("x2", "")
        if req not in USERS or x2 not in USERS:
            self.logger.warning(f"[PRIV/BKEY_RESP] bad X1 state req={req} x2={x2} CONN={conn_id}")
            return

        try:
            seal = self._seal_x1b_locator(conn_id, bke, req)
        except Exception as e:
            self.logger.error(f"[PRIV/BKEY_RESP] X1 seal failed CONN={conn_id}: {e}")
            return

        if x2 == self.name:
            self.handle_PRIV_X1B_SEAL(self.name, jdump(seal))
            return
        if x2 not in self.sessions and not self.ensure_session(x2, reason=f"PRIV X1B_SEAL X1->X2 CONN={conn_id}"):
            self.logger.error(f"[PRIV/BKEY_RESP] cannot ensure X2={x2} CONN={conn_id}")
            return
        self._link_send_mcc_reliable(
            x2,
            T_PRIV_X1B_SEAL,
            jdump(seal),
            meta={"conn_id": conn_id, "mode": "priv"},
            reason=f"X1B_SEAL CONN={conn_id}",
            wait_ack=False,
        )
        self.logger.info(f"[PRIV/X1B] X1={self.name} sealed A={req} locator for hidden B pubkey via X2={x2}; X2 cannot open CONN={conn_id}")

    def handle_PRIV_X1B_SEAL(self, peer: str, plain: bytes, meta: dict = None):
        try:
            seal = jload(plain)
            conn_id = seal.get("conn_id", "")
        except Exception as e:
            self.logger.error(f"[PRIV/X1B] bad json from={peer}: {e}")
            return
        if not conn_id:
            self.logger.error("[PRIV/X1B] missing conn_id")
            return
        if not self._ack_priv_control_once(peer, T_PRIV_X1B_SEAL, meta or {}, conn_id):
            return
        with self.lock:
            st = self.priv_x2_state.get(conn_id)
            if st:
                st["x1b_seal"] = seal
        if not st:
            self.logger.warning(f"[PRIV/X1B] X2={self.name} has no state CONN={conn_id}")
            return
        self.logger.info(f"[PRIV/X1B] X2={self.name} received opaque X1-B seal from {peer}; A locator remains hidden from X2 CONN={conn_id}")
        self._flush_priv_deliveries(conn_id)

    def handle_PRIV_DELIVER(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
            conn_id = msg.get("conn_id", "")
            sealed = msg.get("x1b_seal", {})
            opened = self._open_x1b_locator_for_me(conn_id, sealed)
            payload = bytes.fromhex(msg.get("ike_payload", ""))
        except Exception as e:
            self.logger.error(f"[PRIV/DELIVER] bad/seal fail from={peer}: {e}")
            return

        src = opened.get("src", "")
        if src not in USERS:
            self.logger.error(f"[PRIV/DELIVER] bad endpoint src={src} dst={self.name} on {self.name}")
            return

        route = OverlayRoute(
            conn_id=conn_id,
            src=src,
            dst=self.name,
            x1="",
            x2=peer,
            created_at=time.time(),
            privacy=True,
            ab_pub=msg.get("a_to_b_ke", ""),
            inline=bool(msg.get("inline", False)),
        )
        self._cache_route(route)
        meta = {
            "kind": "ike",
            "privacy": True,
            "inline": bool(msg.get("inline", False)),
            "conn_id": conn_id,
            "src": src,
            "dst": self.name,
            "x1": "",
            "x2": peer,
            "dir": "fwd",
            "idx": 3,
            "phase": "REAL_IKE_PRIV",
            "ike_src_ip": opened.get("ike_src_ip", USERS[src]["ip"]),
            "ike_src_port": int(opened.get("ike_src_port", msg.get("udp_port", 500))),
            "ike_dst_ip": msg.get("ike_dst_ip", USERS[self.name]["ip"]),
            "ike_dst_port": int(msg.get("ike_dst_port", msg.get("udp_port", 500))),
            "udp_port": int(msg.get("udp_port", 500)),
            "ab_pub": msg.get("a_to_b_ke", ""),
        }
        self.logger.info(f"[IKE-OVERLAY/PRIV] ARRIVE B={self.name} from X2={peer}; A locator opened from X1-B seal only at B; CONN={conn_id}")
        self.deliver_ike_to_local_strongswan(payload, meta)

    def handle_PRIV_BACK(self, peer: str, plain: bytes):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[PRIV/BACK] bad json from={peer}: {e}")
            return
        conn_id = msg.get("conn_id", "")
        sealed_a = msg.get("sealed_a", {})
        if not conn_id or not sealed_a:
            self.logger.error("[PRIV/BACK] bad fields")
            return

        # If this daemon is currently the X2 role, it must forward the reverse
        # bundle to X1 first. This preserves physical paths such as A-X-A-B:
        # B->A(X2)->X1->A(final), instead of opening at A too early.
        with self.lock:
            x2_state = self.priv_x2_state.get(conn_id)
            x1_state = self.priv_x1_state.get(conn_id)
        if x2_state and peer != x2_state.get("x1"):
            nxt = x2_state.get("x1")
            if not nxt or nxt == self.name:
                self.logger.warning(f"[PRIV/BACK] bad X2 reverse next={nxt} on {self.name} CONN={conn_id}")
                return
            if nxt not in self.sessions and not self.ensure_session(nxt, reason=f"PRIV reverse X2->X1 CONN={conn_id}"):
                self.logger.error(f"[PRIV/BACK] cannot ensure X1={nxt}")
                return
            fwd_msg = dict(msg)
            fwd_msg["x2"] = self.name
            fwd_msg["x1"] = nxt
            if x2_state.get("inline"):
                fwd_msg["inline"] = True
            self.link_send(nxt, T_PRIV_BACK, jdump(fwd_msg), meta={"conn_id": conn_id, "mode": "priv"})
            self.logger.info(f"[PRIV/BACK] X2={self.name}->{nxt} forwarded sealed reverse bundle CONN={conn_id}")
            return

        with self.lock:
            has_ab_state = conn_id in self.priv_ab_state
        if (sealed_a.get("mode") == "x25519" and has_ab_state) or sealed_a.get("to") == self.name:
            try:
                opened = self._open_back_for_a(conn_id, sealed_a)
                payload = bytes.fromhex(opened.get("ike_payload", ""))
            except Exception as e:
                self.logger.error(f"[PRIV/BACK] final open fail CONN={conn_id}: {e}")
                return
            meta_x1 = msg.get("x1", "")
            meta_x2 = msg.get("x2", "")
            if x2_state and peer == x2_state.get("x1"):
                # In routes like A-B-A-B the initiator is also X2.  The B->A
                # reverse hop arrives directly from X1, so infer X1/X2 from
                # the local X2 state instead of waiting for a forwarded header.
                meta_x1 = meta_x1 or x2_state.get("x1", "")
                meta_x2 = meta_x2 or self.name
            meta = {
                "kind": "ike",
                "privacy": True,
                "conn_id": conn_id,
                "src": opened.get("src", self.name),
                "dst": opened.get("dst", ""),
                "x1": meta_x1,
                "x2": meta_x2 or peer,
                "dir": "back",
                "idx": 3,
                "phase": "REAL_IKE_PRIV",
                "inline": bool(msg.get("inline", False)),
                "ike_src_ip": opened.get("ike_src_ip", ""),
                "ike_src_port": int(opened.get("ike_src_port", 500)),
                "ike_dst_ip": opened.get("ike_dst_ip", USERS[self.name]["ip"]),
                "ike_dst_port": int(opened.get("ike_dst_port", 500)),
                "udp_port": int(opened.get("udp_port", 500)),
            }
            if meta["inline"] and meta["x1"] and meta["x2"]:
                self.logger.info(
                    f"[IKE-ROUTE/PRIV] READY {meta['src']}->{meta['x1']}->X2({meta['x2']})->DST(hidden until X2/B) CONN={conn_id}"
                )
            self._clear_mcc_ike_pending_for_dst(meta.get("dst", ""), f"reverse IKE response CONN={conn_id}")
            self.logger.info(f"[IKE-OVERLAY/PRIV] ARRIVE A={self.name} reverse from {peer}; B opened only at A; CONN={conn_id}")
            self.deliver_ike_to_local_strongswan(payload, meta)
            return

        fwd_plain = plain
        if x2_state and x2_state.get("x1"):
            nxt = x2_state.get("x1")
        elif x1_state and x1_state.get("req"):
            nxt = x1_state.get("req")
            try:
                fwd_msg = dict(msg)
                fwd_msg["x1"] = fwd_msg.get("x1") or self.name
                if x1_state.get("x2"):
                    fwd_msg["x2"] = fwd_msg.get("x2") or x1_state.get("x2")
                if x1_state.get("inline"):
                    fwd_msg["inline"] = True
                fwd_plain = jdump(fwd_msg)
            except Exception:
                fwd_plain = plain
        else:
            self.logger.warning(f"[PRIV/BACK] no reverse state on {self.name} CONN={conn_id}")
            return
        if not nxt or nxt == self.name:
            self.logger.warning(f"[PRIV/BACK] bad next hop={nxt} on {self.name} CONN={conn_id}")
            return
        if nxt not in self.sessions and not self.ensure_session(nxt, reason=f"PRIV reverse CONN={conn_id}"):
            self.logger.error(f"[PRIV/BACK] cannot ensure next={nxt}")
            return
        self.link_send(nxt, T_PRIV_BACK, fwd_plain, meta={"conn_id": conn_id, "mode": "priv"})
        self.logger.info(f"[PRIV/BACK] {self.name}->{nxt} forwarded sealed reverse bundle CONN={conn_id}")

    # =========================
    # Real IKE capture/proxy API
    # =========================

    def start_ike_proxy(self):
        if IkeProxy is None:
            raise RuntimeError("ike_proxy.py is unavailable or failed to import")
        if self.ike_proxy is None:
            self.ike_proxy = IkeProxy(self)
            self.ike_proxy.start()

    def _route_key(self, src: str, dst: str) -> str:
        return f"{src}>{dst}"

    def _is_inline_pending(self, route: OverlayRoute) -> bool:
        return bool(route.privacy and route.inline and not route.x2)

    def _mark_route_peer_bad(self, peer: str, reason: str):
        if not peer or peer == self.name:
            return
        until = time.time() + max(0.0, IKE_ROUTE_COOLDOWN_S)
        with self.lock:
            self.route_cooldowns[peer] = until
            self.route_failure_counts[peer] = self.route_failure_counts.get(peer, 0) + 1
            count = self.route_failure_counts[peer]
        self.logger.warning(
            f"[ROUTE-HEALTH] peer={peer} cooldown={IKE_ROUTE_COOLDOWN_S:.1f}s "
            f"failures={count} reason={reason}"
        )

    def _drop_conn_state_by_id(self, conn_id: str):
        with self.lock:
            st = self.conns.pop(conn_id, None)
            self.priv_ab_state.pop(conn_id, None)
            self.priv_x2_pub.pop(conn_id, None)
            self.okx2_data.pop(conn_id, None)
            self.okx2_x2name.pop(conn_id, None)
            ev = self.okx2_ev.pop(conn_id, None)
        if ev:
            ev.set()
        if st and st.done_event:
            st.done_event.set()

    def _drop_route_state(self, route: OverlayRoute, reason: str, penalize_x1: bool = False):
        self._drop_conn_state_by_id(route.conn_id)
        if penalize_x1:
            self._mark_route_peer_bad(route.x1, reason)

    def _drop_cached_route_by_conn(self, conn_id: str, reason: str, penalize_x1: bool = True) -> bool:
        dropped = None
        with self.ike_route_lock:
            for key, route in list(self.ike_routes.items()):
                if route.conn_id == conn_id:
                    dropped = self.ike_routes.pop(key)
                    break
        if not dropped:
            return False
        self._drop_route_state(dropped, reason, penalize_x1=penalize_x1)
        self.logger.warning(
            f"[IKE-ROUTE] dropped route {dropped.src}->{dropped.x1}->{dropped.x2 or '?'}->{dropped.dst} "
            f"CONN={conn_id} reason={reason}"
        )
        return True

    def _healthy_route_candidates(self, candidates: List[str], role: str) -> List[str]:
        now = time.time()
        with self.lock:
            cooldowns = dict(self.route_cooldowns)
        healthy = [u for u in candidates if cooldowns.get(u, 0.0) <= now]
        if healthy and len(healthy) < len(candidates):
            skipped = [u for u in candidates if u not in healthy]
            self.logger.info(f"[ROUTE-HEALTH] skip cooldown {role} candidates={skipped}")
        return healthy or list(candidates)

    def _choose_route_candidate(self, candidates: List[str], env_name: str, role: str) -> str:
        if not candidates:
            return ""
        forced = os.environ.get(env_name, "").strip()
        healthy = self._healthy_route_candidates(candidates, role)
        if forced in candidates:
            if forced in healthy:
                return forced
            if healthy:
                self.logger.warning(f"[ROUTE-HEALTH] forced {role}={forced} is cooling down; selecting healthy peer")
        pool = list(healthy)
        random.shuffle(pool)
        return pool[0]

    def _ordered_route_candidates(self, candidates: List[str], env_name: str, role: str) -> List[str]:
        unique = list(dict.fromkeys(candidates))
        if not unique:
            return []
        forced = os.environ.get(env_name, "").strip()
        healthy = self._healthy_route_candidates(unique, role)
        ordered: List[str] = []
        if forced in healthy:
            ordered.append(forced)
        elif forced in unique and healthy:
            self.logger.warning(f"[ROUTE-HEALTH] forced {role}={forced} is cooling down; selecting healthy peer")

        pool = [u for u in healthy if u not in ordered]
        random.shuffle(pool)
        ordered.extend(pool)

        if not ordered:
            fallback = [u for u in unique if u not in ordered]
            random.shuffle(fallback)
            ordered.extend(fallback)
        return ordered

    def _cache_route(self, route: OverlayRoute) -> None:
        with self.ike_route_lock:
            self.ike_routes[self._route_key(route.src, route.dst)] = route

    def _get_cached_route(self, src: str, dst: str) -> Optional[OverlayRoute]:
        dropped = None
        drop_reason = ""
        penalize = False
        with self.ike_route_lock:
            key = self._route_key(src, dst)
            route = self.ike_routes.get(key)
            if not route:
                return None
            age = time.time() - route.created_at
            if age > IKE_ROUTE_CACHE_TTL_S:
                self.ike_routes.pop(key, None)
                dropped = route
                drop_reason = f"route TTL expired after {age:.3f}s"
            elif self._is_inline_pending(route) and age > IKE_INLINE_ROUTE_TIMEOUT_S:
                self.ike_routes.pop(key, None)
                dropped = route
                drop_reason = f"inline route not READY after {age:.3f}s"
                penalize = True
            else:
                return route
        if dropped:
            self._drop_route_state(dropped, drop_reason, penalize_x1=penalize)
            self.logger.warning(
                f"[IKE-ROUTE] invalidated {dropped.src}->{dropped.x1}->{dropped.x2 or '?'}->{dropped.dst} "
                f"CONN={dropped.conn_id} reason={drop_reason}"
            )
        return None

    def _make_route_conn_state(self, conn_id: str, dst: str, x1: str) -> ConnState:
        ok_ev = threading.Event()
        done_ev = threading.Event()
        st = ConnState(
            conn_id=conn_id,
            src=self.name,
            dst=dst,
            x1=x1,
            x2="",
            ike_init_len=0,
            ike_auth_len=0,
            retries_left=0,
            okx2_event=ok_ev,
            done_event=done_ev,
        )
        with self.lock:
            self.conns[conn_id] = st
            self.okx2_ev[conn_id] = ok_ev
            self.okx2_data.pop(conn_id, None)
            self.okx2_x2name.pop(conn_id, None)
            self.priv_x2_pub.pop(conn_id, None)
        return st

    def _cleanup_unselected_mcc_branches(self, branches: List[dict], selected_conn_id: str) -> None:
        for branch in branches:
            conn_id = branch.get("conn_id", "")
            if conn_id and conn_id != selected_conn_id:
                self._drop_conn_state_by_id(conn_id)

    def _build_overlay_route_mcc(self, dst: str) -> OverlayRoute:
        """Build A->X1->X2->B by full MCC cascade before real IKE.

        A fans out to several X1 candidates. Each X1 fans out to several X2
        candidates. B receives equivalent MCC_OFFER start copies and accepts
        exactly one. The accepted branch is then used for privacy-inline IKE.
        """
        cached = self._get_cached_route(self.name, dst)
        if cached:
            return cached
        if dst not in USERS:
            raise RuntimeError(f"unknown IKE dst user {dst}")
        if dst == self.name:
            raise RuntimeError("cannot build MCC overlay route to self")

        cand_x1 = [u for u in ACTIVE_USERS if u != self.name]
        if not cand_x1:
            raise RuntimeError("no X1 candidates for MCC overlay route")

        ordered_x1 = self._ordered_route_candidates(cand_x1, "IKE_DEBUG_FORCE_X1", "X1")
        x1_fanout = max(1, min(IKE_MCC_X1_FANOUT, len(ordered_x1)))
        x2_fanout = max(1, IKE_MCC_X2_FANOUT)
        mcc_session_id = secrets.token_hex(8)
        accept_ev = threading.Event()
        sent_x1 = 0
        last_error = ""
        x1_plans: List[Tuple[int, str, List[str], int]] = []
        total_possible = 0
        for x1_index, x1 in enumerate(ordered_x1[:x1_fanout], start=1):
            x2_candidates = [u for u in ACTIVE_USERS if u != x1]
            ordered_x2 = self._ordered_route_candidates(x2_candidates, "IKE_DEBUG_FORCE_X2", "X2")
            effective_x2 = min(x2_fanout, len(ordered_x2))
            if effective_x2 <= 0:
                continue
            x1_plans.append((x1_index, x1, ordered_x2, effective_x2))
            total_possible += effective_x2

        with self.lock:
            self.mcc_accept_ev[mcc_session_id] = accept_ev
            self.mcc_accept_data.pop(mcc_session_id, None)

        try:
            self.logger.info(
                f"[MCC] CASCADE START session={mcc_session_id} A={self.name} DST(hidden from X1) "
                f"x1_fanout={x1_fanout} x2_fanout={x2_fanout} "
                f"planned_branches={total_possible} x1_candidates={[p[1] for p in x1_plans]}"
            )

            for x1_index, x1, ordered_x2, effective_x2 in x1_plans:
                branches: List[dict] = []
                for x2_index, x2 in enumerate(ordered_x2, start=1):
                    conn_id = f"{mcc_session_id}{x1_index:02x}{x2_index:02x}"
                    branch_id = f"x{x1_index}.y{x2_index}"
                    capsule = self._seal_for_user(x2, conn_id, {
                        "mcc_session_id": mcc_session_id,
                        "conn_id": conn_id,
                        "branch_id": branch_id,
                        "dst": dst,
                        "x1": x1,
                        "x2": x2,
                        "created_at": time.time(),
                    })
                    branches.append({
                        "conn_id": conn_id,
                        "branch_id": branch_id,
                        "x2": x2,
                        "capsule": capsule,
                    })

                if not self.ensure_session(x1, reason=f"MCC cascade A->X1 session={mcc_session_id} X1={x1}"):
                    last_error = f"cannot ensure session to X1={x1}"
                    self._mark_route_peer_bad(x1, last_error)
                    continue

                msg = {
                    "mcc_session_id": mcc_session_id,
                    "req": self.name,
                    "x1": x1,
                    "x1_index": x1_index,
                    "x1_fanout": x1_fanout,
                    "x2_fanout": x2_fanout,
                    "total_possible": total_possible,
                    "branches": branches,
                    "expires_at": time.time() + max(0.1, IKE_MCC_ROUTE_TIMEOUT_S),
                }
                self.link_send(x1, T_MCC_START, jdump(msg), meta={"mcc_session_id": mcc_session_id})
                sent_x1 += 1
                self.logger.info(
                    f"[MCC] A->{x1} sent MCC_START session={mcc_session_id} "
                    f"x1_branch={x1_index}/{x1_fanout} x2_candidates={len(branches)} x2_fanout={effective_x2}; DST hidden from X1"
                )

            if sent_x1 <= 0:
                raise RuntimeError(f"cannot build MCC cascade route {self.name}->{dst}: {last_error or 'no X1 branch sent'}")
            if not accept_ev.wait(max(0.1, IKE_MCC_ROUTE_TIMEOUT_S)):
                raise RuntimeError(f"cannot build MCC cascade route {self.name}->{dst}: timeout waiting MCC_ACCEPT")

            with self.lock:
                selected = dict(self.mcc_accept_data.get(mcc_session_id) or {})
            conn_id = selected.get("conn_id", "")
            x1 = selected.get("x1", "")
            x2 = selected.get("x2", "")
            branch_id = selected.get("branch_id", "")
            if not conn_id or x1 not in USERS or x2 not in USERS:
                raise RuntimeError(f"cannot build MCC cascade route {self.name}->{dst}: bad MCC_ACCEPT {selected}")

            route = OverlayRoute(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2=x2,
                created_at=time.time(),
                privacy=True,
                inline=True,
                mcc_session_id=mcc_session_id,
                mcc_branch_id=branch_id,
                mcc_fanout=int(selected.get("total_possible") or total_possible or 0),
            )
            self._cache_route(route)
            self._ensure_priv_ab_pub(conn_id, dst)
            self.logger.info(
                f"[MCC] CASCADE SELECT session={mcc_session_id} branch={branch_id} "
                f"route={route.src}->{route.x1}->{route.x2}->{route.dst} "
                f"branches={route.mcc_fanout} CONN={route.conn_id}"
            )
            return route
        finally:
            with self.lock:
                self.mcc_accept_ev.pop(mcc_session_id, None)
                self.mcc_accept_data.pop(mcc_session_id, None)

    def handle_MCC_START(self, peer: str, plain: bytes, meta: dict = None):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[MCC/START] bad json from={peer}: {e}")
            return
        meta = meta or {}
        mcc_session_id = msg.get("mcc_session_id", "")
        req = msg.get("req", "")
        branches = msg.get("branches", [])
        x2_fanout = int(msg.get("x2_fanout", IKE_MCC_X2_FANOUT))
        if not mcc_session_id or req not in USERS or not isinstance(branches, list):
            self.logger.error(f"[MCC/START] bad fields from={peer} session={mcc_session_id}")
            return
        if msg.get("x1") and msg.get("x1") != self.name:
            self.logger.warning(f"[MCC/START] wrong X1 target={msg.get('x1')} on {self.name}")
            return

        branch_conn_ids = sorted(str(branch.get("conn_id", "")) for branch in branches if branch.get("conn_id"))
        ack_branch_id = ""
        if branches and isinstance(branches[0], dict):
            ack_branch_id = str(branches[0].get("branch_id", "") or "")
        self._send_mcc_ack(
            peer,
            T_MCC_START,
            str(meta.get("delivery_id", "") or ""),
            mcc_session_id=mcc_session_id,
            conn_id=branch_conn_ids[0] if len(branch_conn_ids) == 1 else "",
            branch_id=ack_branch_id,
        )
        start_key_src = f"{mcc_session_id}:{self.name}:{','.join(branch_conn_ids)}"
        start_key = hashlib.sha256(start_key_src.encode("utf-8")).hexdigest()
        if not self._mark_mcc_once(self.mcc_start_seen, start_key, IKE_MCC_ROUTE_TIMEOUT_S + 30.0):
            self.logger.info(
                f"[MCC/START] X1={self.name} ignored duplicate reliable MCC_START "
                f"session={mcc_session_id} copies={len(branches)}"
            )
            return

        branches_by_x2: Dict[str, List[dict]] = {}
        for branch in branches:
            x2 = branch.get("x2", "")
            if x2 in USERS and x2 != self.name:
                branches_by_x2.setdefault(x2, []).append(branch)
        ordered_x2 = self._ordered_route_candidates(list(branches_by_x2.keys()), "IKE_DEBUG_FORCE_X2", "X2")
        selected_x2 = ordered_x2[:max(1, min(x2_fanout, len(ordered_x2)))]
        self.logger.info(
            f"[MCC/START] X1={self.name} got session={mcc_session_id} from A={req}; "
            f"DST hidden; branching to X2={selected_x2} copies={len(branches)}"
        )

        for x2 in selected_x2:
            threading.Thread(
                target=self._send_mcc_start_x2_group,
                args=(
                    mcc_session_id,
                    req,
                    x2,
                    list(branches_by_x2.get(x2, [])),
                    int(msg.get("total_possible", 0) or 0),
                    bool(msg.get("mcc_carry_ike", False)),
                ),
                daemon=True,
                name=f"mcc-x1-{self.name}-to-{x2}-{mcc_session_id}",
            ).start()

    def _send_mcc_start_x2_group(self, mcc_session_id: str, req: str, x2: str,
                                 branches: List[dict], total_possible: int,
                                 mcc_carry_ike: bool):
        if not branches:
            return
        if not self.ensure_session(x2, reason=f"MCC X1->X2 session={mcc_session_id} x2={x2}"):
            self.logger.warning(f"[MCC/START] cannot ensure X2={x2}, branches skipped")
            self._mark_route_peer_bad(x2, f"MCC cannot ensure X2={x2}")
            return

        sent = 0
        for branch in branches:
            conn_id = branch.get("conn_id", "")
            branch_id = branch.get("branch_id", "")
            x1b_seal_id = branch.get("x1b_seal_id") or self._mcc_x1b_seal_id(mcc_session_id, branch_id, conn_id)
            capsule = branch.get("capsule")
            if not conn_id or not capsule:
                continue

            with self.lock:
                self.priv_x1_state[conn_id] = {
                    "req": req,
                    "x2": x2,
                    "inline": True,
                    "mcc": True,
                    "mcc_session_id": mcc_session_id,
                    "branch_id": branch_id,
                    "x1b_seal_id": x1b_seal_id,
                    "created_at": time.time(),
                }
                self.priv_x1_state.setdefault(x1b_seal_id, {
                    "req": req,
                    "x2": x2,
                    "inline": True,
                    "mcc": True,
                    "mcc_session_id": mcc_session_id,
                    "branch_id": f"{branch_id.rsplit('.', 1)[0]}.*" if "." in branch_id else branch_id,
                    "x1b_seal_group": True,
                    "created_at": time.time(),
                })

            fwd = {
                "mcc_session_id": mcc_session_id,
                "conn_id": conn_id,
                "branch_id": branch_id,
                "x1b_seal_id": x1b_seal_id,
                "x1": self.name,
                "x2": x2,
                "total_possible": int(total_possible or 0),
                "mcc_carry_ike": bool(mcc_carry_ike),
                "capsule": capsule,
            }
            self._link_send_mcc_reliable(
                x2,
                T_MCC_X2,
                jdump(fwd),
                meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id},
                reason=f"MCC_X2 session={mcc_session_id} branch={branch_id}",
            )
            sent += 1
            self.logger.info(
                f"[MCC/START] X1={self.name}->X2={x2} branch={branch_id} "
                f"session={mcc_session_id}; DST still hidden from X1"
            )
        self.logger.info(
            f"[MCC/START] X1={self.name}->X2={x2} sent_group={sent}/{len(branches)} "
            f"session={mcc_session_id}"
        )

    def handle_MCC_X2(self, peer: str, plain: bytes, meta: dict = None):
        meta = meta or {}
        try:
            msg = jload(plain)
            conn_id = msg.get("conn_id", "")
            capsule = msg.get("capsule", {})
            inner = self._open_seal_for_me(conn_id, capsule)
        except Exception as e:
            self.logger.error(f"[MCC/X2] bad capsule from={peer}: {e}")
            return
        mcc_session_id = inner.get("mcc_session_id", msg.get("mcc_session_id", ""))
        branch_id = inner.get("branch_id", msg.get("branch_id", ""))
        x1b_seal_id = inner.get("x1b_seal_id", msg.get("x1b_seal_id", "")) or self._mcc_x1b_seal_id(mcc_session_id, branch_id, conn_id)
        dst = inner.get("dst", "")
        if dst not in USERS:
            self.logger.error(f"[MCC/X2] unknown dst={dst} CONN={conn_id}")
            return

        self._send_mcc_ack(
            peer,
            T_MCC_X2,
            str(meta.get("delivery_id", "") or ""),
            mcc_session_id=mcc_session_id,
            conn_id=conn_id,
            branch_id=branch_id,
        )
        if not self._mark_mcc_once(self.mcc_x2_seen, conn_id, IKE_MCC_ROUTE_TIMEOUT_S + 30.0):
            self.logger.info(
                f"[MCC/X2] X2={self.name} ignored duplicate reliable MCC_X2 "
                f"branch={branch_id} session={mcc_session_id} CONN={conn_id}"
            )
            return
        with self.lock:
            self.priv_x2_state[conn_id] = {
                "x1": peer,
                "created_at": time.time(),
                "inline": True,
                "mcc": True,
                "mcc_session_id": mcc_session_id,
                "branch_id": branch_id,
                "x1b_seal_id": x1b_seal_id,
                "dst": dst,
            }

        if inner.get("mcc_carry_ike") and inner.get("ike_payload"):
            self.logger.info(
                f"[MCC/IKE] X2={self.name} opened IKE copy branch={branch_id} "
                f"session={mcc_session_id}; B known only at X2, A locator absent CONN={conn_id}"
            )
            self._queue_mcc_x2_ike_offer(conn_id, inner, int(msg.get("total_possible", 0) or 0))
            return

        offer = {
            "mcc_session_id": mcc_session_id,
            "conn_id": conn_id,
            "branch_id": branch_id,
            "x1b_seal_id": x1b_seal_id,
            "x2": self.name,
            "dst": dst,
            "total_possible": int(msg.get("total_possible", 0) or 0),
        }
        if dst == self.name:
            self.logger.info(f"[MCC/X2] X2 is B on {self.name}; local offer branch={branch_id} session={mcc_session_id}")
            self.handle_MCC_OFFER(self.name, jdump(offer))
            return
        if not self.ensure_session(dst, reason=f"MCC X2->B session={mcc_session_id} branch={branch_id}"):
            self.logger.warning(f"[MCC/X2] cannot ensure B={dst}, branch={branch_id} skipped")
            self._mark_route_peer_bad(dst, f"MCC cannot ensure B={dst}")
            return
        self._link_send_mcc_reliable(
            dst,
            T_MCC_OFFER,
            jdump(offer),
            meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id},
            reason=f"MCC_OFFER session={mcc_session_id} branch={branch_id}",
            wait_ack=False,
        )
        self.logger.info(f"[MCC/X2] X2={self.name}->B={dst} sent equivalent start copy branch={branch_id} session={mcc_session_id}; A hidden from X2")

    def _deliver_selected_mcc_ike_to_local(self, peer: str, msg: dict) -> bool:
        conn_id = msg.get("conn_id", "")
        mcc_session_id = msg.get("mcc_session_id", "")
        branch_id = msg.get("branch_id", "")
        x1b_seal_id = msg.get("x1b_seal_id") or msg.get("x1b_seal", {}).get("conn_id", "") or conn_id
        try:
            opened = self._open_x1b_locator_for_me(x1b_seal_id, msg.get("x1b_seal", {}))
            payload = bytes.fromhex(msg.get("ike_payload", ""))
        except Exception as e:
            self.logger.error(
                f"[MCC/IKE] B={self.name} cannot open selected IKE copy "
                f"branch={branch_id} CONN={conn_id} seal={x1b_seal_id}: {e}"
            )
            return False

        src = opened.get("src", "")
        if src not in USERS:
            self.logger.error(f"[MCC/IKE] B={self.name} bad selected source src={src} branch={branch_id} CONN={conn_id}")
            return False

        route = OverlayRoute(
            conn_id=conn_id,
            src=src,
            dst=self.name,
            x1="",
            x2=peer,
            created_at=time.time(),
            privacy=True,
            ab_pub=msg.get("a_to_b_ke", ""),
            inline=True,
            mcc_session_id=mcc_session_id,
            mcc_branch_id=branch_id,
            mcc_fanout=int(msg.get("total_possible", 0) or 0),
        )
        self._cache_route(route)
        meta = {
            "kind": "ike",
            "privacy": True,
            "inline": True,
            "conn_id": conn_id,
            "src": src,
            "dst": self.name,
            "x1": "",
            "x2": peer,
            "dir": "fwd",
            "idx": 3,
            "phase": "REAL_IKE_MCC",
            "ike_src_ip": opened.get("ike_src_ip", USERS[src]["ip"]),
            "ike_src_port": int(opened.get("ike_src_port", msg.get("udp_port", 500))),
            "ike_dst_ip": msg.get("ike_dst_ip", USERS[self.name]["ip"]),
            "ike_dst_port": int(msg.get("ike_dst_port", msg.get("udp_port", 500))),
            "udp_port": int(msg.get("udp_port", 500)),
            "ab_pub": msg.get("a_to_b_ke", ""),
            "mcc_session_id": mcc_session_id,
            "mcc_branch_id": branch_id,
            "mcc_fanout": int(msg.get("total_possible", 0) or 0),
        }
        if msg.get("payload_kind", "ike") == "control":
            request_id = str(msg.get("control_request_id", ""))
            if not request_id:
                self.logger.error(
                    f"[MCC/CONTROL] selected payload has no request id CONN={conn_id}"
                )
                return False
            threading.Thread(
                target=self._deliver_mcc_control_to_service,
                args=(route, payload, request_id),
                daemon=True,
                name=f"mcc-control-deliver-{self.name}-{request_id[:12]}",
            ).start()
            self.logger.info(
                f"[MCC/CONTROL] B={self.name} accepted selected request={request_id} "
                f"branch={branch_id} from X2={peer} session={mcc_session_id} "
                f"copies={msg.get('total_possible', 0)} len={len(payload)} CONN={conn_id}"
            )
            return True
        self.logger.info(
            f"[MCC/IKE] B={self.name} injects selected IKE_SA_INIT copy "
            f"branch={branch_id} from X2={peer} session={mcc_session_id} "
            f"copies={msg.get('total_possible', 0)} len={len(payload)} CONN={conn_id}"
        )
        self.deliver_ike_to_local_strongswan(payload, meta)
        return True

    def _deliver_mcc_control_to_service(
            self, route: OverlayRoute, payload: bytes, request_id: str):
        response_base64 = ""
        error = ""
        ok = False
        try:
            with socket.create_connection(
                (MCC_CONTROL_DELIVERY_HOST, int(MCC_CONTROL_DELIVERY_PORT)),
                timeout=float(MCC_CONTROL_DELIVERY_TIMEOUT_S),
            ) as client:
                client.settimeout(float(MCC_CONTROL_DELIVERY_TIMEOUT_S))
                client.sendall(payload + b"\n")
                chunks = bytearray()
                while len(chunks) <= 1024 * 1024:
                    chunk = client.recv(8192)
                    if not chunk:
                        break
                    chunks.extend(chunk)
                    if b"\n" in chunk:
                        break
            response = bytes(chunks).split(b"\n", 1)[0].strip()
            if not response:
                raise RuntimeError("destination service returned an empty response")
            if len(response) > 1024 * 1024:
                raise RuntimeError("destination service response exceeded 1 MiB")
            response_base64 = base64.b64encode(response).decode("ascii")
            ok = True
        except Exception as e:
            error = f"destination_service_failed:{e}"

        wrapped = MCC_CONTROL_RESPONSE_MAGIC + jdump({
            "request_id": request_id,
            "ok": ok,
            "response_base64": response_base64,
            "error": error,
        })
        try:
            self._send_priv_ike_back(
                route,
                wrapped,
                USERS[self.name]["ip"],
                0,
                USERS[route.src]["ip"],
                0,
                0,
            )
            self.logger.info(
                f"[MCC/CONTROL] B={self.name} returned request={request_id} "
                f"ok={int(ok)} response_bytes={len(response_base64)} "
                f"CONN={route.conn_id}"
            )
        except Exception as e:
            self.logger.error(
                f"[MCC/CONTROL] cannot return request={request_id} "
                f"CONN={route.conn_id}: {e}"
            )

    def handle_MCC_OFFER(self, peer: str, plain: bytes, meta: dict = None):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[MCC/OFFER] bad json from={peer}: {e}")
            return
        meta = meta or {}
        mcc_session_id = msg.get("mcc_session_id", "")
        conn_id = msg.get("conn_id", "")
        branch_id = msg.get("branch_id", "")
        if not mcc_session_id or not conn_id:
            self.logger.error(f"[MCC/OFFER] bad fields from={peer}")
            return

        self._send_mcc_ack(
            peer,
            T_MCC_OFFER,
            str(meta.get("delivery_id", "") or ""),
            mcc_session_id=mcc_session_id,
            conn_id=conn_id,
            branch_id=branch_id,
        )
        offer = {"peer": peer, "msg": dict(msg), "conn_id": conn_id, "branch_id": branch_id}
        if IKE_MCC_WAIT_ALL_COPIES or IKE_MCC_ACCEPT_WINDOW_S > 0 or IKE_MCC_ADAPTIVE_ACCEPT:
            self._queue_MCC_OFFER(mcc_session_id, offer)
            return

        self._accept_MCC_offer(mcc_session_id, offer)

    def _queue_MCC_OFFER(self, mcc_session_id: str, offer: dict):
        conn_id = offer.get("conn_id", "")
        branch_id = offer.get("branch_id", "")
        msg = dict(offer.get("msg", {}))
        expected = max(0, int(msg.get("total_possible", 0) or 0))
        if IKE_MCC_WAIT_ALL_COPIES and expected > 0:
            wait_s = max(0.1, IKE_MCC_ROUTE_TIMEOUT_S)
        elif IKE_MCC_ADAPTIVE_ACCEPT:
            wait_s = max(0.1, IKE_MCC_ROUTE_TIMEOUT_S)
        else:
            wait_s = IKE_MCC_ACCEPT_WINDOW_S if IKE_MCC_ACCEPT_WINDOW_S > 0 else max(0.1, IKE_MCC_ROUTE_TIMEOUT_S)
        queued = 0
        start_timer = False
        start_quiet_timer = False
        quiet_timer = None
        pending_to_select: List[dict] = []
        select_reason = ""
        timer_to_cancel = None
        quiet_timer_to_cancel = None
        with self.lock:
            selected = self.mcc_b_selected.get(mcc_session_id)
            if selected:
                if selected != conn_id:
                    reserve = self.mcc_b_reserve.setdefault(mcc_session_id, [])
                    if not any(item.get("conn_id") == conn_id for item in reserve):
                        reserve.append(offer)
                        self.logger.info(
                            f"[MCC/OFFER] B={self.name} reserved late start copy branch={branch_id} "
                            f"CONN={conn_id}; selected={selected} reserve={len(reserve)} session={mcc_session_id}"
                        )
                    else:
                        self.logger.info(
                            f"[MCC/OFFER] B={self.name} ignored duplicate late reserve branch={branch_id} "
                            f"CONN={conn_id}; selected={selected} session={mcc_session_id}"
                        )
                else:
                    self.logger.info(
                        f"[MCC/OFFER] B={self.name} ignored duplicate selected copy branch={branch_id} "
                        f"CONN={conn_id}; selected={selected} session={mcc_session_id}"
                    )
                return
            pending = self.mcc_b_pending.setdefault(mcc_session_id, [])
            if any(item.get("conn_id") == conn_id for item in pending):
                self.logger.info(
                    f"[MCC/OFFER] B={self.name} ignored duplicate pending copy branch={branch_id} "
                    f"CONN={conn_id} session={mcc_session_id}"
                )
                return
            pending.append(offer)
            queued = len(pending)
            if mcc_session_id not in self.mcc_b_timers:
                timer = threading.Timer(wait_s, self._select_MCC_offer, args=(mcc_session_id, "deadline"))
                timer.daemon = True
                self.mcc_b_timers[mcc_session_id] = timer
                start_timer = True
            if IKE_MCC_WAIT_ALL_COPIES and expected > 0 and queued >= expected:
                pending_to_select = self.mcc_b_pending.pop(mcc_session_id, [])
                timer_to_cancel = self.mcc_b_timers.pop(mcc_session_id, None)
                quiet_timer_to_cancel = self.mcc_b_quiet_timers.pop(mcc_session_id, None)
                select_reason = "all-copies"
            elif IKE_MCC_ADAPTIVE_ACCEPT and queued >= int(IKE_MCC_ACCEPT_MIN_COPIES):
                quiet_timer_to_cancel = self.mcc_b_quiet_timers.pop(mcc_session_id, None)
                quiet_s = float(IKE_MCC_ACCEPT_QUIET_S)
                if quiet_s <= 0.0:
                    pending_to_select = self.mcc_b_pending.pop(mcc_session_id, [])
                    timer_to_cancel = self.mcc_b_timers.pop(mcc_session_id, None)
                    select_reason = "adaptive-min"
                else:
                    quiet_timer = threading.Timer(quiet_s, self._select_MCC_offer, args=(mcc_session_id, "adaptive-quiet"))
                    quiet_timer.daemon = True
                    self.mcc_b_quiet_timers[mcc_session_id] = quiet_timer
                    start_quiet_timer = True
        self.logger.info(
            f"[MCC/OFFER] B={self.name} queued branch={branch_id} CONN={conn_id} "
            f"session={mcc_session_id} pending={queued} expected={expected} "
            f"wait_all={int(IKE_MCC_WAIT_ALL_COPIES)} adaptive={int(IKE_MCC_ADAPTIVE_ACCEPT)} "
            f"min={int(IKE_MCC_ACCEPT_MIN_COPIES)} quiet={float(IKE_MCC_ACCEPT_QUIET_S):.3f}s "
            f"deadline={wait_s:.3f}s"
        )
        if timer_to_cancel:
            timer_to_cancel.cancel()
        if quiet_timer_to_cancel:
            quiet_timer_to_cancel.cancel()
        if pending_to_select:
            self._select_MCC_offer_from_pending(mcc_session_id, pending_to_select, select_reason or "ready", expected)
        else:
            if start_timer:
                timer.start()
            if start_quiet_timer and quiet_timer:
                quiet_timer.start()

    def _select_MCC_offer_from_pending(self, mcc_session_id: str, pending: List[dict],
                                       reason: str, expected: int = 0):
        if not pending:
            self.logger.warning(f"[MCC/OFFER] B={self.name} no pending offers to select session={mcc_session_id}")
            return
        selection_pool = list(pending)
        max_candidates = int(IKE_MCC_ACCEPT_MAX_CANDIDATES)
        if max_candidates > 0 and len(selection_pool) > max_candidates:
            selection_pool = random.sample(selection_pool, max_candidates)
        offer = random.choice(selection_pool)
        self.logger.info(
            f"[MCC/OFFER] B={self.name} random-selected branch={offer.get('branch_id')} "
            f"CONN={offer.get('conn_id')} from {len(pending)} pending offers "
            f"expected={expected} candidates={len(selection_pool)} reason={reason} session={mcc_session_id}"
        )
        selected_conn = offer.get("conn_id", "")
        reserved_count = 0
        with self.lock:
            reserve = self.mcc_b_reserve.setdefault(mcc_session_id, [])
            seen = {item.get("conn_id") for item in reserve}
            for item in pending:
                cid = item.get("conn_id", "")
                if not cid or cid == selected_conn or cid in seen:
                    continue
                reserve.append(item)
                seen.add(cid)
                reserved_count += 1
            total_reserve = len(reserve)
        if reserved_count:
            self.logger.info(
                f"[MCC/OFFER] B={self.name} kept reserve branches={reserved_count} "
                f"total_reserve={total_reserve} after selection session={mcc_session_id}"
            )
        self._accept_MCC_offer(mcc_session_id, offer)

    def _select_MCC_offer(self, mcc_session_id: str, reason: str = "deadline"):
        timer_to_cancel = None
        quiet_timer_to_cancel = None
        with self.lock:
            pending = self.mcc_b_pending.pop(mcc_session_id, [])
            timer_to_cancel = self.mcc_b_timers.pop(mcc_session_id, None)
            quiet_timer_to_cancel = self.mcc_b_quiet_timers.pop(mcc_session_id, None)
            if self.mcc_b_selected.get(mcc_session_id):
                return
            expected = max(
                [int(item.get("msg", {}).get("total_possible", 0) or 0) for item in pending] or [0]
            )
        if timer_to_cancel:
            timer_to_cancel.cancel()
        if quiet_timer_to_cancel:
            quiet_timer_to_cancel.cancel()
        self._select_MCC_offer_from_pending(mcc_session_id, pending, reason, expected)

    def _accept_MCC_offer(self, mcc_session_id: str, offer: dict):
        peer = offer.get("peer", "")
        conn_id = offer.get("conn_id", "")
        branch_id = offer.get("branch_id", "")
        msg = dict(offer.get("msg", {}))
        should_deliver_ike = False
        with self.lock:
            selected = self.mcc_b_selected.get(mcc_session_id)
            if not selected:
                self.mcc_b_selected[mcc_session_id] = conn_id
                selected = conn_id
                if msg.get("mcc_carry_ike") and msg.get("ike_payload"):
                    self.mcc_b_delivered[mcc_session_id] = conn_id
                    should_deliver_ike = True
            elif selected == conn_id and msg.get("mcc_carry_ike") and msg.get("ike_payload"):
                if self.mcc_b_delivered.get(mcc_session_id) != conn_id:
                    self.mcc_b_delivered[mcc_session_id] = conn_id
                    should_deliver_ike = True

        if selected != conn_id:
            self.logger.info(
                f"[MCC/OFFER] B={self.name} ignored duplicate start copy branch={branch_id} "
                f"CONN={conn_id}; selected={selected} session={mcc_session_id}"
            )
            return

        accept = dict(msg)
        accept["dst"] = self.name
        accept["selected_by"] = self.name
        self.logger.info(f"[MCC/OFFER] B={self.name} accepted branch={branch_id} from X2={peer} session={mcc_session_id} CONN={conn_id}")
        if should_deliver_ike:
            if not self._deliver_selected_mcc_ike_to_local(peer, msg):
                return
        with self.lock:
            x1_state = dict(self.priv_x1_state.get(conn_id) or {})
        req = x1_state.get("req", "")
        if req and req in USERS and peer != req:
            fwd = dict(accept)
            fwd["x1"] = self.name
            fwd["req"] = req
            fwd["x2"] = peer
            if req == self.name:
                self.handle_MCC_ACCEPT(self.name, jdump(fwd))
            else:
                self._link_send_mcc_reliable(
                    req,
                    T_MCC_ACCEPT,
                    jdump(fwd),
                    meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id},
                    reason=f"MCC_ACCEPT B-as-X1->A session={mcc_session_id} branch={branch_id}",
                    wait_ack=False,
                )
            self.logger.info(
                f"[MCC/ACCEPT] B-as-X1={self.name}->A={req} direct selected "
                f"branch={branch_id} x2={peer} session={mcc_session_id} CONN={conn_id}"
            )
        if peer == self.name:
            self.handle_MCC_ACCEPT(self.name, jdump(accept))
            return
        self._link_send_mcc_reliable(peer, T_MCC_ACCEPT, jdump(accept), meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id}, reason=f"MCC_ACCEPT B->X2 session={mcc_session_id} branch={branch_id}", wait_ack=False)

    def handle_MCC_ACCEPT(self, peer: str, plain: bytes, meta: dict = None):
        try:
            msg = jload(plain)
        except Exception as e:
            self.logger.error(f"[MCC/ACCEPT] bad json from={peer}: {e}")
            return
        meta = dict(meta or {})
        mcc_session_id = msg.get("mcc_session_id", "")
        conn_id = msg.get("conn_id", "")
        branch_id = msg.get("branch_id", "")
        if not mcc_session_id or not conn_id:
            self.logger.error(f"[MCC/ACCEPT] bad fields from={peer}")
            return
        self._send_mcc_ack(peer, T_MCC_ACCEPT, str(meta.get("delivery_id", "") or ""), mcc_session_id=mcc_session_id, conn_id=conn_id, branch_id=branch_id)

        with self.lock:
            x2_state = self.priv_x2_state.get(conn_id)
            x1_state = self.priv_x1_state.get(conn_id)
            ev = self.mcc_accept_ev.get(mcc_session_id)

        if x2_state and peer != x2_state.get("x1"):
            x1 = x2_state.get("x1", "")
            if not x1 or x1 == self.name:
                self.logger.warning(f"[MCC/ACCEPT] bad X2 reverse x1={x1} CONN={conn_id}")
                return
            fwd = dict(msg)
            fwd["x2"] = self.name
            if x1 not in self.sessions and not self.ensure_session(x1, reason=f"MCC ACCEPT X2->X1 session={mcc_session_id}"):
                self.logger.error(f"[MCC/ACCEPT] cannot ensure X1={x1}")
                return
            self._link_send_mcc_reliable(x1, T_MCC_ACCEPT, jdump(fwd), meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id}, reason=f"MCC_ACCEPT X2->X1 session={mcc_session_id} branch={branch_id}", wait_ack=False)
            self.logger.info(f"[MCC/ACCEPT] X2={self.name}->X1={x1} forwarded accept branch={msg.get('branch_id')} session={mcc_session_id}")
            return

        if x1_state and (peer != x1_state.get("req") or peer == x1_state.get("x2")):
            req = x1_state.get("req", "")
            if not req:
                self.logger.warning(f"[MCC/ACCEPT] no requester in X1 state CONN={conn_id}")
                return
            fwd = dict(msg)
            fwd["x1"] = self.name
            fwd["req"] = req
            if req == self.name:
                self.handle_MCC_ACCEPT(self.name, jdump(fwd))
                return
            if req not in self.sessions and not self.ensure_session(req, reason=f"MCC ACCEPT X1->A session={mcc_session_id}"):
                self.logger.error(f"[MCC/ACCEPT] cannot ensure requester={req}")
                return
            self._link_send_mcc_reliable(req, T_MCC_ACCEPT, jdump(fwd), meta={"mcc_session_id": mcc_session_id, "conn_id": conn_id, "branch_id": branch_id}, reason=f"MCC_ACCEPT X1->A session={mcc_session_id} branch={branch_id}", wait_ack=False)
            self.logger.info(f"[MCC/ACCEPT] X1={self.name}->A={req} forwarded selected branch={msg.get('branch_id')} session={mcc_session_id}")
            return

        if ev:
            with self.lock:
                self.mcc_accept_data[mcc_session_id] = dict(msg)
            ev.set()
            self.logger.info(
                f"[MCC/ACCEPT] A={self.name} got selected branch={msg.get('branch_id')} "
                f"x1={msg.get('x1')} x2={msg.get('x2')} session={mcc_session_id} CONN={conn_id}"
            )
            return

        if msg.get("mcc_carry_ike") and msg.get("selected_by") and msg.get("dst"):
            x1 = msg.get("x1", "")
            x2 = msg.get("x2", "")
            dst = msg.get("dst", "")
            branch_id = msg.get("branch_id", "")
            if x1 in USERS and x2 in USERS and dst in USERS:
                route = OverlayRoute(
                    conn_id=conn_id,
                    src=self.name,
                    dst=dst,
                    x1=x1,
                    x2=x2,
                    created_at=time.time(),
                    privacy=True,
                    inline=True,
                    mcc_session_id=mcc_session_id,
                    mcc_branch_id=branch_id,
                    mcc_fanout=int(msg.get("total_possible", 0) or 0),
                )
                self._cache_route(route)
                self._clear_mcc_ike_pending_for_dst(dst, f"MCC_ACCEPT branch={branch_id}")
                self.logger.info(
                    f"[MCC/ACCEPT] A={self.name} cached selected MCC/IKE route "
                    f"{route.src}->{route.x1}->X2({route.x2})->{route.dst} "
                    f"branch={branch_id} session={mcc_session_id} CONN={conn_id}"
                )
                return

        self.logger.warning(f"[MCC/ACCEPT] no route state for session={mcc_session_id} CONN={conn_id} on {self.name}")

    def _ike_response_flag(self, payload: bytes) -> bool:
        # IKEv2 over UDP/4500 starts with a 4-byte Non-ESP marker.
        offset = 4 if len(payload) >= 4 and payload[:4] == b"\x00\x00\x00\x00" else 0
        if len(payload) < offset + 20:
            return False
        flags = payload[offset + 19]
        return bool(flags & 0x20)

    def _start_privacy_inline_route(self, dst: str) -> OverlayRoute:
        cached = self._get_cached_route(self.name, dst)
        if cached:
            return cached
        if dst not in USERS:
            raise RuntimeError(f"unknown IKE dst user {dst}")
        if dst == self.name:
            raise RuntimeError("cannot build inline privacy overlay route to self")

        cand_x1 = [u for u in ACTIVE_USERS if u != self.name]
        if not cand_x1:
            raise RuntimeError("no X1 candidates for inline privacy route")
        tried = set()
        last_error = ""
        for _ in range(max(RETRIES, 1)):
            remaining = [u for u in cand_x1 if u not in tried] or cand_x1
            x1 = self._choose_route_candidate(remaining, "IKE_DEBUG_FORCE_X1", "X1")
            if not x1:
                break
            tried.add(x1)
            conn_id = secrets.token_hex(8)
            self.logger.info(
                f"[IKE-ROUTE/PRIV-INLINE] start {self.name}->DST(hidden from X1) via X1={x1}; "
                f"first IKE will drive X2/B setup CONN={conn_id}"
            )
            if not self.ensure_session(x1, reason=f"privacy inline A->X1 CONN={conn_id}"):
                last_error = f"cannot ensure session to X1={x1}"
                self._mark_route_peer_bad(x1, last_error)
                continue
            route = OverlayRoute(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2="",
                created_at=time.time(),
                privacy=True,
                inline=True,
            )
            self._cache_route(route)
            self._ensure_priv_ab_pub(conn_id, dst)
            return route
        raise RuntimeError(f"cannot build inline privacy route {self.name}->{dst}: {last_error or 'no viable X1'}")

    def _build_privacy_overlay_route(self, dst: str) -> OverlayRoute:
        cached = self._get_cached_route(self.name, dst)
        if cached:
            return cached
        if dst not in USERS:
            raise RuntimeError(f"unknown IKE dst user {dst}")
        if dst == self.name:
            raise RuntimeError("cannot build privacy overlay route to self")

        cand_x1 = [u for u in ACTIVE_USERS if u != self.name]
        if not cand_x1:
            raise RuntimeError("no X1 candidates for privacy overlay route")
        ordered_x1 = self._ordered_route_candidates(cand_x1, "IKE_DEBUG_FORCE_X1", "X1")
        last_error = None
        for attempt, x1 in enumerate(ordered_x1[:max(RETRIES, 1)], start=1):
            conn_id = secrets.token_hex(8)
            ok_ev = threading.Event()
            done_ev = threading.Event()
            st = ConnState(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2="",
                ike_init_len=0,
                ike_auth_len=0,
                retries_left=0,
                okx2_event=ok_ev,
                done_event=done_ev,
            )
            with self.lock:
                self.conns[conn_id] = st
                self.okx2_ev[conn_id] = ok_ev
                self.okx2_data.pop(conn_id, None)
                self.okx2_x2name.pop(conn_id, None)
                self.priv_x2_pub.pop(conn_id, None)

            self.logger.info(f"[IKE-ROUTE/PRIV] build attempt={attempt} {self.name}->DST(hidden from X1) via X1={x1} CONN={conn_id}")
            if not self.ensure_session(x1, reason=f"privacy IKE A->X1 CONN={conn_id}"):
                last_error = f"cannot ensure session to X1={x1}"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            i1 = f"CONN={conn_id}|REQ={self.name}|MODE=PRIV".encode().ljust(128, b"\x00")
            self.link_send(x1, T_I1, i1)

            deadline = time.monotonic() + IKE_ROUTE_TIMEOUT_S
            while time.monotonic() < deadline:
                if ok_ev.wait(0.1):
                    break
                if done_ev.is_set():
                    break

            if done_ev.is_set():
                last_error = str(st.last_error)
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue
            if not ok_ev.is_set():
                last_error = "timeout waiting OKX2/PRIV"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            with self.lock:
                x2 = self.okx2_x2name.get(conn_id, "")
                x2_pub = self.priv_x2_pub.get(conn_id, "")
            if not x2 or not x2_pub:
                last_error = "OKX2/PRIV without X2 pub"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            route = OverlayRoute(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2=x2,
                created_at=time.time(),
                privacy=True,
                x2_pub=x2_pub,
            )
            self._cache_route(route)
            self.logger.info(f"[IKE-ROUTE/PRIV] READY {route.src}->{route.x1}->X2({route.x2})->DST(hidden until X2/B) CONN={route.conn_id}")
            return route

        raise RuntimeError(f"cannot build privacy overlay route {self.name}->{dst}: {last_error}")

    def _build_overlay_route(self, dst: str) -> OverlayRoute:
        """Build A->X1->X2->B route and wait until OKX2 is received."""
        if IKE_PRIVACY_OVERLAY:
            return self._build_privacy_overlay_route(dst)
        if IKE_MCC_ENABLED:
            return self._build_overlay_route_mcc(dst)

        cached = self._get_cached_route(self.name, dst)
        if cached:
            return cached

        if dst not in USERS:
            raise RuntimeError(f"unknown IKE dst user {dst}")
        if dst == self.name:
            raise RuntimeError("cannot build overlay route to self")

        # Serialize route construction for real IKE, otherwise two captured IKE datagrams
        # may start two different overlay routes for the same peer.
        with self.ike_route_lock:
            cached = self.ike_routes.get(self._route_key(self.name, dst))
            if cached:
                return cached

        # Dissertation mode: X1 can be the final destination (B).
        # The sender only excludes itself.
        cand_x1 = [u for u in ACTIVE_USERS if u != self.name]
        if not cand_x1:
            raise RuntimeError("no X1 candidates for real-IKE overlay route")
        ordered_x1 = self._ordered_route_candidates(cand_x1, "IKE_DEBUG_FORCE_X1", "X1")
        last_error = None
        for attempt, x1 in enumerate(ordered_x1[:max(RETRIES, 1)], start=1):
            conn_id = secrets.token_hex(8)
            ok_ev = threading.Event()
            done_ev = threading.Event()
            st = ConnState(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2="",
                ike_init_len=0,
                ike_auth_len=0,
                retries_left=0,
                okx2_event=ok_ev,
                done_event=done_ev,
            )
            with self.lock:
                self.conns[conn_id] = st
                self.okx2_ev[conn_id] = ok_ev
                self.okx2_data.pop(conn_id, None)
                self.okx2_x2name.pop(conn_id, None)

            self.logger.info(f"[IKE-ROUTE] build attempt={attempt} {self.name}->{dst} via X1={x1} CONN={conn_id}")
            if not self.ensure_session(x1, reason=f"real IKE A->X1 CONN={conn_id}"):
                last_error = f"cannot ensure session to X1={x1}"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            i1 = f"CONN={conn_id}|REQ={self.name}|DST={dst}".encode().ljust(128, b"\x00")
            self.link_send(x1, T_I1, i1)

            deadline = time.monotonic() + IKE_ROUTE_TIMEOUT_S
            while time.monotonic() < deadline:
                if ok_ev.wait(0.1):
                    break
                if done_ev.is_set():
                    break

            if done_ev.is_set():
                last_error = str(st.last_error)
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue
            if not ok_ev.is_set():
                last_error = "timeout waiting OKX2"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            with self.lock:
                x2 = self.okx2_x2name.get(conn_id, "")
            if not x2:
                last_error = "OKX2 without X2 name"
                self._mark_route_peer_bad(x1, last_error)
                self._drop_conn_state_by_id(conn_id)
                continue

            route = OverlayRoute(
                conn_id=conn_id,
                src=self.name,
                dst=dst,
                x1=x1,
                x2=x2,
                created_at=time.time(),
            )
            self._cache_route(route)
            self.logger.info(f"[IKE-ROUTE] READY {route.src}->{route.x1}->{route.x2}->{route.dst} CONN={route.conn_id}")
            return route

        raise RuntimeError(f"cannot build overlay route {self.name}->{dst}: {last_error}")

    def _send_ike_via_cascade(self, dst_user: str,
                              ike_src_ip: str, ike_src_port: int,
                              ike_dst_ip: str, ike_dst_port: int,
                              payload: bytes, udp_port: int) -> bool:
        cascade = self.cascade
        if cascade is None:
            return False
        metadata = {
            "kind": "ike",
            "phase": "REAL_IKE",
            "ike_src_ip": ike_src_ip,
            "ike_src_port": int(ike_src_port),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
        }
        is_response = self._ike_response_flag(payload)
        if is_response:
            if not cascade.has_endpoint_route(dst_user):
                raise RuntimeError(
                    f"no universal cascade reverse route from {self.name} to {dst_user}"
                )
            actions = cascade.send_reverse(dst_user, payload, metadata)
            direction = "back"
        elif cascade.has_source_route(dst_user):
            actions = cascade.send_forward(dst_user, payload, metadata)
            direction = "fwd"
        else:
            actions = cascade.start_route(
                destination=dst_user,
                hops=IKE_CASCADE_HOPS,
                payload=payload,
                metadata=metadata,
                first_hop=IKE_CASCADE_FIRST_HOP or None,
            )
            direction = "build"
        self._dispatch_cascade_actions(actions)
        self.logger.info(
            f"[CASCADE/IKE] {direction} local={self.name} remote={dst_user} "
            f"hops={IKE_CASCADE_HOPS} len={len(payload)} actions={len(actions)}"
        )
        return True

    def _send_ip_via_cascade(self, remote_peer: str, frame: bytes,
                             metadata: dict) -> bool:
        cascade = self.cascade
        if cascade is None:
            return False
        metadata = dict(metadata or {})
        metadata["kind"] = "ip_data_v1"
        if cascade.has_source_route(remote_peer):
            actions = cascade.send_forward(remote_peer, frame, metadata)
            direction = "fwd"
        elif cascade.has_endpoint_route(remote_peer):
            actions = cascade.send_reverse(remote_peer, frame, metadata)
            direction = "back"
        else:
            actions = cascade.start_route(
                destination=remote_peer,
                hops=IKE_CASCADE_HOPS,
                payload=frame,
                metadata=metadata,
                first_hop=IKE_CASCADE_FIRST_HOP or None,
            )
            direction = "build"
        self._dispatch_cascade_actions(actions)
        self.logger.info(
            f"[CASCADE/DATA] {direction} local={self.name} "
            f"remote={remote_peer} hops={IKE_CASCADE_HOPS} "
            f"frame_len={len(frame)} actions={len(actions)}"
        )
        return True

    def send_ike_datagram(self, dst_user: str, ike_src_ip: str, ike_src_port: int,
                          ike_dst_ip: str, ike_dst_port: int, payload: bytes, udp_port: int):
        """Called by IkeProxy when local strongSwan emits a real IKE UDP datagram."""
        ike_src_port, ike_dst_port = self._canonical_ike_ports(ike_src_port, ike_dst_port, udp_port)
        if self._send_ike_via_cascade(
            dst_user,
            ike_src_ip,
            ike_src_port,
            ike_dst_ip,
            ike_dst_port,
            payload,
            udp_port,
        ):
            return
        # Prefer reverse use of an already established route A->B when this node is B
        # and the captured packet is B->A.
        route = self._get_cached_route(dst_user, self.name) if self._ike_response_flag(payload) else None
        if route and route.dst == self.name:
            direction = "back"
            logical_route = [route.dst, route.x2, route.x1, route.src]
            idx = 1
        else:
            route = self._get_cached_route(self.name, dst_user)
            if not route:
                if IKE_MCC_ENABLED:
                    now = time.time()
                    pending_key = (
                        f"{self.name}>{dst_user}:{udp_port}:"
                        f"{hashlib.sha256(payload).hexdigest()}"
                    )
                    with self.lock:
                        for key, expires_at in list(self.mcc_ike_pending.items()):
                            if expires_at <= now:
                                self.mcc_ike_pending.pop(key, None)
                        pending_until = self.mcc_ike_pending.get(pending_key, 0.0)
                        if pending_until > now:
                            self.logger.info(
                                f"[MCC/IKE] suppress duplicate local IKE_SA_INIT retransmit "
                                f"while fanout is pending dst={dst_user} "
                                f"ttl={pending_until - now:.3f}s len={len(payload)}"
                            )
                            return
                        pending_ttl = self._mcc_pending_suppress_ttl()
                        self.mcc_ike_pending[pending_key] = now + pending_ttl
                        self.logger.info(
                            f"[MCC/IKE] suppress local IKE_SA_INIT retransmits "
                            f"dst={dst_user} ttl={pending_ttl:.3f}s "
                            f"fanout={IKE_MCC_X1_FANOUT}x{IKE_MCC_X2_FANOUT}x{IKE_MCC_IKE_FANOUT} "
                            f"len={len(payload)}"
                        )
                    def run_mcc_fanout():
                        try:
                            self._send_mcc_inline_ike_start(
                                dst_user,
                                payload,
                                ike_src_ip,
                                ike_src_port,
                                ike_dst_ip,
                                ike_dst_port,
                                udp_port,
                            )
                        except Exception as exc:
                            with self.lock:
                                self.mcc_ike_pending.pop(pending_key, None)
                            self.logger.exception(f"[MCC/IKE] async fanout failed dst={dst_user}: {exc}")
                            if not IKE_MCC_ASYNC_FANOUT:
                                raise

                    if IKE_MCC_ASYNC_FANOUT:
                        worker = threading.Thread(
                            target=run_mcc_fanout,
                            name=f"mcc-fanout-{self.name}-{dst_user}",
                            daemon=True,
                        )
                        worker.start()
                        self.logger.info(
                            f"[MCC/IKE] async fanout worker started dst={dst_user} "
                            f"fanout={IKE_MCC_X1_FANOUT}x{IKE_MCC_X2_FANOUT}x{IKE_MCC_IKE_FANOUT} "
                            f"len={len(payload)}"
                        )
                    else:
                        run_mcc_fanout()
                    return
                if IKE_PRIVACY_OVERLAY and IKE_PRIVACY_INLINE:
                    route = self._start_privacy_inline_route(dst_user)
                else:
                    route = self._build_overlay_route(dst_user)
            direction = "fwd"
            logical_route = [route.src, route.x1, route.x2, route.dst]
            idx = 1

        if route.privacy:
            if direction == "fwd":
                if route.inline:
                    self._send_priv_inline_ike_fwd(route, payload, ike_src_ip, ike_src_port, ike_dst_ip, ike_dst_port, udp_port)
                else:
                    self._send_priv_ike_fwd(route, payload, ike_src_ip, ike_src_port, ike_dst_ip, ike_dst_port, udp_port)
            else:
                self._send_priv_ike_back(route, payload, ike_src_ip, ike_src_port, ike_dst_ip, ike_dst_port, udp_port)
            return

        # If a logical next hop is this same daemon because roles repeat
        # (for example back path B->B->X->A when X2==B), skip the local hop
        # and send to the first external neighbor.  The skipped role remains
        # in route metadata, so logs and analysis still show the full route.
        while idx < len(logical_route) and logical_route[idx] == self.name:
            idx += 1
        if idx >= len(logical_route):
            raise RuntimeError(
                f"cannot find external first-hop for {direction} route "
                f"{route.src}->{route.x1}->{route.x2}->{route.dst}"
            )
        first_hop = logical_route[idx]

        # Ensure the first hop session exists. It normally does after route construction,
        # but reverse packets on the responder side may need X2 on-demand.
        if first_hop not in self.sessions and not self.ensure_session(first_hop, reason=f"real IKE first-hop {direction}"):
            raise RuntimeError(f"cannot ensure first-hop session to {first_hop}")

        meta = {
            "kind": "ike",
            "conn_id": route.conn_id,
            "src": route.src,
            "dst": route.dst,
            "x1": route.x1,
            "x2": route.x2,
            "idx": idx,
            "dir": direction,
            "phase": "REAL_IKE",
            "ike_src_ip": ike_src_ip,
            "ike_src_port": int(ike_src_port),
            "ike_dst_ip": ike_dst_ip,
            "ike_dst_port": int(ike_dst_port),
            "udp_port": int(udp_port),
        }
        self.link_send(first_hop, T_PROXY_BLOB, payload, meta=meta)
        self.logger.info(
            f"[IKE-OVERLAY] SEND {direction} len={len(payload)} "
            f"{ike_src_ip}:{ike_src_port}->{ike_dst_ip}:{ike_dst_port} "
            f"route={route.src}->{route.x1}->{route.x2}->{route.dst} first={first_hop} CONN={route.conn_id}"
        )

    def deliver_ike_to_local_strongswan(self, payload: bytes, meta: dict):
        """Terminal overlay delivery: inject raw IKE UDP payload into local charon."""
        if payload.startswith(MCC_CONTROL_RESPONSE_MAGIC):
            try:
                response = jload(payload[len(MCC_CONTROL_RESPONSE_MAGIC):])
                request_id = str(response.get("request_id", ""))
                if not request_id:
                    raise RuntimeError("missing request_id")
                self._complete_local_mcc_control(
                    request_id,
                    bool(response.get("ok", False)),
                    str(response.get("response_base64", "")),
                    str(response.get("error", "")),
                )
                self.logger.info(
                    f"[MCC/CONTROL] A={self.name} opened reverse response "
                    f"request={request_id} CONN={meta.get('conn_id', '')}"
                )
            except Exception as e:
                self.logger.error(
                    f"[MCC/CONTROL] invalid reverse response "
                    f"CONN={meta.get('conn_id', '')}: {e}"
                )
            return

        try:
            route = OverlayRoute(
                conn_id=meta.get("conn_id", ""),
                src=meta.get("src", ""),
                dst=meta.get("dst", ""),
                x1=meta.get("x1", ""),
                x2=meta.get("x2", ""),
                created_at=time.time(),
                privacy=bool(meta.get("privacy", False)),
                ab_pub=meta.get("ab_pub", ""),
                inline=bool(meta.get("inline", False)),
                mcc_session_id=meta.get("mcc_session_id", ""),
                mcc_branch_id=meta.get("mcc_branch_id", ""),
                mcc_fanout=int(meta.get("mcc_fanout", 0) or 0),
            )
            if route.src and route.dst and ((route.x1 and route.x2) or (route.privacy and route.x2)):
                existing = self._get_cached_route(route.src, route.dst) if route.privacy else None
                # Do not let final reverse delivery on A overwrite the richer
                # initiator route (it has X1 and X2 pub needed for later IKE_AUTH).
                if not (route.privacy and not route.x1 and existing and existing.x1):
                    if route.privacy and not route.ab_pub and existing and existing.ab_pub:
                        route.ab_pub = existing.ab_pub
                    self._cache_route(route)
        except Exception:
            self.logger.exception("[IKE-OVERLAY] failed to cache route from terminal delivery")

        if not self.ike_proxy:
            self.logger.error("[IKE-OVERLAY] IKE proxy is not enabled; cannot inject to strongSwan")
            return
        self.ike_proxy.inject_to_charon(payload, meta)

    # =========================
    # Plaintext ERROR forward
    # =========================

    def send_error_back(self, conn_id: str, src_u: str, x1_u: str, phase: str, code: str, msg: str):
        back_route = [self.name, x1_u, src_u] if self.name != x1_u else [self.name, src_u]
        if len(back_route) < 2:
            return
        nxt = back_route[1]
        payload = err(code, msg, meta={
            "conn_id": conn_id,
            "src": src_u,
            "x1": x1_u,
            "phase": phase,
            "idx": 1,
            "route": back_route
        })
        self.send_peer(nxt, payload)

    def on_error(self, p: dict, peer: Optional[str]):
        code = p.get("code", "ERR")
        msg = p.get("msg", "")
        meta = p.get("meta") or {}
        conn_id = meta.get("conn_id", "")
        self.logger.error(f"[ERROR] code={code} msg='{msg}' from={peer} CONN={conn_id}")

        if code == "SESSION_RESET" and peer:
            bad_sid = str(meta.get("bad_sid", ""))
            with self.lock:
                sess = self.sessions.get(peer)
                if sess and (not bad_sid or sess.sid == bad_sid):
                    self.sessions.pop(peer, None)
                    self.logger.warning(f"[MGMT] dropped stale session to {peer} sid={sess.sid}")
                elif not sess:
                    self.logger.warning(f"[MGMT] session reset from {peer}, no local session present")
                else:
                    self.logger.warning(
                        f"[MGMT] ignored stale reset from {peer}: bad_sid={bad_sid}, current sid={sess.sid}"
                    )
            return

        route = meta.get("route", [])
        idx = int(meta.get("idx", 0))
        if isinstance(route, list) and route and idx < len(route) - 1:
            nxt = route[idx + 1]
            meta2 = dict(meta); meta2["idx"] = idx + 1
            fwd = {"t": T_ERROR, "code": code, "msg": msg, "meta": meta2}
            self.send_peer(nxt, jdump(fwd))
            return

        if conn_id and self._drop_cached_route_by_conn(conn_id, f"overlay error {code}: {msg}", penalize_x1=True):
            return

        if conn_id and conn_id in self.conns:
            st = self.conns[conn_id]
            st.last_error = {"code": code, "msg": msg}
            st.done_event.set()

    # =========================
    # LOCAL_CONNECT + Initiator
    # =========================

    @staticmethod
    def _mcc_control_request_canonical(p: dict) -> str:
        return "|".join([
            "1",
            str(p.get("request_id", "")),
            str(p.get("source_mcc_node", "")),
            str(p.get("destination_mcc_node", "")),
            str(p.get("payload_base64", "")),
        ])

    @staticmethod
    def _mcc_control_response_canonical(
            request_id: str, ok: bool, response_base64: str, error: str) -> str:
        return "|".join([
            "1",
            request_id,
            "1" if ok else "0",
            response_base64,
            error,
        ])

    @staticmethod
    def _mcc_control_hmac(canonical: str) -> str:
        return hmac.new(
            MCC_CONTROL_SHARED_SECRET.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _expire_mcc_control_requests(self):
        cutoff = time.time() - float(MCC_CONTROL_REQUEST_TTL_S)
        with self.lock:
            for request_id, item in list(self.mcc_control_clients.items()):
                if float(item.get("created_at", 0.0)) < cutoff:
                    self.mcc_control_clients.pop(request_id, None)
            for request_id, item in list(self.mcc_control_completed.items()):
                if float(item.get("created_at", 0.0)) < cutoff:
                    self.mcc_control_completed.pop(request_id, None)

    def _send_mcc_control_wire(self, wire: dict, target: Tuple[str, int]):
        try:
            self.sock.sendto(jdump(wire), target)
        except Exception as e:
            self.logger.error(
                f"[MCC/CONTROL] cannot send local response to={target[0]}:{target[1]}: {e}"
            )

    def _send_mcc_control_error(
            self, request_id: str, target: Tuple[str, int], error: str):
        canonical = self._mcc_control_response_canonical(
            request_id, False, "", error
        )
        self._send_mcc_control_wire({
            "version": 1,
            "request_id": request_id,
            "ok": False,
            "response_base64": "",
            "error": error,
            "signature": self._mcc_control_hmac(canonical),
        }, target)

    def _complete_local_mcc_control(
            self, request_id: str, ok: bool,
            response_base64: str = "", error: str = ""):
        canonical = self._mcc_control_response_canonical(
            request_id, ok, response_base64, error
        )
        wire = {
            "version": 1,
            "request_id": request_id,
            "ok": bool(ok),
            "response_base64": response_base64,
            "error": error,
            "signature": self._mcc_control_hmac(canonical),
        }
        target = None
        with self.lock:
            pending = self.mcc_control_clients.pop(request_id, None)
            if pending:
                target = pending.get("src")
            self.mcc_control_completed[request_id] = {
                "wire": wire,
                "created_at": time.time(),
            }
        if target:
            self._send_mcc_control_wire(wire, target)
        self.logger.info(
            f"[MCC/CONTROL] completed request={request_id} ok={int(ok)} "
            f"response_bytes={len(response_base64)} error={error or '-'}"
        )

    def on_local_mcc_control(self, p: dict, src: Tuple[str, int]):
        if not MCC_CONTROL_ENABLED:
            self.logger.warning(
                f"[MCC/CONTROL] rejected disabled bridge from={src[0]}:{src[1]}"
            )
            return
        if src[0] not in MCC_CONTROL_ALLOWED_IPS and "*" not in MCC_CONTROL_ALLOWED_IPS:
            self.logger.warning(
                f"[MCC/CONTROL] rejected source={src[0]}:{src[1]}"
            )
            return
        if len(MCC_CONTROL_SHARED_SECRET) < 16:
            self.logger.error("[MCC/CONTROL] shared secret is missing or too short")
            return

        request_id = str(p.get("request_id", ""))
        source_mcc_node = str(p.get("source_mcc_node", ""))
        destination_mcc_node = str(p.get("destination_mcc_node", ""))
        payload_base64 = str(p.get("payload_base64", ""))
        signature = str(p.get("signature", ""))
        if not request_id or len(request_id) > 128:
            self.logger.warning("[MCC/CONTROL] rejected missing/oversized request_id")
            return
        expected_signature = self._mcc_control_hmac(
            self._mcc_control_request_canonical(p)
        )
        if not hmac.compare_digest(signature, expected_signature):
            self.logger.warning(
                f"[MCC/CONTROL] rejected bad signature request={request_id} from={src[0]}"
            )
            return
        if source_mcc_node != self.name:
            self._send_mcc_control_error(
                request_id,
                src,
                f"source_mcc_node_mismatch:{source_mcc_node}!={self.name}",
            )
            return
        if destination_mcc_node not in USERS or destination_mcc_node == self.name:
            self._send_mcc_control_error(
                request_id,
                src,
                f"invalid_destination_mcc_node:{destination_mcc_node}",
            )
            return
        try:
            payload = base64.b64decode(payload_base64, validate=True)
        except Exception:
            self._send_mcc_control_error(
                request_id, src, "invalid_payload_base64"
            )
            return
        if not payload or len(payload) > 60000 or b"\n" in payload or b"\r" in payload:
            self._send_mcc_control_error(
                request_id, src, "invalid_payload_size_or_framing"
            )
            return

        self._expire_mcc_control_requests()
        with self.lock:
            completed = self.mcc_control_completed.get(request_id)
            pending = self.mcc_control_clients.get(request_id)
            if completed:
                cached_wire = dict(completed.get("wire", {}))
            else:
                cached_wire = None
            if pending:
                pending["src"] = src
                pending["last_retry_at"] = time.time()
            elif not completed:
                self.mcc_control_clients[request_id] = {
                    "src": src,
                    "created_at": time.time(),
                    "destination_mcc_node": destination_mcc_node,
                }
        if cached_wire:
            self._send_mcc_control_wire(cached_wire, src)
            self.logger.info(
                f"[MCC/CONTROL] replayed cached response request={request_id}"
            )
            return
        if pending:
            self.logger.info(
                f"[MCC/CONTROL] deduplicated in-flight retry request={request_id}"
            )
            return

        threading.Thread(
            target=self._run_local_mcc_control,
            args=(request_id, destination_mcc_node, payload),
            daemon=True,
            name=f"mcc-control-{self.name}-{request_id[:12]}",
        ).start()

    def _run_local_mcc_control(
            self, request_id: str, destination_mcc_node: str, payload: bytes):
        try:
            self._send_mcc_inline_ike_start(
                destination_mcc_node,
                payload,
                USERS[self.name]["ip"],
                0,
                USERS[destination_mcc_node]["ip"],
                0,
                0,
                payload_kind="control",
                control_request_id=request_id,
            )
            self.logger.info(
                f"[MCC/CONTROL] submitted request={request_id} "
                f"A={self.name} B={destination_mcc_node} bytes={len(payload)}"
            )
        except Exception as e:
            self._complete_local_mcc_control(
                request_id, False, error=f"mcc_submit_failed:{e}"
            )

    def on_local_connect(self, p: dict, src: Tuple[str, int]):
        if src[0] not in ("127.0.0.1", "::1"):
            self.logger.warning("[LOCAL] reject non-local")
            return

        user = p.get("user")
        password = p.get("pass")
        dst = p.get("dst")
        ike_init_len = int(p.get("ike_init_len", 499))
        ike_auth_len = int(p.get("ike_auth_len", 499))
        retries = int(p.get("retries", 5))

        self.logger.info(
            f"[LOCAL] connect request from={src[0]} user={user} dst={dst} "
            f"ike_init_len={ike_init_len} ike_auth_len={ike_auth_len} retries={retries}"
        )

        if user != self.name:
            self.sock.sendto(err("BAD_SRC", "LOCAL_CONNECT user must equal daemon name"), src)
            return
        if user not in USERS or USERS[user]["password"] != password:
            self.sock.sendto(err("AUTH_FAIL", "bad user/password"), src)
            return
        if dst not in USERS:
            self.sock.sendto(err("BAD_DST", "unknown dst"), src)
            return

        # Dissertation mode: A excludes only itself; X1 may be B.
        cand_x1 = [u for u in ACTIVE_USERS if u != user]
        if not cand_x1:
            self.sock.sendto(err("NO_X1_CAND", "no X1 candidates"), src)
            return
        x1 = random.choice(cand_x1)

        conn_id = secrets.token_hex(8)

        ok_ev = threading.Event()
        done_ev = threading.Event()
        with self.lock:
            self.okx2_ev[conn_id] = ok_ev
            self.okx2_data.pop(conn_id, None)
            self.okx2_x2name.pop(conn_id, None)

        st = ConnState(
            conn_id=conn_id,
            src=user, dst=dst,
            x1=x1, x2="",
            ike_init_len=ike_init_len,
            ike_auth_len=ike_auth_len,
            retries_left=retries,
            okx2_event=ok_ev,
            done_event=done_ev,
        )
        self.conns[conn_id] = st

        th = threading.Thread(target=self.run_connection, args=(st,), daemon=True)
        th.start()

        self.sock.sendto(jdump({"ok": True, "conn_id": conn_id, "x1": x1, "msg": "started"}), src)
        self.logger.info(f"[ROLE] A={user} selected X1={x1} for DST={dst} CONN={conn_id}")

    def run_connection(self, st: ConnState):
        while st.retries_left >= 0:
            st.done_event.clear()
            st.okx2_event.clear()
            st.last_error = None

            # Ensure A<->X1
            if st.x1 not in self.sessions and not self.ensure_session(st.x1, reason=f"A->X1 CONN={st.conn_id}"):
                self.logger.error(f"[CONN {st.conn_id}] cannot establish to X1={st.x1}")
                st.retries_left -= 1
                st.x1 = self._pick_new_x1(st.src, st.dst)
                continue

            i1 = f"CONN={st.conn_id}|REQ={st.src}|DST={st.dst}".encode().ljust(128, b"\x00")
            self.link_send(st.x1, T_I1, i1)
            self.logger.info(f"[CONN {st.conn_id}] I1 sent to X1={st.x1} (X1 picks X2)")

            # Wait OKX2 or ERROR
            okx2_timeout = UDP_TIMEOUT_S * 6
            deadline = time.monotonic() + okx2_timeout
            while time.monotonic() < deadline:
                if st.okx2_event.wait(0.1):
                    break
                if st.done_event.is_set():
                    self.logger.warning(f"[CONN {st.conn_id}] FAIL {st.last_error}, retry_left={st.retries_left}")
                    st.retries_left -= 1
                    st.x1 = self._pick_new_x1(st.src, st.dst)
                    break

            if st.done_event.is_set():
                continue

            if not st.okx2_event.is_set():
                self.logger.error(f"[CONN {st.conn_id}] timeout waiting OKX2")
                st.retries_left -= 1
                st.x1 = self._pick_new_x1(st.src, st.dst)
                continue

            with self.lock:
                ok = self.okx2_data.get(st.conn_id)
                x2 = self.okx2_x2name.get(st.conn_id, "")

            if not ok or not x2:
                self.logger.error(f"[CONN {st.conn_id}] OKX2 missing data")
                st.retries_left -= 1
                st.x1 = self._pick_new_x1(st.src, st.dst)
                continue

            st.x2 = x2
            self.logger.info(f"[CONN {st.conn_id}] got OKX2, chosen X2={st.x2}, ok_len={len(ok)}")

            init_payload = self.make_container(st.dst, ike_len=st.ike_init_len)
            auth_payload = self.make_container(st.dst, ike_len=st.ike_auth_len)

            meta_base = {"conn_id": st.conn_id, "src": st.src, "dst": st.dst, "x1": st.x1, "x2": st.x2}
            meta_init = dict(meta_base); meta_init.update({"idx": 1, "dir": "fwd", "phase": "IKE_SA_INIT"})
            meta_auth = dict(meta_base); meta_auth.update({"idx": 1, "dir": "fwd", "phase": "IKE_AUTH"})

            try:
                self.link_send(st.x1, T_PROXY_BLOB, init_payload, meta=meta_init)
                self.link_send(st.x1, T_PROXY_BLOB, auth_payload, meta=meta_auth)
            except Exception as e:
                self.logger.error(f"[CONN {st.conn_id}] send proxy fail: {e}")
                st.retries_left -= 1
                st.x1 = self._pick_new_x1(st.src, st.dst)
                continue

            # if an ERROR arrives, done_event is set
            if st.done_event.wait(UDP_TIMEOUT_S * 8):
                self.logger.warning(f"[CONN {st.conn_id}] FAIL {st.last_error}, retry_left={st.retries_left}")
                st.retries_left -= 1
                st.x1 = self._pick_new_x1(st.src, st.dst)
                continue

            self.logger.info(f"[CONN {st.conn_id}] SUCCESS: proxied INIT/AUTH; далее прямой ESP (вне overlay)")
            return

        self.logger.error(f"[CONN {st.conn_id}] give up (retries exhausted)")

    def _pick_new_x1(self, src: str, dst: str) -> str:
        cand = [u for u in ACTIVE_USERS if u != src]
        return random.choice(cand) if cand else src

    def make_container(self, dst_user: str, ike_len: int) -> bytes:
        return secrets.token_bytes(4) + secrets.token_bytes(2) + secrets.token_bytes(I3_LEN) + secrets.token_bytes(ike_len)

    # =========================
    # X1 route selection
    # =========================

    def _try_route_x2(self, conn_id: str, req: str, dst: str, cand_x2: List[str]):
        cand_x2 = self._ordered_route_candidates(cand_x2, "IKE_DEBUG_FORCE_X2", "X2")
        for x2 in cand_x2:
            self.logger.info(f"[I1] X1={self.name} try X2={x2} for REQ={req} DST={dst} CONN={conn_id}")

            if not self.ensure_session(x2, reason=f"X1->X2 CONN={conn_id} REQ={req} DST={dst}"):
                self.logger.warning(f"[I1] cannot establish session to X2={x2}, trying next")
                self._mark_route_peer_bad(x2, f"cannot ensure session to X2={x2}")
                continue

            i2 = f"CONN={conn_id}|REQ={req}|DST={dst}|X2={x2}".encode().ljust(128, b"\x00")
            self.link_send(x2, T_I2, i2)
            self.logger.info(f"[I1] choose X2={x2}; -> I2 to {x2} for REQ={req}, DST={dst} CONN={conn_id}")
            return

        self.logger.error("[I1] cannot establish session to any X2 candidate")
        self.send_error_back(conn_id, req, self.name, phase="OKX2", code="NO_SESSION_X2", msg="cannot ensure any X2")

    def _try_route_x2_priv(self, conn_id: str, req: str, cand_x2: List[str]):
        cand_x2 = self._ordered_route_candidates(cand_x2, "IKE_DEBUG_FORCE_X2", "X2")
        for x2 in cand_x2:
            self.logger.info(f"[I1/PRIV] X1={self.name} try X2={x2} for REQ={req}; DST hidden; CONN={conn_id}")

            if not self.ensure_session(x2, reason=f"PRIV X1->X2 CONN={conn_id} REQ={req}"):
                self.logger.warning(f"[I1/PRIV] cannot establish session to X2={x2}, trying next")
                self._mark_route_peer_bad(x2, f"cannot ensure session to X2={x2}")
                continue

            with self.lock:
                self.priv_x1_state[conn_id] = {
                    "req": req,
                    "x2": x2,
                    "created_at": time.time(),
                }

            i2 = f"CONN={conn_id}|MODE=PRIV|X2={x2}".encode().ljust(128, b"\x00")
            self.link_send(x2, T_I2, i2)
            self.logger.info(f"[I1/PRIV] choose X2={x2}; -> I2 to {x2}; REQ/DST hidden from X2; CONN={conn_id}")
            return

        self.logger.error("[I1/PRIV] cannot establish session to any X2 candidate")
        self.send_error_back(conn_id, req, self.name, phase="OKX2", code="NO_SESSION_X2", msg="cannot ensure any X2")

    # =========================
    # Loop
    # =========================

    def serve_forever(self):
        self.logger.info(
            f"Daemon started as {self.name} on {self.bind_host}:{USERS[self.name]['port']}"
        )
        if IKE_PROXY_ENABLED and self.ike_proxy is None:
            self.start_ike_proxy()
        if self.cascade_data_plane is not None and not self.cascade_data_plane.running:
            self.cascade_data_plane.start()
        if PRECONNECT_ENABLED and self.preconnect_thread is None:
            self.preconnect_thread = threading.Thread(target=self._preconnect_loop, daemon=True)
            self.preconnect_thread.start()

        while self.running:
            got = self.recv_one()
            if not got:
                continue
            data, src = got
            self.handle_packet(data, src)

    def stop(self):
        self.running = False
        if self.cascade_data_plane:
            try:
                self.cascade_data_plane.stop()
            except Exception:
                pass
        if self.ike_proxy:
            try:
                self.ike_proxy.stop()
            except Exception:
                pass
        try:
            self.sock.close()
        except Exception:
            pass

    def _preconnect_loop(self):
        time.sleep(random.uniform(0.2, 0.8))
        while self.running:
            peers = [u for u in ACTIVE_USERS if u != self.name]
            random.shuffle(peers)
            for peer in peers:
                with self.lock:
                    has_session = peer in self.sessions or peer in self.ensure_inflight
                    cooling_down = self.route_cooldowns.get(peer, 0.0) > time.time()
                if has_session:
                    continue
                if cooling_down:
                    continue
                if not self.ensure_session(peer, reason="preconnect"):
                    self._mark_route_peer_bad(peer, "preconnect ensure_session failed")
                time.sleep(0.05)
            time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, choices=list(USERS.keys()))
    ap.add_argument("--ike-proxy", action="store_true", help="capture real strongSwan IKE UDP packets and move them through overlay")
    ap.add_argument("--ike-default-dst", choices=list(USERS.keys()), default="",
                    help="fallback peer user for local nft/iptables REDIRECT when original destination is seen as 127.0.0.1")
    args = ap.parse_args()

    if args.ike_default_dst:
        os.environ["IKE_PROXY_DEFAULT_DST_USER"] = args.ike_default_dst

    d = NodeDaemon(args.name)
    if args.ike_proxy:
        d.start_ike_proxy()
    try:
        d.serve_forever()
    except KeyboardInterrupt:
        d.stop()


if __name__ == "__main__":
    main()









