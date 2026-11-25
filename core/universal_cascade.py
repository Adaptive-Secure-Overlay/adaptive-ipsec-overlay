# -*- coding: utf-8 -*-
"""Universal H-hop privacy cascade.

This module contains the protocol state machine only.  It deliberately knows
nothing about sockets, EVE-NG, strongSwan, or the legacy X1/X2 route structs.
The surrounding daemon is responsible for reliable hop delivery.

Threat model: honest-but-curious intermediate nodes.  Each relay sees its two
adjacent peers, a hop-local inbound handle, a different outbound handle, and
encrypted endpoint data.  It never receives a clear source/destination pair or
a route-wide connection identifier.  This is a privacy property, not a formal
zero-knowledge proof.
"""

from __future__ import annotations

import base64
import hashlib
import random
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from cryptography.hazmat.primitives.asymmetric import x25519

from crypto_util import aesgcm_decrypt, aesgcm_encrypt, hkdf_sha256, xpub_bytes, xpub_from_bytes
from protocol import jdump, jload


CASCADE_VERSION = 1

T_CASCADE_BUILD = "CASCADE_BUILD"
T_CASCADE_REJECT = "CASCADE_REJECT"
T_CASCADE_ABORT = "CASCADE_ABORT"
T_CASCADE_PROBE = "CASCADE_PROBE"
T_CASCADE_ACCEPT = "CASCADE_ACCEPT"
T_CASCADE_DATA = "CASCADE_DATA"
T_CASCADE_BACK = "CASCADE_BACK"
T_CASCADE_CLOSE = "CASCADE_CLOSE"

CASCADE_MESSAGE_TYPES = (
    T_CASCADE_BUILD,
    T_CASCADE_REJECT,
    T_CASCADE_ABORT,
    T_CASCADE_PROBE,
    T_CASCADE_ACCEPT,
    T_CASCADE_DATA,
    T_CASCADE_BACK,
    T_CASCADE_CLOSE,
)

_CAPSULE_INFO = b"universal-cascade-endpoint-v1"
_ROUTE_INFO = b"universal-cascade-route-v1"
_CAPSULE_AAD = b"universal-cascade-endpoint-capsule-v1"


class CascadeProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class SendAction:
    peer: str
    message_type: str
    message: Dict[str, Any]


@dataclass(frozen=True)
class DeliverAction:
    direction: str
    remote_peer: str
    payload: bytes
    metadata: Dict[str, Any]
    local_route_ref: str


@dataclass(frozen=True)
class RouteReadyAction:
    remote_peer: str
    local_route_ref: str
    hops: int


CascadeAction = Union[SendAction, DeliverAction, RouteReadyAction]


@dataclass
class RelayCell:
    """State visible to one intermediate node only."""

    inbound_handle: str
    previous_peer: str
    expires_at: float
    outbound_handle: str = ""
    next_peer: str = ""
    state: str = "building"
    probe_handles: Dict[str, str] = field(default_factory=dict)
    build_remaining: int = 0
    build_capsule: Dict[str, Any] = field(default_factory=dict)
    source_guard: Dict[str, Any] = field(default_factory=dict)
    route_fingerprint: str = ""
    rejected_peers: Set[str] = field(default_factory=set)


@dataclass
class EndpointRoute:
    local_handle: str
    adjacent_peer: str
    remote_peer: str
    route_tag: str
    route_key: bytes
    expires_at: float
    hops: int
    state: str
    next_sequence: int = 1
    seen_forward: Set[int] = field(default_factory=set)
    seen_reverse: Set[int] = field(default_factory=set)
    pending_forward: List[Tuple[int, bytes, Dict[str, Any]]] = field(default_factory=list)
    initial_payload_digest: str = ""
    initial_payload: bytes = b""
    initial_metadata: Dict[str, Any] = field(default_factory=dict)
    last_forward_payload: bytes = b""
    last_forward_metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def local_route_ref(self) -> str:
        return self.route_tag[:16]


def validate_hop_count(hops: int, minimum: int = 2, maximum: int = 16) -> int:
    try:
        value = int(hops)
    except (TypeError, ValueError) as exc:
        raise CascadeProtocolError("hop count must be an integer") from exc
    if value < int(minimum) or value > int(maximum):
        raise CascadeProtocolError(
            f"hop count must be between {int(minimum)} and {int(maximum)}, got {value}"
        )
    return value


def calculate_copy_budget(fanouts: Iterable[int], maximum: Optional[int] = None) -> int:
    """Return the physical copy product and optionally enforce a hard cap."""

    total = 1
    used = 0
    for raw in fanouts:
        try:
            value = int(raw)
        except (TypeError, ValueError) as exc:
            raise CascadeProtocolError("fanout values must be integers") from exc
        if value < 1:
            raise CascadeProtocolError("fanout values must be positive")
        total *= value
        used += 1
        if maximum is not None and total > int(maximum):
            raise CascadeProtocolError(
                f"copy budget {total} exceeds configured maximum {int(maximum)}"
            )
    if used == 0:
        raise CascadeProtocolError("at least one fanout value is required")
    return total


class CascadeIdentity:
    """Node-local X25519 identity and public-key directory."""

    def __init__(
        self,
        name: str,
        private_key: x25519.X25519PrivateKey,
        public_keys: Mapping[str, Union[str, bytes]],
    ):
        self.name = str(name)
        self.private_key = private_key
        normalized: Dict[str, bytes] = {}
        for peer, value in public_keys.items():
            raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
            if len(raw) != 32:
                raise CascadeProtocolError(f"public key for {peer} must be 32 bytes")
            normalized[str(peer)] = raw
        if self.name not in normalized:
            raise CascadeProtocolError(f"public-key directory has no entry for {self.name}")
        actual = xpub_bytes(private_key.public_key())
        if normalized[self.name] != actual:
            raise CascadeProtocolError(f"private key does not match public key for {self.name}")
        self.public_keys = normalized

    @classmethod
    def from_hex(
        cls,
        name: str,
        private_key_hex: str,
        public_keys: Mapping[str, Union[str, bytes]],
    ) -> "CascadeIdentity":
        try:
            raw = bytes.fromhex(str(private_key_hex).strip())
            private_key = x25519.X25519PrivateKey.from_private_bytes(raw)
        except (TypeError, ValueError) as exc:
            raise CascadeProtocolError("cascade private key must be 32-byte hex") from exc
        return cls(name, private_key, public_keys)

    @property
    def public_key_hex(self) -> str:
        return xpub_bytes(self.private_key.public_key()).hex()

    def seal_for(self, recipient: str, obj: Mapping[str, Any]) -> Dict[str, str]:
        recipient_public = self.public_keys.get(recipient)
        if recipient_public is None:
            raise CascadeProtocolError(f"no cascade public key for {recipient}")
        ephemeral = x25519.X25519PrivateKey.generate()
        ephemeral_public = xpub_bytes(ephemeral.public_key())
        shared = ephemeral.exchange(xpub_from_bytes(recipient_public))
        key = hkdf_sha256(
            shared,
            salt=ephemeral_public + recipient_public,
            info=_CAPSULE_INFO,
            length=32,
        )
        nonce, ciphertext = aesgcm_encrypt(key, jdump(dict(obj)), aad=_CAPSULE_AAD)
        return {
            "epk": ephemeral_public.hex(),
            "nonce": nonce.hex(),
            "ct": ciphertext.hex(),
        }

    def try_open(self, capsule: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            ephemeral_public = bytes.fromhex(str(capsule["epk"]))
            own_public = self.public_keys[self.name]
            shared = self.private_key.exchange(xpub_from_bytes(ephemeral_public))
            key = hkdf_sha256(
                shared,
                salt=ephemeral_public + own_public,
                info=_CAPSULE_INFO,
                length=32,
            )
            plaintext = aesgcm_decrypt(
                key,
                bytes.fromhex(str(capsule["nonce"])),
                bytes.fromhex(str(capsule["ct"])),
                aad=_CAPSULE_AAD,
            )
            return jload(plaintext)
        except Exception:
            return None

    def route_key(self, remote_peer: str, route_tag: str) -> bytes:
        remote_public = self.public_keys.get(remote_peer)
        if remote_public is None:
            raise CascadeProtocolError(f"no cascade public key for {remote_peer}")
        try:
            salt = bytes.fromhex(route_tag)
        except ValueError as exc:
            raise CascadeProtocolError("invalid private route tag") from exc
        shared = self.private_key.exchange(xpub_from_bytes(remote_public))
        return hkdf_sha256(shared, salt=salt, info=_ROUTE_INFO, length=32)


class UniversalCascade:
    """Thread-safe action-producing H-hop cascade state machine."""

    def __init__(
        self,
        identity: CascadeIdentity,
        members: Sequence[str],
        max_hops: int = 8,
        route_ttl_s: float = 120.0,
        chooser: Optional[Callable[[str, str, Sequence[str]], str]] = None,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.identity = identity
        self.name = identity.name
        unique_members = tuple(dict.fromkeys(str(value) for value in members))
        missing = [peer for peer in unique_members if peer not in identity.public_keys]
        if missing:
            raise CascadeProtocolError(
                "public-key directory is incomplete for members: " + ", ".join(missing)
            )
        if self.name not in unique_members:
            raise CascadeProtocolError(f"member list has no local node {self.name}")
        self.members = unique_members
        self.max_hops = max(2, int(max_hops))
        self.route_ttl_s = max(1.0, float(route_ttl_s))
        self._chooser = chooser or self._random_choice
        self._clock = clock or time.time
        self._lock = threading.RLock()

        self._relay_in: Dict[str, RelayCell] = {}
        self._relay_out: Dict[str, RelayCell] = {}
        self._source_routes: Dict[str, EndpointRoute] = {}
        self._source_by_remote: Dict[str, str] = {}
        self._endpoint_routes: Dict[str, EndpointRoute] = {}
        self._endpoint_by_remote: Dict[str, str] = {}
        self._endpoint_by_tag: Dict[str, str] = {}
        self._seen_deliveries: Dict[str, float] = {}

    @staticmethod
    def _random_choice(_node: str, _purpose: str, candidates: Sequence[str]) -> str:
        return random.choice(list(candidates))

    @staticmethod
    def _new_handle() -> str:
        return secrets.token_hex(16)

    @staticmethod
    def _valid_handle(value: Any) -> str:
        handle = str(value or "")
        if len(handle) != 32:
            raise CascadeProtocolError("cascade handle must be 128-bit hex")
        try:
            bytes.fromhex(handle)
        except ValueError as exc:
            raise CascadeProtocolError("cascade handle must be hexadecimal") from exc
        return handle

    def _select(self, purpose: str, candidates: Sequence[str]) -> str:
        ordered = tuple(dict.fromkeys(str(value) for value in candidates))
        if not ordered:
            raise CascadeProtocolError(f"no candidates for {purpose}")
        selected = str(self._chooser(self.name, purpose, ordered))
        if selected not in ordered:
            raise CascadeProtocolError(
                f"chooser selected {selected!r} outside candidates for {purpose}"
            )
        return selected

    def _now(self) -> float:
        return float(self._clock())

    @staticmethod
    def _wire_payload(payload: bytes, metadata: Mapping[str, Any]) -> Dict[str, Any]:
        return {
            "payload": base64.b64encode(bytes(payload)).decode("ascii"),
            "metadata": dict(metadata),
        }

    @staticmethod
    def _open_wire_payload(obj: Mapping[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
        try:
            payload = base64.b64decode(str(obj["payload"]), validate=True)
            metadata = dict(obj.get("metadata") or {})
        except Exception as exc:
            raise CascadeProtocolError("invalid cascade endpoint payload") from exc
        return payload, metadata

    @staticmethod
    def _packet_aad(route_tag: str, direction: str, sequence: int) -> bytes:
        return f"universal-cascade-data-v1:{route_tag}:{direction}:{sequence}".encode("ascii")

    def _seal_packet(
        self,
        route: EndpointRoute,
        direction: str,
        sequence: int,
        payload: bytes,
        metadata: Mapping[str, Any],
    ) -> Dict[str, Any]:
        nonce, ciphertext = aesgcm_encrypt(
            route.route_key,
            jdump(self._wire_payload(payload, metadata)),
            aad=self._packet_aad(route.route_tag, direction, sequence),
        )
        return {"seq": int(sequence), "nonce": nonce.hex(), "ct": ciphertext.hex()}

    def _open_packet(
        self,
        route: EndpointRoute,
        direction: str,
        packet: Mapping[str, Any],
    ) -> Tuple[int, bytes, Dict[str, Any]]:
        try:
            sequence = int(packet["seq"])
            plaintext = aesgcm_decrypt(
                route.route_key,
                bytes.fromhex(str(packet["nonce"])),
                bytes.fromhex(str(packet["ct"])),
                aad=self._packet_aad(route.route_tag, direction, sequence),
            )
        except Exception as exc:
            raise CascadeProtocolError("cannot authenticate cascade data packet") from exc
        payload, metadata = self._open_wire_payload(jload(plaintext))
        return sequence, payload, metadata

    def _base_message(self, handle: str, expires_at: float) -> Dict[str, Any]:
        return {
            "v": CASCADE_VERSION,
            "h": handle,
            "expires_at": float(expires_at),
        }

    def _check_message(self, message: Mapping[str, Any]) -> Tuple[str, float]:
        if int(message.get("v", 0) or 0) != CASCADE_VERSION:
            raise CascadeProtocolError("unsupported cascade protocol version")
        handle = self._valid_handle(message.get("h"))
        try:
            expires_at = float(message["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CascadeProtocolError("invalid cascade expiry") from exc
        if expires_at <= self._now():
            raise CascadeProtocolError("cascade message has expired")
        return handle, expires_at

    def start_route(
        self,
        destination: str,
        hops: int,
        payload: bytes,
        metadata: Optional[Mapping[str, Any]] = None,
        first_hop: Optional[str] = None,
    ) -> List[CascadeAction]:
        destination = str(destination)
        with self._lock:
            self._cleanup_locked()
            hop_count = validate_hop_count(hops, 2, self.max_hops)
            if destination == self.name:
                raise CascadeProtocolError("cascade destination must differ from source")
            if destination not in self.members:
                raise CascadeProtocolError(f"unknown cascade destination {destination}")

            candidates = [peer for peer in self.members if peer not in (self.name, destination)]
            if first_hop is None:
                selected_first = self._select("first-hop", candidates)
            else:
                selected_first = str(first_hop)
                if selected_first not in candidates:
                    raise CascadeProtocolError(
                        f"first hop {selected_first!r} must be a non-endpoint member"
                    )

            now = self._now()
            expires_at = now + self.route_ttl_s
            route_tag = secrets.token_hex(16)
            local_handle = self._new_handle()
            route = EndpointRoute(
                local_handle=local_handle,
                adjacent_peer=selected_first,
                remote_peer=destination,
                route_tag=route_tag,
                route_key=self.identity.route_key(destination, route_tag),
                expires_at=expires_at,
                hops=hop_count,
                state="building",
                initial_payload_digest=hashlib.sha256(bytes(payload)).hexdigest(),
                initial_payload=bytes(payload),
                initial_metadata=dict(metadata or {}),
            )
            self._source_routes[local_handle] = route
            self._source_by_remote[destination] = local_handle

            endpoint = {
                "v": CASCADE_VERSION,
                "source": self.name,
                "destination": destination,
                "route_tag": route_tag,
                "hops": hop_count,
                "expires_at": expires_at,
                "initial": self._wire_payload(payload, metadata or {}),
            }
            message = self._base_message(local_handle, expires_at)
            message.update({
                "remaining": hop_count,
                "capsule": self.identity.seal_for(destination, endpoint),
                "source_guard": self.identity.seal_for(self.name, {
                    "v": CASCADE_VERSION,
                    "guard": "source",
                    "route_tag": route_tag,
                }),
            })
            return [SendAction(selected_first, T_CASCADE_BUILD, message)]

    def send_forward(
        self,
        destination: str,
        payload: bytes,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> List[CascadeAction]:
        with self._lock:
            self._cleanup_locked()
            route = self._source_route_for_remote_locked(str(destination))
            if route is None:
                raise CascadeProtocolError(f"no cascade source route to {destination}")
            sequence = route.next_sequence
            if route.state != "active":
                digest = hashlib.sha256(bytes(payload)).hexdigest()
                if digest == route.initial_payload_digest:
                    return []
                if any(
                    hashlib.sha256(queued_payload).hexdigest() == digest
                    for _sequence, queued_payload, _metadata in route.pending_forward
                ):
                    return []
                route.next_sequence += 1
                route.pending_forward.append((sequence, bytes(payload), dict(metadata or {})))
                return []
            route.next_sequence += 1
            route.last_forward_payload = bytes(payload)
            route.last_forward_metadata = dict(metadata or {})
            return [self._forward_action(route, sequence, payload, metadata or {})]

    def send_reverse(
        self,
        source: str,
        payload: bytes,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> List[CascadeAction]:
        with self._lock:
            self._cleanup_locked()
            route = self._endpoint_route_for_remote_locked(str(source))
            if route is None:
                raise CascadeProtocolError(f"no cascade endpoint route to {source}")
            sequence = route.next_sequence
            route.next_sequence += 1
            packet = self._seal_packet(route, "back", sequence, payload, metadata or {})
            message = self._base_message(route.local_handle, route.expires_at)
            message["packet"] = packet
            return [SendAction(route.adjacent_peer, T_CASCADE_BACK, message)]

    def _forward_action(
        self,
        route: EndpointRoute,
        sequence: int,
        payload: bytes,
        metadata: Mapping[str, Any],
    ) -> SendAction:
        packet = self._seal_packet(route, "fwd", sequence, payload, metadata)
        message = self._base_message(route.local_handle, route.expires_at)
        message["packet"] = packet
        return SendAction(route.adjacent_peer, T_CASCADE_DATA, message)

    def receive(
        self,
        peer: str,
        message_type: str,
        message: Mapping[str, Any],
        delivery_id: str = "",
    ) -> List[CascadeAction]:
        peer = str(peer)
        with self._lock:
            self._cleanup_locked()
            if peer not in self.members or peer == self.name:
                raise CascadeProtocolError(f"invalid adjacent cascade peer {peer}")
            if message_type not in CASCADE_MESSAGE_TYPES:
                raise CascadeProtocolError(f"unknown cascade message type {message_type}")
            if delivery_id:
                dedup_key = f"{peer}:{message_type}:{delivery_id}"
                if self._seen_deliveries.get(dedup_key, 0.0) > self._now():
                    return []
                self._seen_deliveries[dedup_key] = self._now() + self.route_ttl_s

            if message_type == T_CASCADE_BUILD:
                return self._receive_build_locked(peer, message)
            if message_type == T_CASCADE_REJECT:
                return self._receive_reject_locked(peer, message)
            if message_type == T_CASCADE_ABORT:
                return self._receive_abort_locked(peer, message)
            if message_type == T_CASCADE_PROBE:
                return self._receive_probe_locked(peer, message)
            if message_type == T_CASCADE_ACCEPT:
                return self._receive_accept_locked(peer, message)
            if message_type == T_CASCADE_DATA:
                return self._receive_data_locked(peer, message)
            if message_type == T_CASCADE_BACK:
                return self._receive_back_locked(peer, message)
            return self._receive_close_locked(peer, message)

    def _receive_build_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        inbound_handle, expires_at = self._check_message(message)
        try:
            remaining = int(message["remaining"])
            capsule = dict(message["capsule"])
            source_guard = dict(message["source_guard"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CascadeProtocolError("invalid cascade build message") from exc
        if remaining < 1 or remaining > self.max_hops:
            raise CascadeProtocolError("invalid remaining cascade depth")
        if inbound_handle in self._relay_in:
            return []

        endpoint_marker = self.identity.try_open(capsule)
        source_marker = self.identity.try_open(source_guard)
        fingerprint = hashlib.sha256(jdump(capsule)).hexdigest()
        already_visited = any(
            cell.route_fingerprint == fingerprint
            for cell in self._relay_in.values()
        )
        is_destination = bool(
            endpoint_marker
            and str(endpoint_marker.get("destination", "")) == self.name
        )
        is_source = bool(
            source_marker
            and source_marker.get("guard") == "source"
        )
        if is_destination or is_source or already_visited:
            rejected = self._base_message(inbound_handle, expires_at)
            return [SendAction(peer, T_CASCADE_REJECT, rejected)]

        cell = RelayCell(
            inbound_handle=inbound_handle,
            previous_peer=peer,
            expires_at=expires_at,
            build_remaining=remaining,
            build_capsule=capsule,
            source_guard=source_guard,
            route_fingerprint=fingerprint,
        )
        self._relay_in[inbound_handle] = cell

        if remaining > 1:
            return self._advance_relay_locked(cell)

        cell.state = "probing"
        actions: List[CascadeAction] = []
        for candidate in self.members:
            if candidate == self.name:
                continue
            probe_handle = self._new_handle()
            cell.probe_handles[candidate] = probe_handle
            self._relay_out[probe_handle] = cell
            probe = self._base_message(probe_handle, expires_at)
            probe["capsule"] = capsule
            actions.append(SendAction(candidate, T_CASCADE_PROBE, probe))
        if not actions:
            raise CascadeProtocolError("terminal relay has no probe candidates")
        return actions

    def _advance_relay_locked(self, cell: RelayCell) -> List[CascadeAction]:
        candidates = [
            candidate
            for candidate in self.members
            if candidate not in (
                self.name,
                cell.previous_peer,
                *cell.rejected_peers,
            )
        ]
        if not candidates:
            rejected = self._base_message(cell.inbound_handle, cell.expires_at)
            previous_peer = cell.previous_peer
            self._remove_relay_cell_locked(cell)
            return [SendAction(previous_peer, T_CASCADE_REJECT, rejected)]
        next_peer = self._select(f"relay-{cell.build_remaining}", candidates)
        outbound_handle = self._new_handle()
        cell.outbound_handle = outbound_handle
        cell.next_peer = next_peer
        self._relay_out[outbound_handle] = cell
        forwarded = self._base_message(outbound_handle, cell.expires_at)
        forwarded.update({
            "remaining": cell.build_remaining - 1,
            "capsule": cell.build_capsule,
            "source_guard": cell.source_guard,
        })
        return [SendAction(next_peer, T_CASCADE_BUILD, forwarded)]

    def _receive_reject_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        cell = self._relay_out.get(handle)
        if cell is not None:
            if cell.next_peer != peer or cell.outbound_handle != handle:
                raise CascadeProtocolError("cascade rejection arrived from the wrong neighbor")
            self._relay_out.pop(handle, None)
            cell.rejected_peers.add(peer)
            cell.outbound_handle = ""
            cell.next_peer = ""
            return self._advance_relay_locked(cell)

        source = self._source_routes.get(handle)
        if source is not None and source.adjacent_peer == peer:
            self._remove_source_route_locked(source)
            return []
        raise CascadeProtocolError("cascade rejection has no local route state")

    def _rebuild_source_locked(
        self,
        route: EndpointRoute,
        payload: bytes,
        metadata: Mapping[str, Any],
        excluded_first_hops: Iterable[str] = (),
    ) -> List[CascadeAction]:
        destination = route.remote_peer
        hops = route.hops
        pending = list(route.pending_forward)
        excluded = set(str(peer) for peer in excluded_first_hops)
        candidates = [
            peer
            for peer in self.members
            if peer not in (self.name, destination) and peer not in excluded
        ]
        self._remove_source_route_locked(route)
        if not candidates:
            return []
        first_hop = self._select("first-hop-recovery", candidates)
        actions = self.start_route(
            destination,
            hops,
            bytes(payload),
            dict(metadata),
            first_hop=first_hop,
        )
        rebuilt = self._source_route_for_remote_locked(destination)
        if rebuilt is not None:
            for _sequence, queued_payload, queued_metadata in pending:
                if hashlib.sha256(queued_payload).hexdigest() == rebuilt.initial_payload_digest:
                    continue
                sequence = rebuilt.next_sequence
                rebuilt.next_sequence += 1
                rebuilt.pending_forward.append(
                    (sequence, bytes(queued_payload), dict(queued_metadata))
                )
        return actions

    def _receive_abort_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        cell = self._relay_out.get(handle)
        if cell is not None:
            if cell.next_peer != peer:
                raise CascadeProtocolError("cascade abort arrived from the wrong neighbor")
            aborted = self._base_message(cell.inbound_handle, cell.expires_at)
            previous_peer = cell.previous_peer
            self._remove_relay_cell_locked(cell)
            return [SendAction(previous_peer, T_CASCADE_ABORT, aborted)]

        source = self._source_routes.get(handle)
        if source is None or source.adjacent_peer != peer:
            raise CascadeProtocolError("cascade abort has no local source route")
        payload = source.last_forward_payload or source.initial_payload
        metadata = source.last_forward_metadata or source.initial_metadata
        return self._rebuild_source_locked(source, payload, metadata)

    def handle_send_failure(
        self,
        peer: str,
        message_type: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        """Repair local cascade state after final hop-delivery failure."""

        peer = str(peer)
        with self._lock:
            self._cleanup_locked()
            try:
                handle = self._valid_handle(message.get("h"))
            except CascadeProtocolError:
                return []

            if message_type == T_CASCADE_BUILD:
                cell = self._relay_out.get(handle)
                if cell is not None and cell.next_peer == peer:
                    self._relay_out.pop(handle, None)
                    cell.rejected_peers.add(peer)
                    cell.outbound_handle = ""
                    cell.next_peer = ""
                    return self._advance_relay_locked(cell)
                source = self._source_routes.get(handle)
                if source is not None and source.adjacent_peer == peer:
                    return self._rebuild_source_locked(
                        source,
                        source.initial_payload,
                        source.initial_metadata,
                        excluded_first_hops=(peer,),
                    )
                return []

            if message_type == T_CASCADE_PROBE:
                cell = self._relay_out.get(handle)
                if cell is not None and cell.probe_handles.get(peer) == handle:
                    self._relay_out.pop(handle, None)
                    cell.probe_handles.pop(peer, None)
                return []

            if message_type == T_CASCADE_DATA:
                source = self._source_routes.get(handle)
                if source is not None and source.adjacent_peer == peer:
                    try:
                        _sequence, payload, metadata = self._open_packet(
                            source,
                            "fwd",
                            dict(message.get("packet") or {}),
                        )
                    except CascadeProtocolError:
                        payload = source.last_forward_payload or source.initial_payload
                        metadata = source.last_forward_metadata or source.initial_metadata
                    return self._rebuild_source_locked(
                        source,
                        payload,
                        metadata,
                        excluded_first_hops=(peer,),
                    )
                cell = self._relay_out.get(handle)
                if cell is not None and cell.next_peer == peer:
                    aborted = self._base_message(cell.inbound_handle, cell.expires_at)
                    previous_peer = cell.previous_peer
                    self._remove_relay_cell_locked(cell)
                    return [SendAction(previous_peer, T_CASCADE_ABORT, aborted)]
                return []

            if message_type in (T_CASCADE_ACCEPT, T_CASCADE_BACK):
                cell = self._relay_in.get(handle)
                if cell is not None and cell.previous_peer == peer:
                    self._remove_relay_cell_locked(cell)
                endpoint = self._endpoint_routes.get(handle)
                if endpoint is not None and endpoint.adjacent_peer == peer:
                    self._remove_endpoint_route_locked(endpoint)
                return []
            return []

    def _receive_probe_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, expires_at = self._check_message(message)
        capsule = dict(message.get("capsule") or {})
        endpoint = self.identity.try_open(capsule)
        if endpoint is None:
            return []
        try:
            if int(endpoint.get("v", 0)) != CASCADE_VERSION:
                raise CascadeProtocolError("unsupported endpoint capsule version")
            source = str(endpoint["source"])
            destination = str(endpoint["destination"])
            route_tag = str(endpoint["route_tag"])
            hops = validate_hop_count(endpoint["hops"], 2, self.max_hops)
            capsule_expiry = float(endpoint["expires_at"])
            initial_payload, initial_metadata = self._open_wire_payload(endpoint["initial"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CascadeProtocolError("invalid endpoint capsule") from exc
        if destination != self.name:
            return []
        if source not in self.members or source == self.name:
            raise CascadeProtocolError("invalid source in endpoint capsule")
        if capsule_expiry <= self._now() or abs(capsule_expiry - expires_at) > 1.0:
            raise CascadeProtocolError("endpoint capsule expiry mismatch")

        previous_handle = self._endpoint_by_tag.get(route_tag)
        if previous_handle:
            previous = self._endpoint_routes.get(previous_handle)
            if previous and previous.adjacent_peer == peer and previous.local_handle == handle:
                accept = self._base_message(handle, previous.expires_at)
                accept["proof"] = self._seal_packet(
                    previous,
                    "accept",
                    0,
                    b"",
                    {"accepted_by": self.name},
                )
                return [SendAction(peer, T_CASCADE_ACCEPT, accept)]
            return []

        route = EndpointRoute(
            local_handle=handle,
            adjacent_peer=peer,
            remote_peer=source,
            route_tag=route_tag,
            route_key=self.identity.route_key(source, route_tag),
            expires_at=min(expires_at, capsule_expiry),
            hops=hops,
            state="active",
        )
        self._endpoint_routes[handle] = route
        self._endpoint_by_remote[source] = handle
        self._endpoint_by_tag[route_tag] = handle
        accept = self._base_message(handle, route.expires_at)
        accept["proof"] = self._seal_packet(
            route,
            "accept",
            0,
            b"",
            {"accepted_by": self.name},
        )
        delivery_metadata = dict(initial_metadata)
        delivery_metadata.update({
            "cascade": True,
            "cascade_direction": "fwd",
            "cascade_remote_peer": source,
            "cascade_hops": hops,
            "cascade_route_ref": route.local_route_ref,
        })
        return [
            SendAction(peer, T_CASCADE_ACCEPT, accept),
            DeliverAction(
                direction="fwd",
                remote_peer=source,
                payload=initial_payload,
                metadata=delivery_metadata,
                local_route_ref=route.local_route_ref,
            ),
        ]

    def _receive_accept_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        proof = dict(message.get("proof") or {})
        cell = self._relay_out.get(handle)
        if cell is not None:
            if cell.state == "probing":
                if cell.probe_handles.get(peer) != handle:
                    raise CascadeProtocolError("probe acceptance arrived on the wrong local handle")
                for probe_handle in list(cell.probe_handles.values()):
                    if probe_handle != handle and self._relay_out.get(probe_handle) is cell:
                        self._relay_out.pop(probe_handle, None)
                cell.probe_handles = {peer: handle}
                cell.outbound_handle = handle
                cell.next_peer = peer
            elif cell.next_peer != peer or cell.outbound_handle != handle:
                raise CascadeProtocolError("cascade acceptance arrived from the wrong neighbor")
            cell.state = "active"
            accepted = self._base_message(cell.inbound_handle, cell.expires_at)
            accepted["proof"] = proof
            return [SendAction(cell.previous_peer, T_CASCADE_ACCEPT, accepted)]

        source = self._source_routes.get(handle)
        if source is None:
            raise CascadeProtocolError("acceptance has no local cascade state")
        if source.adjacent_peer != peer:
            raise CascadeProtocolError("source acceptance arrived from the wrong first hop")
        sequence, proof_payload, proof_metadata = self._open_packet(
            source,
            "accept",
            proof,
        )
        if (
            sequence != 0
            or proof_payload
            or str(proof_metadata.get("accepted_by", "")) != source.remote_peer
        ):
            raise CascadeProtocolError("invalid endpoint acceptance proof")
        already_active = source.state == "active"
        source.state = "active"
        actions: List[CascadeAction] = []
        if not already_active:
            actions.append(RouteReadyAction(
                remote_peer=source.remote_peer,
                local_route_ref=source.local_route_ref,
                hops=source.hops,
            ))
        pending = list(source.pending_forward)
        source.pending_forward.clear()
        for sequence, payload, metadata in pending:
            actions.append(self._forward_action(source, sequence, payload, metadata))
        return actions

    def _receive_data_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        packet = dict(message.get("packet") or {})
        endpoint = self._endpoint_routes.get(handle)
        if endpoint is not None:
            if endpoint.adjacent_peer != peer:
                raise CascadeProtocolError("forward data arrived from the wrong terminal relay")
            sequence, payload, metadata = self._open_packet(endpoint, "fwd", packet)
            if sequence in endpoint.seen_forward:
                return []
            endpoint.seen_forward.add(sequence)
            delivery_metadata = dict(metadata)
            delivery_metadata.update({
                "cascade": True,
                "cascade_direction": "fwd",
                "cascade_remote_peer": endpoint.remote_peer,
                "cascade_hops": endpoint.hops,
                "cascade_route_ref": endpoint.local_route_ref,
            })
            return [DeliverAction(
                direction="fwd",
                remote_peer=endpoint.remote_peer,
                payload=payload,
                metadata=delivery_metadata,
                local_route_ref=endpoint.local_route_ref,
            )]

        cell = self._relay_in.get(handle)
        if cell is None or cell.previous_peer != peer or cell.state != "active":
            raise CascadeProtocolError("forward data has no active relay cell")
        forwarded = self._base_message(cell.outbound_handle, cell.expires_at)
        forwarded["packet"] = packet
        return [SendAction(cell.next_peer, T_CASCADE_DATA, forwarded)]

    def _receive_back_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        packet = dict(message.get("packet") or {})
        source = self._source_routes.get(handle)
        if source is not None:
            if source.adjacent_peer != peer:
                raise CascadeProtocolError("reverse data arrived from the wrong first hop")
            sequence, payload, metadata = self._open_packet(source, "back", packet)
            if sequence in source.seen_reverse:
                return []
            source.seen_reverse.add(sequence)
            delivery_metadata = dict(metadata)
            delivery_metadata.update({
                "cascade": True,
                "cascade_direction": "back",
                "cascade_remote_peer": source.remote_peer,
                "cascade_hops": source.hops,
                "cascade_route_ref": source.local_route_ref,
            })
            return [DeliverAction(
                direction="back",
                remote_peer=source.remote_peer,
                payload=payload,
                metadata=delivery_metadata,
                local_route_ref=source.local_route_ref,
            )]

        cell = self._relay_out.get(handle)
        if cell is None or cell.next_peer != peer or cell.state != "active":
            raise CascadeProtocolError("reverse data has no active relay cell")
        forwarded = self._base_message(cell.inbound_handle, cell.expires_at)
        forwarded["packet"] = packet
        return [SendAction(cell.previous_peer, T_CASCADE_BACK, forwarded)]

    def _receive_close_locked(
        self,
        peer: str,
        message: Mapping[str, Any],
    ) -> List[CascadeAction]:
        handle, _expires_at = self._check_message(message)
        cell = self._relay_in.get(handle)
        if cell is not None and cell.previous_peer == peer:
            actions: List[CascadeAction] = []
            if cell.outbound_handle and cell.next_peer:
                forwarded = self._base_message(cell.outbound_handle, cell.expires_at)
                actions.append(SendAction(cell.next_peer, T_CASCADE_CLOSE, forwarded))
            self._remove_relay_cell_locked(cell)
            return actions
        endpoint = self._endpoint_routes.get(handle)
        if endpoint is not None and endpoint.adjacent_peer == peer:
            self._remove_endpoint_route_locked(endpoint)
            return []
        return []

    def close_source_route(self, destination: str) -> List[CascadeAction]:
        with self._lock:
            route = self._source_route_for_remote_locked(str(destination))
            if route is None:
                return []
            message = self._base_message(route.local_handle, route.expires_at)
            action = SendAction(route.adjacent_peer, T_CASCADE_CLOSE, message)
            self._remove_source_route_locked(route)
            return [action]

    def has_source_route(self, destination: str, active_only: bool = False) -> bool:
        with self._lock:
            self._cleanup_locked()
            route = self._source_route_for_remote_locked(str(destination))
            return bool(route and (not active_only or route.state == "active"))

    def has_endpoint_route(self, source: str) -> bool:
        with self._lock:
            self._cleanup_locked()
            return self._endpoint_route_for_remote_locked(str(source)) is not None

    def cleanup(self) -> Dict[str, int]:
        with self._lock:
            return self._cleanup_locked()

    def _cleanup_locked(self) -> Dict[str, int]:
        now = self._now()
        removed_relays = 0
        seen_cells: Set[int] = set()
        for cell in list(self._relay_in.values()):
            marker = id(cell)
            if marker in seen_cells:
                continue
            seen_cells.add(marker)
            if cell.expires_at <= now:
                self._remove_relay_cell_locked(cell)
                removed_relays += 1

        removed_sources = 0
        for route in list(self._source_routes.values()):
            if route.expires_at <= now:
                self._remove_source_route_locked(route)
                removed_sources += 1
        removed_endpoints = 0
        for route in list(self._endpoint_routes.values()):
            if route.expires_at <= now:
                self._remove_endpoint_route_locked(route)
                removed_endpoints += 1
        for key, expires_at in list(self._seen_deliveries.items()):
            if expires_at <= now:
                self._seen_deliveries.pop(key, None)
        return {
            "relay_cells": removed_relays,
            "source_routes": removed_sources,
            "endpoint_routes": removed_endpoints,
        }

    def _source_route_for_remote_locked(self, remote: str) -> Optional[EndpointRoute]:
        handle = self._source_by_remote.get(remote, "")
        return self._source_routes.get(handle)

    def _endpoint_route_for_remote_locked(self, remote: str) -> Optional[EndpointRoute]:
        handle = self._endpoint_by_remote.get(remote, "")
        return self._endpoint_routes.get(handle)

    def _remove_relay_cell_locked(self, cell: RelayCell) -> None:
        if self._relay_in.get(cell.inbound_handle) is cell:
            self._relay_in.pop(cell.inbound_handle, None)
        for handle, indexed in list(self._relay_out.items()):
            if indexed is cell:
                self._relay_out.pop(handle, None)

    def _remove_source_route_locked(self, route: EndpointRoute) -> None:
        self._source_routes.pop(route.local_handle, None)
        if self._source_by_remote.get(route.remote_peer) == route.local_handle:
            self._source_by_remote.pop(route.remote_peer, None)

    def _remove_endpoint_route_locked(self, route: EndpointRoute) -> None:
        self._endpoint_routes.pop(route.local_handle, None)
        if self._endpoint_by_remote.get(route.remote_peer) == route.local_handle:
            self._endpoint_by_remote.pop(route.remote_peer, None)
        if self._endpoint_by_tag.get(route.route_tag) == route.local_handle:
            self._endpoint_by_tag.pop(route.route_tag, None)

    def relay_knowledge(self) -> List[Dict[str, Any]]:
        """Return the exact route facts available to this node as a relay."""

        with self._lock:
            self._cleanup_locked()
            return [
                {
                    "previous_peer": cell.previous_peer,
                    "next_peer": cell.next_peer,
                    "inbound_handle": cell.inbound_handle,
                    "outbound_handle": cell.outbound_handle,
                    "state": cell.state,
                }
                for cell in self._relay_in.values()
            ]

    def local_counts(self) -> Dict[str, int]:
        with self._lock:
            self._cleanup_locked()
            return {
                "relay_cells": len(self._relay_in),
                "source_routes": len(self._source_routes),
                "endpoint_routes": len(self._endpoint_routes),
                "dedup_entries": len(self._seen_deliveries),
            }


def generate_identity_set(names: Sequence[str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Generate private/public hex maps for tests or explicit lab provisioning."""

    private_hex: Dict[str, str] = {}
    public_hex: Dict[str, str] = {}
    for name in dict.fromkeys(str(value) for value in names):
        private_key = x25519.X25519PrivateKey.generate()
        private_bytes = private_key.private_bytes_raw()
        private_hex[name] = private_bytes.hex()
        public_hex[name] = xpub_bytes(private_key.public_key()).hex()
    return private_hex, public_hex
