# -*- coding: utf-8 -*-
"""Unit tests for the Docker / Dual-NAT IPsec adapter and nftables notrack rules."""

from __future__ import annotations

import importlib.util
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

CORE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = CORE_DIR.parent
ADAPTER_PATH = REPO_ROOT / "platforms" / "linux" / "docker-wan-nat" / "wan_nat_adapter.py"
NFT_SCRIPT_PATH = REPO_ROOT / "scripts" / "ike_proxy_nft_apply.sh"

if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402

import config  # noqa: E402
from crypto_util import aesgcm_encrypt, xpub_bytes  # noqa: E402
from node_daemon import MgmtSession  # noqa: E402
from protocol import (  # noqa: E402
    T_I1,
    T_MGMT_AUTH,
    T_MGMT_INIT,
    jdump,
)


def _load_adapter_module():
    spec = importlib.util.spec_from_file_location("wan_nat_adapter_mod", ADAPTER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_stub_daemon(adapter_mod, name: str = "User1", ike_local_ip: str = "198.51.100.10"):
    """Construct WanNatNodeDaemon without binding a real UDP socket."""
    daemon = adapter_mod.WanNatNodeDaemon.__new__(adapter_mod.WanNatNodeDaemon)
    daemon.name = name
    daemon.logger = mock.MagicMock()
    daemon.lock = threading.Lock()
    daemon.running = True
    daemon.sessions = {}
    daemon.pending = {}
    daemon.hs_initresp = {}
    daemon.hs_authresp = {}
    daemon.hs_init_ev = {}
    daemon.hs_auth_ev = {}
    daemon.link_frag_buf = {}
    daemon._nat_addrs = {}
    daemon._pending_nat_addrs = {}
    daemon._reply_override_addr = None
    daemon._current_rx_src = None
    daemon._ike_local_ip = ike_local_ip
    daemon.sent_packets = []

    def _fake_send_peer(peer: str, payload: bytes):
        daemon.sent_packets.append((peer, daemon.peer_addr(peer), payload))

    daemon.send_peer = _fake_send_peer
    return daemon


class WanNatAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.adapter = _load_adapter_module()
        cls.users = list(config.USERS.keys())
        assert len(cls.users) >= 2, "config.USERS must contain at least two nodes"
        cls.node_a = cls.users[0]
        cls.node_b = cls.users[1]

    def test_ike_local_ip_translation_and_injection_target(self):
        underlay = "192.0.2.10"
        local = "198.51.100.10"
        self.assertEqual(
            self.adapter.map_ike_source_ip(local, local, underlay),
            underlay,
        )
        self.assertEqual(
            self.adapter.map_ike_source_ip("192.0.2.99", local, underlay),
            "192.0.2.99",
        )
        self.assertEqual(
            self.adapter.resolve_injection_target_ip(local, underlay),
            local,
        )
        self.assertEqual(
            self.adapter.resolve_injection_target_ip("", underlay),
            underlay,
        )

    def test_aead_authenticated_packet_updates_nat_roaming_address(self):
        daemon = _make_stub_daemon(self.adapter, name=self.node_a)
        key = secrets.token_bytes(32)
        sid = "sid1234567890abc"
        daemon.sessions[self.node_b] = MgmtSession(peer=self.node_b, sid=sid, key=key)

        roamed_src = ("203.0.113.44", 54321)
        aad = f"{T_I1}:{self.node_b}->{self.node_a}:{sid}".encode()
        nonce, ct = aesgcm_encrypt(key, b"hello-over-nat", aad=aad)
        msg = {
            "t": T_I1,
            "sid": sid,
            "from": self.node_b,
            "to": self.node_a,
            "nonce": nonce.hex(),
            "ct": ct.hex(),
            "meta": {},
        }

        daemon._current_rx_src = roamed_src
        plain = daemon.link_decrypt(msg)
        self.assertEqual(plain, b"hello-over-nat")
        self.assertEqual(daemon.peer_addr(self.node_b), roamed_src)
        self.assertEqual(daemon.peer_from_src(roamed_src), self.node_b)

    def test_forged_aead_packet_cannot_hijack_nat_binding(self):
        daemon = _make_stub_daemon(self.adapter, name=self.node_a)
        key = secrets.token_bytes(32)
        sid = "sidabcdef0123456"
        legit_src = ("203.0.113.10", 41000)
        attacker_src = ("198.51.100.250", 60000)
        daemon.sessions[self.node_b] = MgmtSession(peer=self.node_b, sid=sid, key=key)
        daemon._nat_addrs[self.node_b] = legit_src

        bad_msg = {
            "t": T_I1,
            "sid": sid,
            "from": self.node_b,
            "to": self.node_a,
            "nonce": secrets.token_bytes(12).hex(),
            "ct": secrets.token_bytes(32).hex(),
            "meta": {},
        }

        daemon._current_rx_src = attacker_src
        with self.assertRaises(Exception):
            daemon.link_decrypt(bad_msg)
        self.assertEqual(daemon.peer_addr(self.node_b), legit_src)

    def test_unauthenticated_mgmt_init_does_not_overwrite_existing_nat_binding(self):
        daemon = _make_stub_daemon(self.adapter, name=self.node_a)
        legit_src = ("203.0.113.10", 41000)
        spoof_src = ("198.51.100.251", 61234)
        daemon._nat_addrs[self.node_b] = legit_src

        i_priv = x25519.X25519PrivateKey.generate()
        init_pkt = {
            "t": T_MGMT_INIT,
            "sid": "spoofsid00000001",
            "from": self.node_b,
            "to": self.node_a,
            "ni": secrets.token_bytes(16).hex(),
            "ke": xpub_bytes(i_priv.public_key()).hex(),
        }
        daemon.handle_packet(jdump(init_pkt), spoof_src)

        # Reply goes back to spoof_src via scoped override, but active NAT binding stays intact.
        self.assertEqual(len(daemon.sent_packets), 1)
        self.assertEqual(daemon.sent_packets[0][1], spoof_src)
        self.assertEqual(daemon.peer_addr(self.node_b), legit_src)

    def test_completed_mgmt_auth_promotes_roamed_nat_address(self):
        daemon = _make_stub_daemon(self.adapter, name=self.node_a)
        roamed_src = ("203.0.113.77", 51515)
        sid = "authsid000000001"
        ni = secrets.token_bytes(16)
        i_priv = x25519.X25519PrivateKey.generate()

        init_pkt = {
            "t": T_MGMT_INIT,
            "sid": sid,
            "from": self.node_b,
            "to": self.node_a,
            "ni": ni.hex(),
            "ke": xpub_bytes(i_priv.public_key()).hex(),
        }
        daemon.handle_packet(jdump(init_pkt), roamed_src)
        self.assertEqual(len(daemon.sent_packets), 1)

        resp = json.loads(daemon.sent_packets[0][2].decode("utf-8"))
        nr = bytes.fromhex(resp["nr"])
        r_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(resp["ke"]))
        shared = i_priv.exchange(r_pub)
        label = f"{self.node_b}-{self.node_a}"
        kd = daemon.mgmt_kdf(shared, ni, nr, label=label)
        aad = f"AUTH:{label}:{self.node_b}->{self.node_a}:{sid}".encode()
        n1, c1 = aesgcm_encrypt(kd, b"ID=peer|AUTH=ok", aad=aad)

        auth_pkt = {
            "t": T_MGMT_AUTH,
            "sid": sid,
            "from": self.node_b,
            "to": self.node_a,
            "nonce": n1.hex(),
            "ct": c1.hex(),
        }
        daemon.handle_packet(jdump(auth_pkt), roamed_src)

        self.assertIn(self.node_b, daemon.sessions)
        self.assertEqual(daemon.peer_addr(self.node_b), roamed_src)

    def test_nft_script_emits_esp_in_udp_and_keepalive_notrack_rules(self):
        script_text = NFT_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("@th,64,32 != 0x00000000 notrack", script_text)
        self.assertIn("udp dport 4500 udp length 9 notrack", script_text)
        self.assertIn("@th,64,32 0x00000000 redirect to", script_text)


if __name__ == "__main__":
    unittest.main()
