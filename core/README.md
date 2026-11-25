# Adaptive IPsec Overlay — Protocol & Control-Plane Core (Python)

Updated universal-cascade & signed Ed25519 trust-registry Python core:

- `node_daemon.py` — main adaptive routed overlay control-plane daemon
- `universal_cascade.py` & `cascade_data_plane.py` — multi-hop universal cascade routing & data-plane orchestration
- `trust_registry.py` & `trust_registry_admin.py` — fail-closed Ed25519 signed active-node trust registry with anti-rollback state & atomic recovery
- `ike_proxy.py`, `conntrack_netlink.py`, `packet_capture.py` — IKE UDP signaling proxy and Linux netlink/capture helpers
- `config.py`, `protocol.py`, `crypto_util.py`, `client.py`, `logging_util.py` — configuration schema, wire protocol, crypto utilities
- `tests/` — unit tests for universal cascade (`test_universal_cascade.py`, `test_universal_cascade_daemon.py`) and signed trust registry (`test_trust_registry.py`)
