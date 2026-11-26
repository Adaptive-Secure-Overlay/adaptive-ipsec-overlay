# Linux Docker / Dual-NAT WAN Adapter (`strongSwan` + `nftables` + Python MCC)

This directory packages the container-ready wrapper around [`core/node_daemon.py`](../../../core/node_daemon.py) and [`core/ike_proxy.py`](../../../core/ike_proxy.py) validated on a live 4-node geographically distributed Dual-NAT WAN testbed (`Node A -> Node X1 -> Node X2 -> Node B`).

## Why This Adapter Exists

Deploying the Python IPsec control-plane core inside isolated Docker Compose containers behind residential or edge NAT requires two infrastructure additions that do not alter the core cryptography or protocol semantics:

1. **Authenticated NAT endpoint roaming (`wan_nat_adapter.py`):**
   - Nodes behind NAT or Docker bridge masquerading arrive from translated `(ip, port)` tuples that differ from their static `overlay_ip:port` entries.
   - `WanNatNodeDaemon` learns and updates a peer's dynamic NAT address **only after** successful AES-GCM `link_decrypt` authentication or completed `MGMT_AUTH`, using a scoped reply override during `MGMT_INIT` so unauthenticated spoofed datagrams cannot hijack an active session binding.
2. **Container-local raw injection (`--ike-local-ip`):**
   - Inside a bridge-networked container (e.g., RFC 5737 `198.51.100.10`), `charon` binds to the container's local interface while overlay metadata carries the public underlay identity (`192.0.2.10`).
   - `WanNatIkeProxy` targets `--ike-local-ip` on raw `IPPROTO_RAW` injection (`SO_MARK 0x53`), while `send_ike_datagram()` translates the local IP back to the node's underlay identity.
3. **`ESP-in-UDP` `notrack` firewall rule ([`scripts/ike_proxy_nft_apply.sh`](../../../scripts/ike_proxy_nft_apply.sh)):**
   - Adds `output_raw` rules marking `UDP/4500` packets with non-zero SPI (`@th,64,32 != 0x00000000`) and 1-byte NAT-T keepalives (`udp length 9`) as `notrack`.
   - Prevents Linux `conntrack` entries created by redirected IKE/4500 packets from capturing subsequent direct `ESP-in-UDP` data-plane traffic behind NAT.

## Live Dual-NAT WAN Verification Summary (CPython 3.14.10 + `strongSwan 6.0.1`)

All addresses and host identities below are anonymized; full 2×2 comparative datasets across `{Python, Rust} × {IPsec, WireGuard}` are published in [`Adaptive-Secure-Overlay/adaptive-overlay-experiments`](https://github.com/Adaptive-Secure-Overlay/adaptive-overlay-experiments/tree/main/wan-2x2-benchmark-20261126).

| Metric | Observed Result |
| :--- | :--- |
| Warm handshake (`PRECONNECT_ENABLED=1`, 3 runs) | `234.6 / 247.5 / 354.0 ms` (median `247.5 ms`) |
| Cold handshake (`PRECONNECT_ENABLED=0`, sync `serve_forever` loop) | `36,109.8 ms` (confirms why `PRECONNECT_ENABLED=1` is required in Python) |
| Direct control leakage (`tcpdump` on both hosts `A` & `B`) | `0` (`UDP/500 = 0`, `UDP/4500 Non-ESP = 0`, `overlay A<->B = 0`) |
| Steady-state tunnel ICMP RTT (10 probes) | `23.10 / 23.94 / 24.43 ms` (`0%` loss) |
| `iperf3` TCP `10 s` (1-stream / 4-stream / 4-stream reverse, recv) | `70.8 / 71.0 / 87.3 Mbps` (`> 307.8 MB`, `314,050` direct ESP pkts) |
| Live `CHILD_SA` / `IKE_SA` rekey under continuous ping | `132.4 ms` / `88.4 ms`, **`0 / 40` packet loss**, `0` direct IKE |
| Peak overlay RAM (`VmHWM`) | `41.1–43.1 MB` (`+ 9.4–11.2 MB charon`) |

## Operational Note on `PRECONNECT_ENABLED`

Because `core/node_daemon.py` executes `serve_forever()` in a single receive loop and blocks inside `ensure_session()`, keep `PRECONNECT_ENABLED=1` enabled for Python relays and endpoints. For zero-preconnect lazy cold starts (`529 ms` IPsec / `128 ms` WireGuard), see the Rust `tokio` implementation in [`Adaptive-Secure-Overlay/cascade-control-overlay`](https://github.com/Adaptive-Secure-Overlay/cascade-control-overlay).

## Unit Tests

```bash
PYTHONPATH=core python3 -m unittest core/tests/test_nat_adapter.py -v
```
