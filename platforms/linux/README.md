# Linux profile

Linux profile installs the overlay as a strongSwan-aware endpoint and
intermediate node.

## What it installs

- Python overlay daemon.
- IKE UDP/500 and IKE-over-UDP/4500 capture through nftables.
- XFRM bypass rules for overlay UDP/9000 traffic.
- systemd template service.
- Docker / Dual-NAT WAN adapter (`platforms/linux/docker-wan-nat/`) with authenticated NAT endpoint roaming, `--ike-local-ip` raw injection, and `ESP-in-UDP` `notrack` firewall rules.

## Docker / Dual-NAT WAN Deployment

For containerized multi-hop WAN deployments behind NAT, see [`docker-wan-nat/README.md`](docker-wan-nat/README.md).

## Install

```bash
sudo NODE_NAME=User1 CONFIG_SOURCE=../../examples/overlay.sample.json ./install.sh
```

## Check

```bash
systemctl status adaptive-ipsec-overlay@User1
tail -f /var/log/hybrid-overlay-User1.log
```
