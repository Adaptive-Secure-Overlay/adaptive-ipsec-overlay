# -*- coding: utf-8 -*-
"""Offline installer for an authenticated IPsec/IKE cascade registry update."""

import argparse
import json

from trust_registry import TrustRegistryStore


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--trust-root", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--backup", required=True)
    parser.add_argument("--nodes", required=True, help="comma-separated exact node set")
    args = parser.parse_args()
    nodes = tuple(item.strip() for item in args.nodes.split(",") if item.strip())
    if not nodes:
        parser.error("--nodes must contain at least one node")
    verified = TrustRegistryStore(
        args.registry,
        args.trust_root,
        args.state,
        args.backup,
    ).install_update(args.candidate, nodes)
    print(json.dumps(verified.status(), ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
