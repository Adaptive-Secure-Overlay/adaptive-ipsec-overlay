#!/usr/bin/env python3
"""Start node_daemon after applying isolated per-user IP overrides."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import runpy

import config


for user_name, user_config in config.USERS.items():
    variable = f"OVERLAY_{user_name.upper()}_IP"
    override = os.environ.get(variable, "").strip()
    if not override:
        continue
    ipaddress.ip_address(override)
    user_config["ip"] = override

runpy.run_path(str(Path(__file__).with_name("node_daemon.py")), run_name="__main__")
