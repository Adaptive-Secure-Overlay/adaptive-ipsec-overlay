# -*- coding: utf-8 -*-

import json
import os
from typing import Dict

from trust_registry import load_verified_registry_from_environment

USER13_OVERLAY_IP = os.environ.get("USER13_OVERLAY_IP", "192.168.95.129").strip()

# ЕДИНЫЙ справочник пользователей (это же узлы сети)
# >>> СЮДА ВБИВАЕШЬ IP <<<
USERS: Dict[str, dict] = {
    "User1": {"ip": "192.168.101.10", "port": 9000, "password": "1111"},
    "User2": {"ip": "192.168.102.10", "port": 9000, "password": "2222"},
    "User3": {"ip": "192.168.103.10", "port": 9000, "password": "3333"},
    "User4": {"ip": "192.168.104.10", "port": 9000, "password": "4444"},
    "User5": {"ip": "192.168.105.10", "port": 9000, "password": "5555"},
    "User6": {"ip": "192.168.106.10", "port": 9000, "password": "6666"},
    "User7": {"ip": "192.168.107.10", "port": 9000, "password": "7777"},
    "User8": {"ip": "192.168.108.10", "port": 9000, "password": "8888"},
    "User9": {"ip": "192.168.109.10", "port": 9000, "password": "9999"},
    "User10": {"ip": "192.168.110.10", "port": 9000, "password": "1010"},
    "User11": {"ip": "10.255.11.2", "port": 9000, "password": "11111"},
    "User12": {"ip": "10.255.12.2", "port": 9000, "password": "121212"},
    "User13": {
        "ip": "192.168.113.199",
        "overlay_ip": USER13_OVERLAY_IP or "192.168.113.199",
        "port": 9000,
        "password": "131313",
        "sidecar_inject": True,
    },
}

_overlay_user_ips_env = os.environ.get("OVERLAY_USER_IPS", "").strip()
if _overlay_user_ips_env:
    for item in _overlay_user_ips_env.split(","):
        if "=" not in item:
            continue
        name, address = (part.strip() for part in item.split("=", 1))
        if name in USERS and address:
            USERS[name]["overlay_ip"] = address

_active_users_env = os.environ.get("OVERLAY_ACTIVE_USERS", "").strip()
if _active_users_env:
    ACTIVE_USERS = [
        name.strip()
        for name in _active_users_env.split(",")
        if name.strip() in USERS
    ]
    if not ACTIVE_USERS:
        ACTIVE_USERS = list(USERS.keys())
else:
    ACTIVE_USERS = list(USERS.keys())

# Сетевые параметры
UDP_TIMEOUT_S = 2.0
RETRIES = 3
PRECONNECT_ENABLED = os.environ.get("PRECONNECT_ENABLED", "1").lower() not in ("0", "false", "no", "off")

# Полезная нагрузка
I3_LEN = 24

# Предварительные mgmt-сессии включены для full-mesh лаборатории:
# промежуточные узлы уже имеют crypto-session до прихода первого IKE-response.

# =========================
# Реальный IKE -> overlay -> strongSwan adapter
# =========================
# По умолчанию выключено: включается флагом node_daemon.py --ike-proxy.
IKE_PROXY_ENABLED = False

# UDP/500 и UDP/4500 должны быть перенаправлены firewall-правилами на локальные порты.
# Сам strongSwan/charon продолжает слушать штатные 500/4500.
IKE_CAPTURE_BIND = "0.0.0.0"

# Старые общие capture-порты оставлены для совместимости с двухузловой схемой.
IKE_CAPTURE_PORTS = {500: 15000, 4500: 15001}

# Full-mesh режим: nft перенаправляет IKE к разным получателям на разные
# локальные порты. Так адаптер понимает dst_user даже если REDIRECT прячет
# original destination как 127.0.0.1.
IKE_CAPTURE_USER_PORTS = {
    500: {
        "User1": 15101,
        "User2": 15102,
        "User3": 15103,
        "User4": 15104,
        "User5": 15105,
        "User6": 15106,
        "User7": 15107,
        "User8": 15108,
        "User9": 15109,
        "User10": 15110,
        "User11": 15111,
        "User12": 15112,
        "User13": 15113,
    },
    4500: {
        "User1": 15201,
        "User2": 15202,
        "User3": 15203,
        "User4": 15204,
        "User5": 15205,
        "User6": 15206,
        "User7": 15207,
        "User8": 15208,
        "User9": 15209,
        "User10": 15210,
        "User11": 15211,
        "User12": 15212,
        "User13": 15213,
    },
}

# Куда инжектить восстановленные IKE-пакеты внутри локальной машины.
IKE_CHARON_HOST = "127.0.0.1"
IKE_CHARON_PORTS = {500: 500, 4500: 4500}

# Метка сокетов адаптера. Ее надо исключать в firewall-правилах, чтобы не получить петлю.
IKE_SOCKET_MARK = 0x53

# Для корректной подстановки удаленного src_ip:src_port strongSwan требуется IP_TRANSPARENT.
IKE_TRANSPARENT_INJECT_REQUIRED = True

# Fallback для простой двухузловой лаборатории, если firewall не отдает original-dst.
# Например: "User2" на User1 и "User1" на User2. В нормальной схеме оставь пустым.
IKE_PROXY_DEFAULT_DST_USER = os.environ.get("IKE_PROXY_DEFAULT_DST_USER", "").strip()

# Optional signed local bridge for non-IKE endpoint control traffic. The bridge
# is disabled by default and must be explicitly enabled on isolated lab nodes.
MCC_CONTROL_ENABLED = os.environ.get("MCC_CONTROL_ENABLED", "0").lower() in ("1", "true", "yes", "on")
MCC_CONTROL_SHARED_SECRET = os.environ.get("MCC_CONTROL_SHARED_SECRET", "").strip()
MCC_CONTROL_ALLOWED_IPS = {
    value.strip()
    for value in os.environ.get("MCC_CONTROL_ALLOWED_IPS", "127.0.0.1,::1").split(",")
    if value.strip()
}
MCC_CONTROL_DELIVERY_HOST = os.environ.get("MCC_CONTROL_DELIVERY_HOST", "127.0.0.1").strip()
try:
    MCC_CONTROL_DELIVERY_PORT = int(os.environ.get("MCC_CONTROL_DELIVERY_PORT", "9000"))
except ValueError:
    MCC_CONTROL_DELIVERY_PORT = 9000
try:
    MCC_CONTROL_DELIVERY_TIMEOUT_S = max(
        1.0,
        float(os.environ.get("MCC_CONTROL_DELIVERY_TIMEOUT_S", "30")),
    )
except ValueError:
    MCC_CONTROL_DELIVERY_TIMEOUT_S = 30.0
try:
    MCC_CONTROL_REQUEST_TTL_S = max(
        5.0,
        float(os.environ.get("MCC_CONTROL_REQUEST_TTL_S", "120")),
    )
except ValueError:
    MCC_CONTROL_REQUEST_TTL_S = 120.0

# Сколько ждать построения overlay-маршрута для первой IKE-датаграммы.
IKE_ROUTE_TIMEOUT_S = 10.0

# Маршрут кешируется только на время одного IKE-обмена, чтобы IKE_SA_INIT и
# IKE_AUTH шли одинаковым путем. Новая установка после TTL снова выбирает X1/X2.
IKE_ROUTE_CACHE_TTL_S = float(os.environ.get("IKE_ROUTE_CACHE_TTL_S", "120"))

# Inline/on-the-fly route must fail fast.  If A sent the first IKE packet to X1
# and no reverse response/READY arrived before this timeout, the partial route
# is invalidated and the next IKE retransmit picks a fresh X1.
IKE_INLINE_ROUTE_TIMEOUT_S = float(os.environ.get("IKE_INLINE_ROUTE_TIMEOUT_S", "5"))

# Temporary circuit breaker for a peer that failed route construction.
IKE_ROUTE_COOLDOWN_S = float(os.environ.get("IKE_ROUTE_COOLDOWN_S", "30"))

# Experimental privacy/on-demand overlay mode:
# - A does not disclose final dst=B to X1 while selecting X2.
# - X1 forwards opaque A->X2 bundles and only knows A/X2.
# - X2 learns B and IKE payload, but the initiator locator is sealed by X1
#   for B over a per-connection X25519 X1-B exchange proxied through X2.
IKE_PRIVACY_OVERLAY = os.environ.get("IKE_PRIVACY_OVERLAY", "0").lower() in ("1", "true", "yes", "on")

# Inline/on-the-fly privacy mode:
# - the first captured IKE packet is sent immediately to X1;
# - X1 selects/connects X2 and forwards the selected sealed capsule;
# - A receives the real IKE response from B, not a separate "route ready" ack.
IKE_PRIVACY_INLINE = os.environ.get("IKE_PRIVACY_INLINE", "0").lower() in ("1", "true", "yes", "on")

# Experimental MCC (multiple start connections) mode from dissertation section 2.1.
# It is intentionally opt-in: ordinary overlay operation remains unchanged.
IKE_MCC_ENABLED = os.environ.get("IKE_MCC_ENABLED", "0").lower() in ("1", "true", "yes", "on")

try:
    IKE_MCC_FANOUT = max(1, int(os.environ.get("IKE_MCC_FANOUT", "2")))
except ValueError:
    IKE_MCC_FANOUT = 2

try:
    IKE_MCC_X1_FANOUT = max(1, int(os.environ.get("IKE_MCC_X1_FANOUT", str(IKE_MCC_FANOUT))))
except ValueError:
    IKE_MCC_X1_FANOUT = IKE_MCC_FANOUT

try:
    IKE_MCC_X2_FANOUT = max(1, int(os.environ.get("IKE_MCC_X2_FANOUT", str(IKE_MCC_FANOUT))))
except ValueError:
    IKE_MCC_X2_FANOUT = IKE_MCC_FANOUT

try:
    IKE_MCC_IKE_FANOUT = max(1, int(os.environ.get("IKE_MCC_IKE_FANOUT", str(IKE_MCC_X2_FANOUT))))
except ValueError:
    IKE_MCC_IKE_FANOUT = IKE_MCC_X2_FANOUT

try:
    IKE_MCC_ROUTE_TIMEOUT_S = float(os.environ.get("IKE_MCC_ROUTE_TIMEOUT_S", str(IKE_ROUTE_TIMEOUT_S)))
except ValueError:
    IKE_MCC_ROUTE_TIMEOUT_S = IKE_ROUTE_TIMEOUT_S

try:
    IKE_MCC_ACCEPT_WINDOW_S = max(0.0, float(os.environ.get("IKE_MCC_ACCEPT_WINDOW_S", "0")))
except ValueError:
    IKE_MCC_ACCEPT_WINDOW_S = 0.0

IKE_MCC_ACCEPT_MODE = os.environ.get("IKE_MCC_ACCEPT_MODE", "").strip().lower()
IKE_MCC_ADAPTIVE_ACCEPT = IKE_MCC_ACCEPT_MODE == "adaptive" or os.environ.get(
    "IKE_MCC_ADAPTIVE_ACCEPT", "0"
).lower() in ("1", "true", "yes", "on")

try:
    IKE_MCC_ACCEPT_MIN_COPIES = max(1, int(os.environ.get("IKE_MCC_ACCEPT_MIN_COPIES", "3")))
except ValueError:
    IKE_MCC_ACCEPT_MIN_COPIES = 3

try:
    IKE_MCC_ACCEPT_QUIET_S = max(0.0, float(os.environ.get("IKE_MCC_ACCEPT_QUIET_S", "0.150")))
except ValueError:
    IKE_MCC_ACCEPT_QUIET_S = 0.150

try:
    IKE_MCC_ACCEPT_MAX_CANDIDATES = max(0, int(os.environ.get("IKE_MCC_ACCEPT_MAX_CANDIDATES", "0")))
except ValueError:
    IKE_MCC_ACCEPT_MAX_CANDIDATES = 0

# When enabled, the responder waits until all expected MCC/IKE copies arrive
# before selecting one branch. If not all copies arrive, the accept window is
# used as the deadline; if the window is zero, the route timeout is used.
IKE_MCC_WAIT_ALL_COPIES = os.environ.get("IKE_MCC_WAIT_ALL_COPIES", "0").lower() in ("1", "true", "yes", "on")

# Send the physical MCC fanout from a background worker so the local IKE proxy
# can immediately process the next IKE datagram (usually IKE_AUTH) once the
# selected branch is cached. The fanout is still physically emitted; this only
# removes head-of-line blocking in the daemon.
IKE_MCC_ASYNC_FANOUT = os.environ.get("IKE_MCC_ASYNC_FANOUT", "1").lower() in ("1", "true", "yes", "on")

# MCC deliberately creates bursty control-plane traffic. The overlay transport
# is UDP, so critical MCC service messages are retried and deduplicated by
# message identity. This preserves the physical IKE fanout while avoiding
# accidental branch loss from one dropped service datagram.
try:
    IKE_MCC_LINK_RETRIES = max(1, int(os.environ.get("IKE_MCC_LINK_RETRIES", "6")))
except ValueError:
    IKE_MCC_LINK_RETRIES = 6

try:
    IKE_MCC_LINK_RETRY_DELAY_S = max(0.0, float(os.environ.get("IKE_MCC_LINK_RETRY_DELAY_S", "0.050")))
except ValueError:
    IKE_MCC_LINK_RETRY_DELAY_S = 0.050

try:
    IKE_MCC_LINK_ACK_TIMEOUT_S = max(0.05, float(os.environ.get("IKE_MCC_LINK_ACK_TIMEOUT_S", "1.000")))
except ValueError:
    IKE_MCC_LINK_ACK_TIMEOUT_S = 1.000

try:
    # The normal reliable-send loop already emits IKE_MCC_LINK_RETRIES copies.
    # Keep late recovery deliberately small: an unbounded worker per missing
    # ACK turns large MCC fanouts into a self-sustaining retry storm.
    IKE_MCC_LATE_RETRIES = max(0, int(os.environ.get("IKE_MCC_LATE_RETRIES", "2")))
except ValueError:
    IKE_MCC_LATE_RETRIES = 2

try:
    IKE_MCC_LATE_RETRY_MAX_INFLIGHT = max(
        1,
        int(os.environ.get("IKE_MCC_LATE_RETRY_MAX_INFLIGHT", "16")),
    )
except ValueError:
    IKE_MCC_LATE_RETRY_MAX_INFLIGHT = 16

try:
    IKE_MCC_LATE_RETRY_BACKOFF = max(
        1.0,
        float(os.environ.get("IKE_MCC_LATE_RETRY_BACKOFF", "1.750")),
    )
except ValueError:
    IKE_MCC_LATE_RETRY_BACKOFF = 1.750
try:
    IKE_MCC_START_BRANCH_CHUNK = max(1, int(os.environ.get("IKE_MCC_START_BRANCH_CHUNK", "1")))
except ValueError:
    IKE_MCC_START_BRANCH_CHUNK = 1

# A must suppress strongSwan retransmits while the physical MCC fanout is still
# concentrating at B.  It must not suppress them for the whole route deadline,
# otherwise one bad selected branch costs the full IKE retransmit cycle.
try:
    IKE_MCC_PENDING_SUPPRESS_BASE_S = max(
        1.0,
        float(os.environ.get("IKE_MCC_PENDING_SUPPRESS_BASE_S", "10.0")),
    )
except ValueError:
    IKE_MCC_PENDING_SUPPRESS_BASE_S = 10.0

try:
    IKE_MCC_PENDING_SUPPRESS_PER_COPY_S = max(
        0.0,
        float(os.environ.get("IKE_MCC_PENDING_SUPPRESS_PER_COPY_S", "0.13")),
    )
except ValueError:
    IKE_MCC_PENDING_SUPPRESS_PER_COPY_S = 0.13

try:
    IKE_MCC_PENDING_SUPPRESS_MAX_S = max(
        IKE_MCC_PENDING_SUPPRESS_BASE_S,
        float(os.environ.get("IKE_MCC_PENDING_SUPPRESS_MAX_S", str(IKE_MCC_ROUTE_TIMEOUT_S))),
    )
except ValueError:
    IKE_MCC_PENDING_SUPPRESS_MAX_S = IKE_MCC_ROUTE_TIMEOUT_S

try:
    IKE_MCC_PENDING_SUPPRESS_MARGIN_S = max(
        0.1,
        float(os.environ.get("IKE_MCC_PENDING_SUPPRESS_MARGIN_S", "1.500")),
    )
except ValueError:
    IKE_MCC_PENDING_SUPPRESS_MARGIN_S = 1.500


# Universal H-hop privacy cascade. This path is separate from the stable X1/X2
# implementation and remains disabled until each node has its own private key.
IKE_CASCADE_ENABLED = os.environ.get("IKE_CASCADE_ENABLED", "0").lower() in (
    "1", "true", "yes", "on",
)

try:
    IKE_CASCADE_MAX_HOPS = max(
        2,
        min(16, int(os.environ.get("IKE_CASCADE_MAX_HOPS", "8"))),
    )
except ValueError:
    IKE_CASCADE_MAX_HOPS = 8

try:
    IKE_CASCADE_HOPS = max(
        2,
        min(IKE_CASCADE_MAX_HOPS, int(os.environ.get("IKE_CASCADE_HOPS", "3"))),
    )
except ValueError:
    IKE_CASCADE_HOPS = min(3, IKE_CASCADE_MAX_HOPS)

try:
    IKE_CASCADE_ROUTE_TTL_S = max(
        5.0,
        float(os.environ.get("IKE_CASCADE_ROUTE_TTL_S", str(IKE_ROUTE_CACHE_TTL_S))),
    )
except ValueError:
    IKE_CASCADE_ROUTE_TTL_S = max(5.0, IKE_ROUTE_CACHE_TTL_S)

IKE_CASCADE_PRIVATE_KEY_HEX = os.environ.get(
    "IKE_CASCADE_PRIVATE_KEY_HEX", ""
).strip()
IKE_CASCADE_FIRST_HOP = os.environ.get("IKE_CASCADE_FIRST_HOP", "").strip()
IKE_CASCADE_DEBUG_FORCE_NEXT = os.environ.get(
    "IKE_CASCADE_DEBUG_FORCE_NEXT", ""
).strip()

# Optional protected IPv4 data plane. It is intentionally independent from
# strongSwan/XFRM: raw inner IP packets are end-to-end encrypted by the
# universal cascade and each relay only forwards a hop-local ciphertext.
IKE_CASCADE_DATA_ENABLED = os.environ.get(
    "IKE_CASCADE_DATA_ENABLED", "0"
).lower() in ("1", "true", "yes", "on")
IKE_CASCADE_DATA_INTERFACE = os.environ.get(
    "IKE_CASCADE_DATA_INTERFACE", "cascade0"
).strip()
IKE_CASCADE_DATA_PREFIX = os.environ.get(
    "IKE_CASCADE_DATA_PREFIX", "10.250.0.0/24"
).strip()
try:
    IKE_CASCADE_DATA_MTU = max(
        576,
        min(9000, int(os.environ.get("IKE_CASCADE_DATA_MTU", "1180"))),
    )
except ValueError:
    IKE_CASCADE_DATA_MTU = 1180
try:
    IKE_CASCADE_DATA_PAD_BLOCK = max(
        0,
        min(4096, int(os.environ.get("IKE_CASCADE_DATA_PAD_BLOCK", "256"))),
    )
except ValueError:
    IKE_CASCADE_DATA_PAD_BLOCK = 256

IKE_CASCADE_DATA_USER_IPS = {}
_cascade_data_user_ips_raw = os.environ.get(
    "IKE_CASCADE_DATA_USER_IPS_JSON", ""
).strip()
if _cascade_data_user_ips_raw:
    try:
        _cascade_data_user_ips_obj = json.loads(_cascade_data_user_ips_raw)
        if isinstance(_cascade_data_user_ips_obj, dict):
            IKE_CASCADE_DATA_USER_IPS = {
                str(name): str(value).strip()
                for name, value in _cascade_data_user_ips_obj.items()
                if str(name).strip() and str(value).strip()
            }
    except (TypeError, ValueError):
        IKE_CASCADE_DATA_USER_IPS = {}

IKE_CASCADE_PUBLIC_KEYS = {}
IKE_CASCADE_TRUST_STATUS = {
    "authenticated": False,
    "schema": "ipsec-ike-cascade-trust-registry/v1",
}
if IKE_CASCADE_ENABLED:
    # Fail closed during configuration import.  NodeDaemon cannot create a
    # CascadeIdentity until this signed, version-pinned registry is accepted.
    IKE_CASCADE_PUBLIC_KEYS, IKE_CASCADE_TRUST_STATUS = (
        load_verified_registry_from_environment(ACTIVE_USERS)
    )


