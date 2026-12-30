import base64
import concurrent.futures
import contextlib
import copy
import errno
import glob
import gzip
import hashlib
import html
import http.client
import ipaddress
import json
import os
import posixpath
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
try:
    import fcntl
except ImportError:
    fcntl = None

N = chr(10)
WG_CONF = "/etc/wireguard/wg0.conf"
WG_PROFILES_DIR = "/etc/wireguard/profiles"
WG_PROFILE_NAME_FILE = "/etc/wireguard/wg-profile.name"
P2P_BLOCK_FLAG = "/etc/wireguard/p2p-block.flag"
_WG_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_ISP_CHECK_TARGETS = (("77.88.55.242", 443), ("77.88.8.8", 443), ("87.250.250.242", 443))
_P2P_PORTS = frozenset((6969, 51413, 1337))
_NONSTD_EXEMPT_PORTS = frozenset((53, 80, 443, 123))
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
_NETLINK_NETFILTER = 12
_NFNL_SUBSYS_CTNETLINK = 1
_IPCTNL_MSG_CT_NEW = 0
_IPCTNL_MSG_CT_GET = 1
_NLM_F_REQUEST = 1
_NLM_F_DUMP = 0x300
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
_NLA_TYPE_MASK = 0x3FFF
_CTA_TUPLE_ORIG = 1
_CTA_TUPLE_IP = 1
_CTA_TUPLE_PROTO = 2
_CTA_IP_V4_SRC = 1
_CTA_PROTO_NUM = 1
_CTA_PROTO_DST_PORT = 3
BYPASS_MACS_FILE = "/etc/wireguard/bypass-macs.txt"
AGH_YAML = "/opt/AdGuardHome/AdGuardHome.yaml"
AGH_LEASES = "/opt/AdGuardHome/data/leases.json"
AG_IPSET_FILE = "/etc/wireguard/ag-ipset.txt"
DEVICES_JSON = "/etc/devices.json"
XRAY_CFG = "/etc/xray/config.json"
XRAY_BIN = "/usr/local/bin/xray"
AGH_BIN = "/opt/AdGuardHome/AdGuardHome"
BIN_UPDATE_NOTIFIED_FILE = "/run/vpnpi-update-notified.json"
_BIN_UPDATE_TARGETS = (
    (
        "adguard",
        "AdGuard Home",
        "https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest",
        "https://github.com/AdguardTeam/AdGuardHome/releases/",
    ),
    (
        "xray",
        "Xray-core",
        "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
        "https://github.com/XTLS/Xray-core/releases/",
    ),
)
_BIN_UPDATE_MAX_BYTES = 262144
_BIN_UPDATE_CACHE_TTL = 900.0
_BIN_UPDATE_FORCE_COOLDOWN = 60.0
_BIN_UPDATE_VER_RE = re.compile(r"\bv?(\d+\.\d+\.\d+(?:[A-Za-z0-9._-]*)?)\b")
_BIN_UPDATE_VER_NUM_RE = re.compile(r"^(\d+(?:\.\d+)*)")
_bin_update_lock = threading.Lock()
_bin_update_cache = None
_bin_update_cache_ts = 0.0
_bin_update_last_force_ts = 0.0
_bin_update_notified_mem = {}
INSTALLED_ENV_FILE = "/etc/vpnpi-installed.env"
PROJECT_UPDATE_ENV_ALT = "/etc/tg-bot.env"
PROJECT_PREP_FILE = "/run/vpnpi-prepared-update.json"
PROJECT_RESULT_FILE = "/run/vpnpi-self-update-result.json"
_PROJECT_TARBALL_MAX_BYTES = 15728640
_PROJECT_EXTRACT_MAX_BYTES = 67108864
_PROJECT_EXTRACT_MAX_MEMBERS = 5000
_PROJECT_PREP_TTL = 900.0
_PROJECT_ERROR_CACHE_TTL = 60.0
_PROJECT_PREVIEW_MAX_CHARS = 2400
_PROJECT_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PROJECT_REF_RE = re.compile(r"^[A-Za-z0-9_./-]+$")
_PROJECT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_project_update_lock = threading.Lock()
_project_prep_lock = threading.Lock()
_project_update_cache = None
_project_update_cache_ts = 0.0
_project_update_last_force_ts = 0.0
_SELF_UPDATE_UNIT = "vpnpi-self-update"
TG_WG_FLAG = "/etc/wireguard/tg-via-wg"
XRAY_ALL_FLAG = "/etc/wireguard/xray-all.flag"
XRAY_ALL_AUTO_FLAG = "/etc/wireguard/xray-all-auto.flag"
MUTE_NEW_DEVICES_FLAG = "/etc/wireguard/mute-new-devices"
AI_BEST_META_FILE = "/etc/wireguard/ai-best-meta.json"
AI_FAST_META_FILE = "/etc/wireguard/ai-fast-meta.json"
AI_TG_META_FILE = "/etc/wireguard/ai-tg-meta.json"
AI_SUB_FP_FILE = "/etc/wireguard/ai-sub-fp.json"
AI_SUB_ENV = "/etc/default/ai-sub"
PI_DASH_ENV = "/etc/default/pi-dash"
TG_BOT_ENV = "/etc/default/tg-bot"
INSTALL_ENV = "/etc/vpnpi/install.env"
_SECRET_ENV_KEYS = ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN")


_GOMEMLIMIT_RE = re.compile(r"^[1-9][0-9]{0,3}(MiB|GiB|M|G)$")
_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_HWMON_CPU_DRIVERS = (
    "k10temp",
    "zenpower",
    "coretemp",
    "cpu_thermal",
    "soc_thermal",
    "sun8i_thermal",
    "rockchip_thermal",
    "armada_thermal",
    "acpitz",
)
_HWMON_CPU_LABELS = ("tctl", "tdie", "package", "core 0", "cpu")
_THERMAL_CPU_TYPES = ("cpu", "x86_pkg_temp", "soc", "arm")
_DMI_JUNK_NAMES = frozenset({
    "to be filled by o.e.m.",
    "default string",
    "system product name",
    "system version",
    "chassis version",
    "not applicable",
    "not specified",
    "unknown",
    "none",
    "n/a",
})
_SUB_MAX_BYTES = 2 * 1024 * 1024
_MAX_DECODED_SUB_BYTES = 4 * 1024 * 1024
_MAX_NODES_PER_SOURCE = 1000
_MAX_EXTRA_SUBS = 20
_BACKUP_MAX_BYTES = 49 * 1000 * 1000
_BACKUP_SRC_MAX_BYTES = _BACKUP_MAX_BYTES * 4
_MAX_STREAM_DEPTH = 16
_ALLOWED_XRAY_NETWORKS = frozenset({"tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"})
_STRIP_STREAM_KEYS = frozenset({"allowinsecure", "sockopt", "dssettings", "proxysettings", "sendthrough"})
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_SIXTOFOUR_NET = ipaddress.ip_network("2002::/16")
_LOCAL_DOMAIN_BLOCK_LIST = ("localhost", "domain:localhost", "domain:local", "domain:internal", "domain:lan")
AI_SUB_STATUS_FILE = "/run/ai-sub-status.json"
AI_SCAN_CANDIDATES_FILE = "/run/ai-scan-candidates.json"
TG_ALERTS_FILE = "/run/tg-alerts.json"
TG_ALERT_TTL_SEC = 300
TG_DELETE_MAX_AGE_SEC = 48 * 3600
TG_ALERTS_MAX_ITEMS = 100
TG_ALERT_ACK_CB = "alert:ack"
TG_ALERT_ACK_BTN = {"text": f"{chr(0x2705)} Прочитано", "callback_data": TG_ALERT_ACK_CB}
AI_SOCKS = "socks5h://127.0.0.1:10808"
TG_NODE_TAGS = ("tg1", "tg2")
FAST_NODE_TAG = "fast"
TG_HTTP_PORT = 10809
FAST_SOCKS_PORT = 10810
AI_FAST_SOCKS = "socks5h://127.0.0.1:10810"
RU_ZONE_FILE = "/etc/wireguard/ru.zone"
RU_ZONE_STATUS_FILE = "/run/ru-zone.status"
RU_ZONE_MAX_AGE_DAYS = 14
AG_PAUSE_FILE = "/run/ag-pause.ts"
CTL_SOCK_PATH = "/run/vpnpi-ctl.sock"
CTL_MAX_LINE_BYTES = 4096
SERVICES_LIST = ("wg-quick@wg0", "AdGuardHome", "xray-ai", "tg-bot", "pi-dash", "tailscaled")
JOURNAL_SYSLOG_TAGS = ("ru-zone", "vpnpi-cert")
JOURNAL_LEVEL_PRIO = {"warn": "warning..emerg", "info": "info..emerg"}
ALLOWED_RESTART_SERVICES = ("xray-ai", "pi-dash")
CTL_ALLOWED_RESTART_SERVICES = ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot")
_TG_BOT_TOKEN_PATH_RE = re.compile(r"/bot\d+(?::|%3[aA])[A-Za-z0-9_-]{10,}")
_TG_HTML_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^>]*)?>")
_TG_SUPPORTED_HTML_TAGS = frozenset({"b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "code", "pre", "a", "tg-spoiler", "blockquote", "tg-emoji"})
TG_FAST_MS = 700
_NO_YT_ADS_COUNTRY_CODES = ("AL", "AM", "MD", "GE", "KZ", "UZ", "KG", "AZ", "MN", "BA", "ME", "MK")
_FAST_SPEED_URL = "https://speed.cloudflare.com/__down?bytes=3145728"
_FAST_SPEED_MAX_SEC = 4
_FAST_NO_ADS_MIN_MBPS = 15.0
_FAST_NO_ADS_RATIO = 0.6
_FAST_NO_ADS_MAX_MS = 350
_NAMED_SUB_URL_KEYS = ("AI_SUB_URL", "AI_SUB_URL_AI", "AI_SUB_URL_PL", "AI_SUB_URL_US")
_NAMED_SUB_LABELS = {
    "AI_SUB_URL": "основная",
    "AI_SUB_URL_AI": "AI",
    "AI_SUB_URL_PL": "PL",
    "AI_SUB_URL_US": "US",
}
TG_CIDRS = [
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "185.76.151.0/24",
]
AI_MODES = {
    "best": "⚡ Найденный",
}
_BYPASS_HEADER = "# MAC-адреса устройств (по одному на строку, в нижнем регистре), идущих мимо VPN и Xray"
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
TG_HOST = "api.telegram.org"
TG_PROXY_HOST = "127.0.0.1"
_TG_SSL_CTX = ssl.create_default_context()


_ai_lock = threading.Lock()
_agh_lock = threading.Lock()
# _ai_probe_lock initialized after vpnpi_core.common import below


_ai_scan_lock = threading.Lock()
_ai_sub_lock = threading.Lock()
_ai_sub_run_lock = threading.Lock()
_wg_lock = threading.Lock()
_bypass_lock = threading.Lock()
_devices_lock = threading.Lock()
_alerts_lock = threading.Lock()
_mem_tg_alerts = {}
_vendor_cache_lock = threading.Lock()
_vendor_cache = {}
_VENDOR_CACHE_MAX = 128
_VENDOR_CACHE_TTL_SEC = 86400.0
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


_AI_SCAN_TTL = 1800
_PROBE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

OUI_VENDORS = {
    "00:03:93": "Apple", "00:05:02": "Apple", "00:0a:27": "Apple",
    "10:cf:0f": "Apple", "3c:1e:b5": "Apple", "fc:9c:a7": "Apple",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "00:f6:20": "Google", "14:22:3b": "Google",
    "00:00:f0": "Samsung", "00:07:ab": "Samsung", "00:16:32": "Samsung",
    "00:e0:64": "Samsung", "8c:ea:48": "Samsung", "84:25:19": "Samsung",
    "5c:40:71": "Xiaomi", "a4:c3:be": "Xiaomi", "cc:eb:5e": "Xiaomi",
    "50:4f:3b": "Xiaomi", "8c:d0:b2": "Xiaomi",
    "64:6b:e7": "Hisense",
    "bc:fc:e7": "ASUS",
    "e0:1f:fc": "Lenovo / Motorola",
    "00:68:eb": "HP",
    "04:ba:d6": "D-Link",
    "00:13:e8": "Intel", "00:1b:21": "Intel", "00:21:5c": "Intel",
    "40:a8:f0": "Intel", "80:86:f2": "Intel",
    "00:e0:4c": "Realtek", "b8:81:98": "Realtek", "24:4f:8a": "Realtek",
    "00:0b:82": "TP-Link", "14:75:90": "TP-Link", "50:c7:bf": "TP-Link",
    "60:e3:27": "TP-Link", "ac:84:c6": "TP-Link",
    "00:01:4a": "Sony", "00:04:1f": "Sony PlayStation", "00:1c:a5": "Sony",
    "70:9e:29": "Sony", "ac:64:e2": "Sony",
    "00:09:bf": "Nintendo", "00:1b:ea": "Nintendo", "7c:bb:8a": "Nintendo",
    "98:b6:dd": "Nintendo", "60:1a:c7": "Nintendo",
    "00:80:77": "Brother", "00:1b:a9": "Brother", "30:05:5c": "Brother",
    "18:fe:34": "Espressif (IoT)", "24:0a:c4": "Espressif (IoT)",
    "30:ae:a4": "Espressif (IoT)", "48:3f:da": "Espressif (IoT)",
    "ac:d0:74": "Espressif (IoT)",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
}


_IGNORED_XRAY_EXTS = (".sh", ".json", ".md", ".txt", ".py", ".conf", ".yaml", ".yml", ".log", ".bak")


_WG_PROBE_HTTP_OK_RE = re.compile(rb"^HTTP/1\.[01]\s+([23]\d\d)(?:\s|$)")
_WG_PROBE_TARGETS = (
    ("1.1.1.1", 80, False),
    ("8.8.8.8", 443, True),
)
_wg_probe_ssl_ctx = None
_wg_probe_ssl_lock = threading.Lock()


_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


t_ai = 0.0
_ai_alert_ts = -1800.0


_sub_dns_tls = threading.local()


_XRAY_WG_DIRECT_OUTBOUND = {
    "tag": "wg-direct",
    "protocol": "freedom",
    "streamSettings": {"sockopt": {"mark": 100, "domainStrategy": "UseIPv4"}},
}

_XRAY_TG_HTTP_INBOUND = {
    "tag": "tg-http-in",
    "listen": "127.0.0.1",
    "port": TG_HTTP_PORT,
    "protocol": "http",
}

_XRAY_FAST_SOCKS_INBOUND = {
    "tag": "socks-fast-in",
    "listen": "127.0.0.1",
    "port": FAST_SOCKS_PORT,
    "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False},
}

_XRAY_TG_BALANCER = {
    "tag": "bal-tg",
    "selector": list(TG_NODE_TAGS),
    "strategy": {"type": "leastPing"},
    "fallbackTag": "wg-direct",
}

_XRAY_PROXY_SSRF_BLOCK_RULE = {
    "type": "field",
    "inboundTag": ["redir-in", "socks-in", "tg-http-in", "socks-fast-in"],
    "ip": [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ],
    "outboundTag": "block",
}

_XRAY_PROXY_LOCAL_DOMAIN_BLOCK_RULE = {
    "type": "field",
    "inboundTag": ["redir-in", "socks-in", "tg-http-in", "socks-fast-in"],
    "domain": list(_LOCAL_DOMAIN_BLOCK_LIST),
    "outboundTag": "block",
}

_XRAY_YOUTUBE_RULE = {
    "type": "field",
    "inboundTag": ["redir-in"],
    "domain": [
        "domain:youtube.com",
        "domain:youtu.be",
        "domain:googlevideo.com",
        "domain:ytimg.com",
        "domain:ggpht.com",
        "domain:youtubei.googleapis.com",
        "domain:youtube-nocookie.com",
    ],
    "outboundTag": "wg-direct",
}

_XRAY_TG_HTTP_RULE = {
    "type": "field",
    "inboundTag": ["tg-http-in"],
    "balancerTag": "bal-tg",
}

_XRAY_TG_IP_RULE = {
    "type": "field",
    "inboundTag": ["redir-in"],
    "ip": list(TG_CIDRS),
    "balancerTag": "bal-tg",
}


_xray_all_tls = threading.local()


_TG_OK_CODES = ("200", "301", "302", "401", "404")


_CHATGPT_MAX_BYTES = 65536


_EXTRA_SUB_KEY_RE = re.compile(r"^AI_SUB_URL_EXTRA_(\d+)$")
_SUB_BAD_COUNTRY_RE = re.compile(
    r"(?:🇷🇺|🇧🇾|🇨🇳|🇭🇰|🇮🇷|росси|russia|moscow|москв|spb|питер|санкт-петербург|"
    r"беларус|belarus|minsk|минск|кита|china|hong\s*kong|гонконг|iran|иран|"
    r"(?<![a-z0-9])(?:ru|by|cn|hk|ir)\d*(?![a-z0-9]))",
    re.I,
)


_SUB_STUB_WORDS = (
    "не поддерживается",
    "hwid",
    "откройте настройки happ",
    "лимит устройств",
    "device limit",
    "подписка истекла",
    "unsupported",
)
_SUB_INFO_WORDS = (
    "трафик",
    "осталось",
    "истекает",
    "traffic",
    "remaining",
    "expire",
)
_SUB_INFO_PREFIXES = ("📅", "📢", "⚠️", "⚠", "ℹ️", "ℹ")
_SUB_DUMMY_HOSTS = ("127.0.0.1", "0.0.0.0", "localhost", "::1", "example.com", "example.org", "example.net")
_SUB_STUB_CTX_WORDS = (
    "как починить",
    "раздел подписки",
    "передавать hwid",
    "обновите подписку",
)


_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_URL_RE = re.compile(r"(?:https?|vless|trojan|ss|ssr|vmess|hysteria2|hy2)://[^\s'\"<>]+", re.I)
_PRIVATE_KEY_RE = re.compile(r"(?i)((?:PrivateKey|PresharedKey)\s*=\s*)(\S+)")
AI_SUB_RETRY_BTN_TEXT = f"{chr(0x1f504)} Обновить подписки"
AI_SUB_RETRY_CB = "ai:sub:retry"
AI_SUB_RETRY_KB = [[{"text": AI_SUB_RETRY_BTN_TEXT, "callback_data": AI_SUB_RETRY_CB}]]


_DISALLOWED_VLESS_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


_LIMITED_NODE_RE = re.compile(r"(?:бел\w*\s+спис|whitelist|\bwl\b|(?<!без)лимит|\blimit\b)", re.I)


_COUNTRY_NAME_PATTERNS = (
    ("AL", r"албан|alban"),
    ("AM", r"армен|armen"),
    ("MD", r"молдов|moldov"),
    ("GE", r"груз|georg"),
    ("KZ", r"казах|kazakh"),
    ("UZ", r"узбе|uzbek"),
    ("KG", r"киргиз|кыргыз|kyrgyz"),
    ("AZ", r"азерб|azerb"),
    ("MN", r"монгол|mongol"),
    ("BA", r"босни|bosni"),
    ("ME", r"черногор|montenegr"),
    ("MK", r"македон|macedon"),
)
_FLAG_EMOJI_RE = re.compile(r"([\U0001F1E6-\U0001F1FF]{2})")
_NO_YT_ISO_RE = re.compile(r"(?<![a-z0-9])(AL|AM|MD|GE|KZ|UZ|KG|AZ|MN|BA|ME|MK)\d*(?![a-z0-9])", re.I)


_XRAY_PLACEHOLDER_RE = re.compile(r"(?:\bYOUR_[A-Z0-9_]*|\bCHANGE_ME|<[^>]+>)", re.IGNORECASE)
_XRAY_PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")


_probe_lock_tls = threading.local()


_AI_FAIL_ALERT_COOLDOWN = 21600.0
_ai_state_lock = threading.Lock()
_ai_fail_alert_ts = 0.0


_t_ai_sub = 0.0
_ai_sub_err_ts = 0.0


_PROJECT_GZIP_MAX_BYTES = 96 * 1024 * 1024
_SELF_UPDATE_LOG_TTL = 3600.0


_WG_MAX_BYTES = 65536


_VENDOR_ALIASES = (
    (re.compile(r"\bqingdao\s+intelligent|\bhisense\b", re.I), "Hisense"),
    (re.compile(r"\bapple\b", re.I), "Apple"),
    (re.compile(r"\bxiaomi\b", re.I), "Xiaomi"),
    (re.compile(r"\bsamsung\b", re.I), "Samsung"),
    (re.compile(r"\basustek\b|\basus\b", re.I), "ASUS"),
    (re.compile(r"\bespressif\b", re.I), "ESP"),
    (re.compile(r"\btp[- ]?link\b", re.I), "TP-Link"),
    (re.compile(r"\bintel\b", re.I), "Intel"),
    (re.compile(r"\bhewlett[- ]packard\b|\bhp\b", re.I), "HP"),
    (re.compile(r"\braspberry\s+pi\b", re.I), "Raspberry Pi"),
    (re.compile(r"\brealtek\b", re.I), "Realtek"),
    (re.compile(r"\bd[- ]?link\b", re.I), "D-Link"),
    (re.compile(r"\bsony\b", re.I), "Sony"),
    (re.compile(r"\bnintendo\b", re.I), "Nintendo"),
    (re.compile(r"\blenovo\b", re.I), "Lenovo"),
    (re.compile(r"\bmotorola\b", re.I), "Motorola"),
    (re.compile(r"\bgoogle\b", re.I), "Google"),
    (re.compile(r"\bbrother\b", re.I), "Brother"),
    (re.compile(r"\bhuawei\b", re.I), "Huawei"),
    (re.compile(r"\blg\s+(?:electronics|innotek)\b|\blg\b", re.I), "LG"),
    (re.compile(r"\bmicrosoft\b", re.I), "Microsoft"),
    (re.compile(r"\bsynology\b", re.I), "Synology"),
    (re.compile(r"\bubiquiti\b", re.I), "Ubiquiti"),
    (re.compile(r"\bmikrotik(?:ls)?\b", re.I), "MikroTik"),
    (re.compile(r"\bkeenetic\b", re.I), "Keenetic"),
    (re.compile(r"\btuya\b", re.I), "Tuya"),
    (re.compile(r"\bbroadlink\b", re.I), "BroadLink"),
    (re.compile(r"\bamazon\b", re.I), "Amazon"),
    (re.compile(r"\byandex\b", re.I), "Yandex"),
    (re.compile(r"\bphilips\b", re.I), "Philips"),
    (re.compile(r"\bmediatek\b", re.I), "MediaTek"),
    (re.compile(r"\bqualcomm\b", re.I), "Qualcomm"),
    (re.compile(r"\bbroadcom\b", re.I), "Broadcom"),
    (re.compile(r"\bhon\s+hai\b", re.I), "Foxconn"),
)
_VENDOR_LEGAL_WORDS = {
    "co", "ltd", "inc", "corp", "corporation", "llc", "gmbh", "plc",
    "limited", "corporate", "company", "pte", "pty", "sa", "ag", "bv",
    "nv", "ab", "oy", "kk", "asa", "srl",
}
_VENDOR_STOP_WORDS = _VENDOR_LEGAL_WORDS | {
    "intl", "international", "industries", "group", "holding", "holdings",
    "technologies", "technology", "electronics", "electronic", "communications",
    "communication", "semiconductor", "systems", "solutions", "devices",
    "iot", "and",
}
_IP_LIKE_NAME_RE = re.compile(
    r"^(?:192[-_.]168[-_.]\d{1,3}[-_.]\d{1,3}(?:\..*)?|(?:\d{1,3}[-_.]){3}\d{1,3})$",
    re.I,
)


_CONNTRACK_MAX_FLOWS = 8192
_CONNTRACK_MAX_BYTES = 2 * 1024 * 1024


# --- Wave 3A re-exports from vpnpi_core ---
from vpnpi_core.common import (
    _sanitized_subprocess_env,
    _CrossProcessLock,
    _try_ai_probe_file_lock,
    _sanitize_ctrl,
    _file_lock,
    _wg_file_lock,
    _try_wg_file_lock,
    _bypass_file_lock,
    vpn_route_file_lock,
    create_ipv4_connection,
    IPv4HTTPSConnection,
    ProxyHTTPSConnection,
    _devices_file_lock,
    _alerts_file_lock,
    _ai_sub_file_lock,
    agh_file_lock,
    ai_node_file_lock,
    is_ipv4,
    parse_domain,
    is_xray_target,
    _run_out,
    _fsync_dir,
    _atomic_write,
    _write_secret,
    q_dns_all,
    q_dns,
    _is_routable_public_ipv4,
    load_env_file,
    load_install_env,
    get_xray_temp_gomemlimit,
    tg_get_mode,
    xray_all_get_mode,
    xray_all_is_auto,
    _redact_sub_secrets,
    _is_disallowed_vless_ip,
    _is_disallowed_vless_host,
    ctl_request,
)
_ai_probe_lock = _CrossProcessLock("ai-probe.lock")
from vpnpi_core.telemetry import (
    read_uptime,
    read_mem_metrics,
    _load_log_redact_context,
    _mask_log_text,
    _decode_journal_message,
    _journal_prio_to_level,
    get_journal_entries,
    _parse_temp_millic,
    read_cpu_temp_c,
    detect_device_model,
    get_disk_usage,
)
from vpnpi_core.wg import (
    _get_wg_probe_ssl_ctx,
    _wg_http_head_ok,
    _wg_probe,
    _split_wg_endpoint,
    _resolve_wg_endpoint_direct,
    _resolve_wg_endpoint_target,
    wg_handshake_age_sec,
    _parse_wg_peer_pub_and_endpoint,
    _resolve_wg_peer_target_from_conf,
    _wg_refresh_endpoint_unlocked,
    _wg_ok_unlocked,
    wg_ok,
    _apply_ip_route,
    gateway_ok,
    get_services_status,
    _lan_default_route,
    get_lan_network,
    _lan_if_name,
    _lan_gateway_ip,
    clean_wg,
    _validate_wg,
    swap_wg,
    isp_direct_ok,
    _is_valid_wg_profile_name,
    _validate_wg_profile_strict,
    wg_list_profiles,
    wg_save_profile,
    wg_switch_profile,
)
from vpnpi_core.routing import (
    _curl_head,
    _resolve_ipv4s,
    _sync_agh_after_ag_ipset_change_unlocked,
    _ipset_has,
    _parse_ag_ipset_line,
    _is_ai_protected_domain,
    _remove_domain_from_ag_lines,
    route_cmd,
    xray,
    get_rules,
    del_rule,
    _get_ai_domains,
    _wait_agh_port_53,
    _sync_ai_nat_redirect,
    _mangle_ai_fallback_insert_pos,
    _sync_ai_mangle_direct,
    _ensure_tg_ipset,
    _sync_tg_mangle_direct,
    _sync_tg_nat_redirect,
    tg_set_mode,
    ru_zone_health,
    format_ru_zone_age,
    p2p_block_enabled,
    p2p_block_set,
)
from vpnpi_core.devices import (
    is_valid_unicast_mac,
    norm_mac,
    _read_bypass_macs_unlocked,
    _write_bypass_macs_unlocked,
    get_bypass_macs,
    new_devices_muted,
    set_new_devices_muted,
    _sync_bypass_mac_iptables,
    toggle_bypass_mac,
    set_bypass_mac,
    get_dhcp_enabled,
    mac_from_hex12,
    is_random_mac,
    describe_mac,
    _clean_vendor_name,
    _fetch_macvendor_api,
    lookup_vendor_name,
    _is_ip_like_name,
    _is_meaningful_hostname,
    auto_name_device,
    _is_lease_expired,
    _read_agh_leases,
    read_ip_neigh,
    _safe_int,
    _norm_device_record,
    _needs_devices_migration,
    _migrate_legacy_devices,
    _backup_corrupt_devices_file,
    _load_devices_unlocked,
    load_devices,
    save_devices_updates,
    save_device_record,
    remove_bypass_mac,
    delete_device_record,
    prune_stale_devices,
    resolve_device_mac,
    get_device_display_name,
    get_lan_devices,
    _iter_nla,
    _parse_conntrack_netlink_msgs,
    _dump_conntrack_flows,
    _lan_subnet_and_self_ips,
    _is_p2p_port,
    get_net_top,
)
from vpnpi_core.alerts_backup import (
    _open_tg_https_conn,
    _utf16_len,
    _slice_utf16,
    _html_close_tags,
    _html_open_tags,
    _update_html_stack,
    _split_tg_chunks,
    strip_alert_ack_from_kb,
    build_alert_inline_kb,
    _alerts_use_mem_store,
    _load_tg_alerts_unlocked,
    _save_tg_alerts_unlocked,
    register_tg_alert,
    ack_tg_alerts,
    remove_tg_alerts,
    get_pending_read_alerts,
    _tg_post_api,
    send_tg_alert,
    backup,
)


# --- Wave 3B re-exports from vpnpi_core ---
from vpnpi_core.xray_core import (
    _no_ci_dups_hook,
    _has_ci_dup_keys,
    _strip_dangerous_stream_keys,
    _sanitize_download_settings,
    _sanitize_xhttp_settings,
    _sanitize_stream_settings,
    _migrate_vless_outbound_vnext_to_flat,
    migrate_xray_vnext_to_flat,
    _read_vless_settings,
    _sanitize_outbound,
    _detect_xray_cfg_mode,
    _is_managed_xray_rule,
    _ensure_xray_wg_direct_and_youtube_rule,
    _apply_xray_cfg_unlocked,
    _switch_xray_node_unlocked,
    ai_get_mode,
    ai_service_active,
    _sync_xray_observatory_unlocked,
    _ai_set_mode_unlocked,
    ai_set_mode,
    xray_all_set_mode,
    is_limited_node,
    ai_best_meta,
    ai_best_is_limited,
    ai_tg_meta,
    _build_tg_meta_payload,
    ai_best_exists,
    ai_best_label,
    _detect_node_country_code,
    _is_no_yt_ads_country,
    ai_fast_meta,
    _is_placeholder_xray_addr,
    _is_placeholder_xray_id,
    _is_xray_outbound_configured,
    ai_fast_exists,
    ai_fast_is_limited,
    ai_fast_label,
    ai_fast_summary,
)
from vpnpi_core.xray_probe import (
    _alloc_local_ports,
    _curl_head_probe,
    _is_tg_probe_code_ok,
    _probe_tg_head,
    _probe_tg_slots_temp,
    _classify_google_probe,
    _parse_chatgpt_response,
    _probe_chatgpt,
    _parse_claude_codes,
    _probe_claude,
    probe_node_quality,
    _probe_tmp_dir,
    _active_xray_probe_configs,
    cleanup_stale_probe_files,
    _start_temp_xray,
    _stop_temp_xray,
    ai_probe_all_nodes,
    _format_xray_test_err,
    _validate_xray_cfg_text,
)
from vpnpi_core.diag_rollback import (
    _dns_udp_probe,
    _curl_smoke_probe,
    _check_route_ru,
    _check_route_world,
    _check_route_ai,
    _check_route_ipv6,
    probe_routes,
    smoke_probe,
    _bak_meta,
    rollback_status,
    rollback_wg,
    rollback_xray,
    restart_service,
    diag,
)
from vpnpi_core.ai_subs import (
    _sub_dns_budget,
    _ai_sub_sources,
    _ai_sub_extra_entries,
    ai_sub_configured,
    ai_sub_describe,
    ai_sub_status,
    _save_ai_sub_status,
    set_ai_sub_url,
    add_ai_sub_extra_url,
    clear_ai_sub_extra_urls,
    _is_valid_vless_uuid,
    _ai_sub_hwid,
    _sanitize_sub_err,
    _format_sub_job_label,
    format_ai_sub_error_alert,
    _is_disallowed_local_or_private_host,
    _build_curl_stdin_config,
    _format_curl_header_lines,
    _check_sub_dns_not_private,
    _split_http_headers_and_body,
    _run_curl_sub_bounded,
    _fetch_sub_text,
    _filter_stub_nodes,
    _extract_xray_json_nodes,
    _fetch_sub_nodes,
    _decode_vless_links,
    _parse_vless_uri,
    _outbound_cmp_key,
    _node_endpoint_key,
    _node_transport_label,
    _collect_all_sub_jobs,
    _compute_sub_fingerprint,
    _load_sub_fingerprint,
    _save_sub_fingerprint,
    _save_sub_fingerprint_if_changed,
    refresh_sub_fingerprint,
)
from vpnpi_core.ai_scan import (
    ai_check,
    _filter_valid_xray_batch,
    _select_tg_candidates,
    _cand_host,
    _collect_scan_candidates,
    _curl_speed_probe,
    _select_best_fast_candidate,
    _probe_fast_outbound_alive_unlocked,
    _probe_fast_outbound_alive,
    ai_fast_needs_refresh,
    _probe_outbound_tag_temp_unlocked,
    _probe_outbound_tag_temp,
    xray_all_candidate_ready,
    _install_fast_outbound,
    ai_scan_fast_node,
    ai_scan_nodes,
    _tg_transport_tier,
    _sort_tg_fast_candidates,
    ai_scan_tg_fast,
    ai_load_scan_payload,
    _apply_tg_outbounds_to_cfg,
    ai_install_tg_candidates,
    ai_install_tg_from_scan,
    _ai_install_best_candidate_entry,
    ai_install_best_candidate,
    _find_node_by_meta,
    ai_sub_update,
    _ai_sub_update_inner,
    _human_http_code,
    ai_watchdog_step,
    ai_tg_health_step,
    ai_sub_tick,
)
from vpnpi_core.updates import (
    _esc_html,
    _parse_ver_tuple,
    _cmp_ver_tuples,
    _get_local_agh_version,
    _get_local_xray_version,
    _validate_github_release_url,
    _local_tcp_port_open,
    _bin_update_proxy_candidates,
    _fetch_github_latest_release,
    _eval_bin_update_item,
    check_bin_updates,
    format_bin_updates_html,
    _load_bin_update_notified,
    _save_bin_update_notified,
    bin_updates_tick,
    _validate_project_repo,
    _validate_project_ref,
    _validate_project_github_url,
    _redact_project_token,
    _build_github_curl_stdin,
    _load_project_update_env,
    _load_installed_env,
    _load_project_update_config,
    _fetch_github_json,
    _shas_match,
    _norm_project_ver,
    _project_token_fp,
    _project_cache_matches,
    _recompute_project_status,
    check_project_update,
    format_project_update_html,
    _project_upd_root,
    _is_safe_project_stage_dir,
    _self_update_active,
    _parse_last_http_code_from_headers,
    _download_github_tarball,
    _remove_path_safe,
    _ensure_within_dir,
    _BoundedReadStream,
    _cleanup_stale_project_update_artifacts,
    _extract_single_tar_member,
    _safe_extract_github_tarball,
    _compare_candidate_versions_env,
    _read_candidate_version_file,
    _cancel_prepared_project_update_unlocked,
    cancel_prepared_project_update,
    prepare_project_update,
    _sanitize_install_meta_val,
    _redact_self_update_tail,
    _write_self_update_runner,
    apply_prepared_project_update,
    pop_self_update_result,
)
