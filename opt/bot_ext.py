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
_NLA_F_NESTED = 0x8000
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


def _sanitized_subprocess_env(extra=None):
    """Возвращает копию os.environ без секретных переменных окружения."""
    env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV_KEYS}
    if extra:
        env.update(extra)
    return env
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
class _CrossProcessLock:
    """Межпроцессный лок (threading.Lock + fcntl.flock) с интерфейсом acquire/release/locked/context manager."""

    def __init__(self, lock_name):
        self._lock_name = lock_name
        self._tlock = threading.Lock()
        self._tls = threading.local()

    def _open_fd(self):
        lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
        fd = os.open(os.path.join(lock_dir, self._lock_name), os.O_CREAT | os.O_RDWR, 0o600)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        return fd

    def acquire(self, blocking=True):
        if not self._tlock.acquire(blocking=blocking):
            return False
        if fcntl is None:
            return True
        fd = None
        try:
            fd = self._open_fd()
            flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
            fcntl.flock(fd, flags)
            self._tls.fd = fd
            return True
        except BlockingIOError:
            if fd is not None:
                os.close(fd)
            self._tlock.release()
            return False
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._tlock.release()
            raise

    def release(self):
        fd = getattr(self._tls, "fd", None)
        self._tls.fd = None
        try:
            if fd is not None and fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            self._tlock.release()

    def locked(self):
        return self._tlock.locked()

    def __enter__(self):
        self.acquire(blocking=True)
        return self

    def __exit__(self, *_exc):
        self.release()
        return False


_ai_lock = threading.Lock()
_agh_lock = threading.Lock()
_ai_probe_lock = _CrossProcessLock("ai-probe.lock")


@contextlib.contextmanager
def _try_ai_probe_file_lock():
    """Неблокирующая попытка захвата /run/ai-probe.lock (yield True/False)."""
    got = _ai_probe_lock.acquire(blocking=False)
    try:
        yield got
    finally:
        if got:
            _ai_probe_lock.release()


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


def _sanitize_ctrl(text, max_len=64):
    """Удаляет ANSI-последовательности, управляющие и BiDi-символы из пользовательских строк и DHCP hostname."""
    s = _ANSI_ESC_RE.sub("", str(text or ""))
    s = _CTRL_BIDI_RE.sub("", s).strip()
    return s[:max_len] if max_len else s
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


@contextlib.contextmanager
def _file_lock(thread_lock, lock_name):
    """Сериализует доступ к общему ресурсу между потоками и процессами через flock."""
    with thread_lock:
        if fcntl is None:
            yield
            return
        lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
        fd = os.open(os.path.join(lock_dir, lock_name), os.O_CREAT | os.O_RDWR, 0o600)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _wg_file_lock():
    """Сериализует операции с конфигами WireGuard между потоками и процессами."""
    return _file_lock(_wg_lock, "wg-switch.lock")


@contextlib.contextmanager
def _try_wg_file_lock():
    """Неблокирующая попытка захвата межпроцессного лока WireGuard (yield True/False)."""
    if not _wg_lock.acquire(blocking=False):
        yield False
        return
    fd = None
    locked_flock = False
    try:
        if fcntl is not None:
            lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
            fd = os.open(os.path.join(lock_dir, "wg-switch.lock"), os.O_CREAT | os.O_RDWR, 0o600)
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked_flock = True
            except BlockingIOError:
                yield False
                return
        yield True
    finally:
        try:
            if fd is not None:
                try:
                    if locked_flock:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            _wg_lock.release()


def _bypass_file_lock():
    """Сериализует операции с bypass-macs.txt, маршрутами iptables/ipset и ag-pause.ts согласованно с vpn-route.sh."""
    return _file_lock(_bypass_lock, "vpn-route.lock")


def vpn_route_file_lock():
    """Публичный контекстный менеджер межпроцессного лока /run/vpn-route.lock."""
    return _bypass_file_lock()


def create_ipv4_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """Устанавливает TCP-соединение строго по IPv4 (AF_INET), минуя недоступный IPv6."""
    host, port = address
    err = None
    for af, socktype, proto, _, sa in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as e:
            err = e
            if sock is not None:
                sock.close()
    if err is not None:
        raise err
    raise OSError(f"Не найден IPv4-адрес для {host}:{port}")


class IPv4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection с принудительным IPv4 и сохранением TLS Keep-Alive."""

    def __init__(self, host, port=443, timeout=10.0, context=None):
        super().__init__(host, port=port, timeout=timeout, context=context or _TG_SSL_CTX)
        self._create_connection = create_ipv4_connection


class ProxyHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection через локальный HTTP CONNECT прокси с TLS Keep-Alive."""

    def __init__(self, proxy_host, proxy_port, target_host, target_port=443, timeout=10.0, context=None):
        super().__init__(proxy_host, port=proxy_port, timeout=timeout, context=context or _TG_SSL_CTX)
        self._create_connection = create_ipv4_connection
        self.set_tunnel(target_host, target_port)


def _devices_file_lock():
    """Сериализует чтение, миграцию и запись /etc/devices.json."""
    return _file_lock(_devices_lock, "devices-json.lock")


def _alerts_file_lock():
    """Сериализует чтение и обновление /run/tg-alerts.json между потоками и процессами."""
    return _file_lock(_alerts_lock, "tg-alerts.lock")


def _ai_sub_file_lock():
    """Сериализует чтение и обновление подписки Xray."""
    return _file_lock(_ai_sub_lock, "ai-sub.lock")


def agh_file_lock():
    """Сериализует правки AdGuardHome.yaml и перезапуск AdGuardHome между процессами."""
    return _file_lock(_agh_lock, "agh.lock")


def ai_node_file_lock():
    """Сериализует переключение узлов и обновление config.json синхронно с ai-node.sh."""
    return _file_lock(_ai_lock, "ai-node.lock")


def is_ipv4(val):
    """Проверяет, является ли строка валидным IPv4-адресом."""
    try:
        ipaddress.IPv4Address(val.strip())
        return True
    except Exception:
        return False


def parse_domain(raw):
    """Извлекает и валидирует доменное имя (с поддержкой IDNA) из строки или URL."""
    if not raw:
        return ""
    s = raw.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        s = s.split(sep, 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.split(":", 1)[0].rstrip(".")
    if not s:
        return ""
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return s if _DOMAIN_RE.match(s) else ""


_IGNORED_XRAY_EXTS = (".sh", ".json", ".md", ".txt", ".py", ".conf", ".yaml", ".yml", ".log", ".bak")


def is_xray_target(text):
    """Определяет, является ли ввод доменом или ссылкой для рентген-диагностики."""
    parts = text.split()
    if len(parts) != 1:
        return False
    d = parse_domain(parts[0])
    if not d:
        return False
    raw_low = parts[0].strip().lower()
    if "://" not in raw_low and "/" not in raw_low and d.endswith(_IGNORED_XRAY_EXTS):
        return False
    return True


def _run_out(cmd, timeout=8):
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def _fsync_dir(dname):
    try:
        dir_fd = os.open(dname or ".", os.O_RDONLY)
    except OSError as e:
        if os.name == "nt" or getattr(e, "errno", None) in (errno.EACCES, errno.EPERM, errno.EINVAL):
            return
        raise
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write(path, content, mode=None, root_own=False):
    dname = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=dname)
    try:
        target_mode = mode if mode is not None else (os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            if hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), target_mode)
            if root_own and hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.fchown(f.fileno(), 0, 0)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(dname)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _write_secret(path, content):
    _atomic_write(path, content, mode=0o600, root_own=True)


def q_dns_all(d):
    """Возвращает список всех уникальных IPv4 A-записей домена через локальный AdGuard Home."""
    ips = []
    seen = set()
    try:
        res = sp.run(["dig", "+short", "+time=3", "+tries=2", "A", d, "@127.0.0.1"], capture_output=True, text=True, timeout=8)
        for line in res.stdout.splitlines():
            ip = line.strip()
            if is_ipv4(ip) and ip != "0.0.0.0" and ip not in seen:
                seen.add(ip)
                ips.append(ip)
    except Exception:
        pass
    return ips


def q_dns(d):
    """Возвращает первый IPv4 из A-записи домена через локальный AdGuard Home."""
    try:
        res = sp.run(["dig", "+short", "+time=3", "+tries=2", "A", d, "@127.0.0.1"], capture_output=True, text=True, timeout=8)
        for line in res.stdout.splitlines():
            line = line.strip()
            if is_ipv4(line):
                return line
        return ""
    except Exception:
        return ""


_WG_PROBE_HTTP_OK_RE = re.compile(rb"^HTTP/1\.[01]\s+([23]\d\d)(?:\s|$)")
_WG_PROBE_TARGETS = (
    ("1.1.1.1", 80, False),
    ("8.8.8.8", 443, True),
)
_wg_probe_ssl_ctx = None
_wg_probe_ssl_lock = threading.Lock()


def _get_wg_probe_ssl_ctx():
    global _wg_probe_ssl_ctx
    with _wg_probe_ssl_lock:
        if _wg_probe_ssl_ctx is None:
            _wg_probe_ssl_ctx = ssl.create_default_context()
        return _wg_probe_ssl_ctx


def _wg_http_head_ok(host, port=80, timeout=1.5, iface="wg0", use_tls=False):
    """Честная проверка связности через iface: SO_BINDTODEVICE (fail-closed) + HTTP HEAD (2xx/3xx)."""
    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_BINDTODEVICE"):
        return False
    deadline = time.monotonic() + max(0.2, float(timeout))
    sock = None
    conn = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, str(iface).encode("ascii") + b"\x00")
        except OSError:
            return False
        sock.connect((str(host), int(port)))
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            return False
        sock.settimeout(rem)
        if use_tls:
            conn = _get_wg_probe_ssl_ctx().wrap_socket(sock, server_hostname=str(host))
            sock = None
        else:
            conn = sock
            sock = None
        req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
        conn.sendall(req)
        buf = bytearray()
        while len(buf) < 128 and b"\n" not in buf:
            rem = deadline - time.monotonic()
            if rem <= 0.02:
                return False
            conn.settimeout(rem)
            chunk = conn.recv(64)
            if not chunk:
                break
            buf.extend(chunk)
        line = bytes(buf).split(b"\n", 1)[0].rstrip(b"\r")
        return bool(_WG_PROBE_HTTP_OK_RE.match(line))
    except OSError:
        return False
    finally:
        for s_obj in (conn, sock):
            if s_obj is not None:
                try:
                    s_obj.close()
                except OSError:
                    pass


def _wg_probe(timeout=4.0):
    """Проверяет реальный HTTP HEAD (2xx/3xx) сквозь wg0 с SO_BINDTODEVICE без subprocess/curl."""
    deadline = time.monotonic() + max(0.4, float(timeout))
    for host, port, use_tls in _WG_PROBE_TARGETS:
        rem = deadline - time.monotonic()
        if rem <= 0.1:
            break
        per_lim = 2.5 if use_tls else 1.5
        if _wg_http_head_ok(host, port=port, timeout=min(per_lim, rem), iface="wg0", use_tls=use_tls):
            return True
    return False


def _split_wg_endpoint(ep):
    """Разбирает WireGuard Endpoint (IPv4/IPv6/домен и порт) на (host, port)."""
    s = (ep or "").strip()
    if not s:
        return "", ""
    m = re.match(r"^\[([^\]]+)\]:(\d+)$", s)
    if m:
        return m.group(1), m.group(2)
    if ":" in s:
        host, port = s.rsplit(":", 1)
        return host.strip(), port.strip()
    return s, ""


def _resolve_wg_endpoint_direct(host):
    """Резолвит домен WireGuard Endpoint напрямую через локальный шлюз с откатом на 77.88.8.8."""
    dom = parse_domain(host)
    if not dom:
        return ""
    gw = _lan_gateway_ip()
    servers = []
    for srv in (gw, "77.88.8.8"):
        if srv and is_ipv4(srv) and srv not in servers:
            servers.append(srv)
    for srv in servers:
        try:
            res = sp.run(
                ["dig", "+short", "+time=2", "+tries=1", "A", dom, f"@{srv}"],
                capture_output=True, text=True, timeout=4,
            )
            for line in res.stdout.splitlines():
                ip = line.strip()
                if is_ipv4(ip) and ip != "0.0.0.0":
                    return ip
        except Exception:
            pass
    return ""


def _resolve_wg_endpoint_target(ep):
    """Возвращает готовый endpoint для wg set (IP:port), резолвя домен мимо wg0."""
    raw = (ep or "").strip()
    host, port = _split_wg_endpoint(raw)
    if not host or not port.isdigit():
        return ""
    if is_ipv4(host):
        return f"{host}:{port}"
    if ":" in host:
        return f"[{host}]:{port}"
    ip = _resolve_wg_endpoint_direct(host)
    return f"{ip}:{port}" if ip else ""


def wg_handshake_age_sec(iface="wg0"):
    """Возвращает возраст последнего handshake WireGuard в секундах (или None)."""
    try:
        res = sp.run(
            ["wg", "show", iface, "latest-handshakes"],
            capture_output=True, text=True, timeout=4,
        )
        if res.returncode != 0:
            return None
        now_ts = int(time.time())
        ages = []
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                hs_ts = int(parts[1])
            except ValueError:
                continue
            if hs_ts > 0:
                ages.append(max(0, now_ts - hs_ts))
        return min(ages) if ages else None
    except Exception:
        return None


_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


def _parse_wg_peer_pub_and_endpoint(text):
    """Извлекает (PublicKey, Endpoint) строго из секции [Peer] с валидацией base64 PublicKey."""
    section = ""
    pk = ""
    ep = ""
    for raw_line in (text or "").splitlines():
        s = raw_line.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
            continue
        if section != "peer" or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "publickey" and not pk and val and not val.startswith("-"):
            if _WG_KEY_RE.fullmatch(val):
                pk = val
        elif kl == "endpoint" and not ep and val:
            ep = val
        if pk and ep:
            break
    return pk, ep


def _resolve_wg_peer_target_from_conf():
    try:
        with open(WG_CONF, encoding="utf-8") as f:
            c = f.read()
        pk, ep = _parse_wg_peer_pub_and_endpoint(c)
        if pk and ep:
            target = _resolve_wg_endpoint_target(ep)
            if target:
                return pk, target
    except Exception:
        pass
    return "", ""


def _wg_refresh_endpoint_unlocked(pk=None, target=None):
    try:
        if not pk or not target:
            pk, target = _resolve_wg_peer_target_from_conf()
        if pk and target and not pk.startswith("-"):
            sp.run(["wg", "set", "wg0", "peer", pk, "endpoint", target], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
            return True
    except Exception:
        pass
    return False


def _wg_ok_unlocked():
    if _wg_probe():
        return True
    _wg_refresh_endpoint_unlocked()
    return _wg_probe()


def wg_ok():
    """Проверяет связность через wg0 и при необходимости обновляет endpoint (DNS вне _wg_file_lock)."""
    if _wg_probe():
        return True
    pk, target = _resolve_wg_peer_target_from_conf()
    if pk and target:
        with _wg_file_lock():
            _wg_refresh_endpoint_unlocked(pk=pk, target=target)
    return _wg_probe()


def _curl_head(iface, domain, ip, timeout=4):
    out = _run_out([
        "curl", "-4", "--interface", iface, "-skI",
        "-m", str(timeout), "--resolve", f"{domain}:443:{ip}",
        f"https://{domain}"
    ], timeout=timeout + 2)
    return out.splitlines()[0].strip() if out else ""


def _resolve_ipv4s(d, bd):
    ips = set()
    seen_doms = set()
    for dom in (d, bd):
        if not dom or dom in seen_doms:
            continue
        seen_doms.add(dom)
        for x in q_dns_all(dom):
            ips.add(x)
    return sorted(ips)


def _is_routable_public_ipv4(ip):
    """Возвращает True, если строка — публичный маршрутизируемый IPv4 (не loopback/RFC1918/CGNAT/link-local/multicast)."""
    return is_ipv4(ip) and not _is_disallowed_vless_ip(ip)


def _apply_ip_route(ip, mode, keep_ai=False):
    if not _is_routable_public_ipv4(ip):
        return False
    ops = []
    if not keep_ai:
        ops.append(["ipset", "del", "ai_ips", ip])
    if mode == "впн":
        ops.append(["ipset", "add", "vpn_ips", ip, "-exist"])
        ops.append(["ipset", "del", "ru_ips", ip])
    elif mode == "мимо":
        ops.append(["ipset", "add", "ru_ips", ip, "-exist"])
        ops.append(["ipset", "del", "vpn_ips", ip])
    else:
        ops.append(["ipset", "del", "vpn_ips", ip])
        ops.append(["ipset", "del", "ru_ips", ip])
    for cmd in ops:
        try:
            res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=5)
        except (sp.TimeoutExpired, OSError) as e:
            sys.stderr.write(f"[apply_ip_route] Ошибка {' '.join(cmd)}: {e}\n")
            return False
        if res.returncode != 0:
            # Для ipset del отсутствие элемента допустимо
            if cmd[1] == "del":
                err_l = (res.stderr or "").lower()
                if "not in set" in err_l or "is not in set" in err_l or not err_l.strip():
                    continue
            sys.stderr.write(f"[apply_ip_route] {' '.join(cmd)} rc={res.returncode}: {(res.stderr or '').strip()[:120]}\n")
            return False
    return True


def gateway_ok():
    """Проверяет доступность локального шлюза по умолчанию."""
    gw = _lan_gateway_ip()
    try:
        return sp.run(
            ["ping", "-c1", "-W2", gw],
            stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=4
        ).returncode == 0
    except Exception:
        return False


def get_services_status():
    """Проверяет активность 6 системных служб одним вызовом systemctl is-active."""
    total = len(SERVICES_LIST)
    status_map = {}
    try:
        res = sp.run(
            ["systemctl", "is-active", *SERVICES_LIST],
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            text=True,
            timeout=5,
        )
        lines = [ln.strip() for ln in (res.stdout or "").splitlines()]
        for idx, svc in enumerate(SERVICES_LIST):
            status_map[svc] = lines[idx] if idx < len(lines) else "unknown"
    except Exception:
        for svc in SERVICES_LIST:
            status_map[svc] = "unknown"
    down = [svc for svc in SERVICES_LIST if status_map.get(svc) != "active"]
    active = total - len(down)
    return active, total, down, status_map


def _dns_udp_probe(host="127.0.0.1", port=53, qname="one.one.one.one", timeout=2.0):
    """Выполняет минимальный UDP DNS A-запрос и возвращает (ok, ms, code)."""
    t0 = time.monotonic()
    tid = int(time.time() * 1000) & 0xFFFF
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".") if p)
    packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (host, port))
        data, _ = sock.recvfrom(512)
        ms = max(1, round((time.monotonic() - t0) * 1000))
        if len(data) < 12:
            return False, ms, "SHORT"
        r_tid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
        rcode = flags & 0x000F
        ok = (r_tid == tid and (flags & 0x8000) != 0 and rcode == 0 and ancount > 0)
        return ok, ms, (f"OK" if ok else f"RC{rcode}")
    except socket.timeout:
        return False, round((time.monotonic() - t0) * 1000), "TO"
    except OSError:
        return False, round((time.monotonic() - t0) * 1000), "ERR"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _curl_smoke_probe(url, proxy_url=None, interface=None, timeout=3):
    """Короткая HTTP HEAD-проба контура с замером задержки в мс."""
    cmd = [
        "curl", "-4", "-sI", "-o", "/dev/null",
        "-w", "%{http_code} %{time_total}",
        "--connect-timeout", "2",
        "-m", str(max(1, int(timeout))),
    ]
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    if interface:
        cmd.extend(["--interface", interface])
    cmd.append(url)
    t0 = time.monotonic()
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=timeout + 2)
        parts = (res.stdout or "").strip().split()
        code = parts[0] if parts else "000"
        t_val = 0.0
        if len(parts) > 1:
            try:
                t_val = float(parts[1].replace(",", "."))
            except ValueError:
                t_val = 0.0
        ms = round(t_val * 1000) if t_val > 0 else round((time.monotonic() - t0) * 1000)
        ok = (res.returncode == 0 and code.isdigit() and 200 <= int(code) < 500)
        return ok, max(0, ms), code
    except Exception:
        return False, round((time.monotonic() - t0) * 1000), "000"


def _check_route_ru(lan_if, timeout=2.5):
    t0 = time.monotonic()
    out = _run_out(["ip", "-4", "route", "get", "77.88.8.8"], timeout=max(0.15, timeout))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    ok = (bool(re.search(rf"\bdev\s+{re.escape(lan_if)}(?:\s|$)", out)) and "dev wg0" not in out and "blackhole" not in out)
    detail = f"via {lan_if}" if ok else (out.splitlines()[0][:64] if out else "нет маршрута")
    return {"id": "route_ru", "name": "Маршрут РФ", "label": "Маршрут РФ", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}


def _check_route_world(timeout=2.5, nat_out=None):
    t0 = time.monotonic()
    if xray_all_get_mode():
        if nat_out is None:
            nat_out = _run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=max(0.12, float(timeout)))
        ms = max(0, round((time.monotonic() - t0) * 1000))
        ok = any(
            "REDIRECT" in ln and "--to-ports 12345" in ln
            and ("! --match-set ru_zone" in ln or "! --match-set ru_ips" in ln)
            for ln in nat_out.splitlines()
        )
        detail = "Всё через Xray REDIRECT :12345" if ok else "нет REDIRECT :12345"
        return {"id": "route_world", "name": "Маршрут мир", "label": "Маршрут мир", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}
    rg = _run_out(["ip", "-4", "route", "get", "1.1.1.1", "mark", "0x64"], timeout=max(0.15, timeout))
    t100 = _run_out(["ip", "-4", "route", "show", "table", "100"], timeout=max(0.15, timeout))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    via_wg = "dev wg0" in rg
    has_bh = "blackhole default" in t100
    ok = via_wg and has_bh
    if ok:
        detail = "VPN + защита от утечек"
    elif not via_wg:
        detail = "не через wg0"
    else:
        detail = "нет защиты от утечек (blackhole)"
    return {"id": "route_world", "name": "Маршрут мир", "label": "Маршрут мир", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}


def _check_route_ai(timeout=2.5, nat_out=None):
    t0 = time.monotonic()
    ipset_out = _run_out(["ipset", "-t", "list", "ai_ips"], timeout=max(0.15, timeout))
    if nat_out is None:
        nat_out = _run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=max(0.12, float(timeout)))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    set_exists = False
    entries = 0
    for ln in ipset_out.splitlines():
        s_ln = ln.strip()
        if s_ln == "Name: ai_ips":
            set_exists = True
        elif s_ln.startswith("Number of entries:"):
            set_exists = True
            try:
                entries = int(s_ln.split(":", 1)[1].strip())
            except ValueError:
                entries = 0
    has_rule = any(
        "ai_ips" in ln and "REDIRECT" in ln and "--to-ports 12345" in ln
        for ln in nat_out.splitlines()
    )
    if not set_exists:
        ok = False
        status = "fail"
        code = "FAIL"
        detail = "ipset ai_ips отсутствует"
    elif not has_rule:
        ok = False
        status = "fail"
        code = "FAIL"
        detail = "нет REDIRECT ai_ips :12345"
    elif entries <= 0:
        ok = True
        status = "warn"
        code = "WARN"
        detail = "ai_ips пуст (ждёт DNS-запрос)"
    else:
        ok = True
        status = "ok"
        code = "OK"
        detail = f"ИИ-доменов: {entries}"
    return {
        "id": "route_ai",
        "name": "Маршрут ИИ",
        "label": "Маршрут ИИ",
        "ok": ok,
        "status": status,
        "ms": ms,
        "code": code,
        "detail": detail,
    }


def _check_route_ipv6(lan_if, timeout=2.5):
    t0 = time.monotonic()
    if not os.path.exists("/proc/net/if_inet6"):
        ms = max(0, round((time.monotonic() - t0) * 1000))
        return {"id": "route_ipv6", "name": "Защита IPv6", "label": "Защита IPv6", "ok": True, "ms": ms, "code": "OK", "detail": "IPv6 отключён в ядре"}
    fwd_val = ""
    try:
        with open("/proc/sys/net/ipv6/conf/all/forwarding", encoding="utf-8") as f:
            fwd_val = f.read().strip()
    except OSError:
        fwd_val = ""
    ip6_out = _run_out(["ip6tables", "-w", "2", "-S", "VPN_FORWARD6"], timeout=max(0.12, float(timeout)))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    fwd_off = (fwd_val == "0")
    ip6_lines = ip6_out.splitlines()
    has_rej = any(
        f"-i {lan_if}" in ln and "REJECT" in ln
        for ln in ip6_lines
    )
    ts_active = False
    if os.path.isdir("/sys/class/net"):
        try:
            ts_active = any(name.startswith("tailscale") for name in os.listdir("/sys/class/net"))
        except OSError:
            ts_active = False
    has_ts_rej = (not ts_active) or any(
        "-i tailscale+" in ln and "REJECT" in ln
        for ln in ip6_lines
    )
    ok = (fwd_off and has_rej and has_ts_rej)
    if ok:
        detail = "IPv6 закрыт"
    elif not fwd_off:
        detail = f"ipv6.forwarding={fwd_val or 'н/д'}"
    elif not has_rej:
        detail = f"нет REJECT {lan_if} в VPN_FORWARD6"
    else:
        detail = "нет REJECT tailscale+ в VPN_FORWARD6"
    return {"id": "route_ipv6", "name": "Защита IPv6", "label": "Защита IPv6", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}


def probe_routes(timeout=2.5):
    """Быстрая read-only проверка 4 инвариантов маршрутизации с единым чтением nat PREROUTING."""
    lan_if = _lan_if_name()
    per = max(0.12, float(timeout))
    ipt_timeout = per
    nat_out = _run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=ipt_timeout)
    tasks = (
        lambda: _check_route_ru(lan_if, timeout=per),
        lambda: _check_route_world(timeout=per, nat_out=nat_out),
        lambda: _check_route_ai(timeout=per, nat_out=nat_out),
        lambda: _check_route_ipv6(lan_if, timeout=per),
    )
    ids = ("route_ru", "route_world", "route_ai", "route_ipv6")
    labels = ("Маршрут РФ", "Маршрут мир", "Маршрут ИИ", "Защита IPv6")
    results = [None] * len(tasks)
    for idx, fn in enumerate(tasks):
        try:
            results[idx] = fn()
        except Exception:
            results[idx] = {
                "id": ids[idx], "name": labels[idx], "label": labels[idx],
                "ok": False, "ms": 0, "code": "ERR", "detail": "ошибка",
            }
    return results


def smoke_probe():
    """Проверяет 5 контуров (DNS :53, wg0, best :10808, fast :10810, TG :10809) и 4 проверки маршрутизации."""
    lan_if = _lan_if_name()
    xall_active = bool(xray_all_get_mode())
    nat_holder = {}

    def _get_nat():
        if "v" not in nat_holder:
            nat_holder["v"] = _run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=3.0)
        return nat_holder["v"]

    tasks = [
        ("dns", "DNS :53", lambda: _dns_udp_probe("127.0.0.1", 53, "one.one.one.one", timeout=2.0)),
        ("wg0", "wg0", lambda: _curl_smoke_probe("https://dns.google", interface="wg0", timeout=3)),
        ("best", "best :10808", lambda: _curl_smoke_probe("https://www.gstatic.com/generate_204", proxy_url=AI_SOCKS, timeout=4)),
        ("fast", "fast :10810", lambda: _curl_smoke_probe("https://www.gstatic.com/generate_204", proxy_url=AI_FAST_SOCKS, timeout=4)),
        ("tg", "TG :10809", lambda: _curl_smoke_probe("https://api.telegram.org", proxy_url=f"http://{TG_PROXY_HOST}:{TG_HTTP_PORT}", timeout=4)),
    ]
    results = [None] * len(tasks)
    route_results = [None] * 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="smoke") as ex:
        futs = {ex.submit(fn): ("c", idx, cid, name) for idx, (cid, name, fn) in enumerate(tasks)}
        # Читаем nat один раз в одном потоке для route_world и route_ai (без вложенного пула)
        def _run_route_batch():
            nat_out = _get_nat()
            return [
                _check_route_ru(lan_if, timeout=2.5),
                _check_route_world(timeout=2.5, nat_out=nat_out),
                _check_route_ai(timeout=2.5, nat_out=nat_out),
                _check_route_ipv6(lan_if, timeout=2.5),
            ]
        futs[ex.submit(_run_route_batch)] = ("r", 0, "routes", "routes")
        for fut in concurrent.futures.as_completed(futs):
            kind, idx, cid, name = futs[fut]
            if kind == "r":
                try:
                    route_results = fut.result()
                except Exception:
                    route_results = []
            else:
                try:
                    ok, ms, code = fut.result()
                except Exception:
                    ok, ms, code = False, 0, "ERR"
                if cid == "wg0" and not ok and xall_active:
                    results[idx] = {
                        "id": cid, "name": name, "ok": True, "status": "warn",
                        "ms": int(ms), "code": "WARN", "detail": "выключен (идёт Xray)",
                    }
                else:
                    results[idx] = {"id": cid, "name": name, "ok": bool(ok), "ms": int(ms), "code": str(code)}
    results.extend(route_results)
    return results


def read_uptime(path="/proc/uptime"):
    """Читает /proc/uptime и форматирует время работы системы."""
    try:
        with open(path, encoding="utf-8") as f:
            sec = int(float(f.read().split()[0]))
        days, sec = divmod(sec, 86400)
        hours, sec = divmod(sec, 3600)
        mins, _ = divmod(sec, 60)
        parts = []
        if days:
            parts.append(f"{days} д")
        if hours:
            parts.append(f"{hours} ч")
        parts.append(f"{mins} мин")
        return " ".join(parts)
    except Exception:
        return "--"


def read_mem_metrics(path="/proc/meminfo"):
    """Читает /proc/meminfo и возвращает (mt, mf, ma, bc, mu, stot, sused, sfree, mp) в MiB и %."""
    info = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.split(":", 1)
            if len(p) == 2:
                info[p[0].strip()] = int(p[1].split()[0])
    mt = info.get("MemTotal", 0) // 1024
    mf = info.get("MemFree", 0) // 1024
    ma = info.get("MemAvailable", mf) // 1024
    buf = info.get("Buffers", 0) // 1024
    cac = (info.get("Cached", 0) + info.get("SReclaimable", 0)) // 1024
    bc = buf + cac
    mu = max(0, mt - ma)
    stot = info.get("SwapTotal", 0) // 1024
    sfree = info.get("SwapFree", 0) // 1024
    sused = max(0, stot - sfree)
    mp = round(mu / mt * 100, 1) if mt else 0.0
    return mt, mf, ma, bc, mu, stot, sused, sfree, mp


def _load_log_redact_context(extra_secrets=()):
    """Загружает env подписок и секреты (TG_BOT_TOKEN, DASH_PIN, extra_secrets) для маскирования логов."""
    try:
        env = load_env_file(AI_SUB_ENV)
    except Exception:
        env = {}
    secrets = list(extra_secrets or ())
    for sec_path, sec_key in (
        (TG_BOT_ENV, "TG_BOT_TOKEN"),
        (TG_BOT_ENV, "VPNPI_GIT_TOKEN"),
        (PROJECT_UPDATE_ENV_ALT, "TG_BOT_TOKEN"),
        (PROJECT_UPDATE_ENV_ALT, "VPNPI_GIT_TOKEN"),
        (PI_DASH_ENV, "DASH_PIN"),
    ):
        try:
            sec_env = load_env_file(sec_path)
            val = str(sec_env.get(sec_key) or "").strip()
            if val and val not in secrets:
                secrets.append(val)
        except Exception:
            pass
    return env, secrets


def _mask_log_text(text, env=None, secrets=()):
    """Единая точка маскирования секретов в выводе журналов."""
    return _redact_sub_secrets(text, env=env, extra_secrets=secrets)


def _decode_journal_message(raw_msg):
    """Безопасно декодирует поле MESSAGE из journalctl -o json (str или массив байтов list[int])."""
    if isinstance(raw_msg, str):
        return raw_msg
    if isinstance(raw_msg, list):
        data = bytes(b for b in raw_msg if isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255)
        return data.decode("utf-8", errors="replace")
    if raw_msg is None:
        return ""
    return str(raw_msg)


def _journal_prio_to_level(prio_raw):
    try:
        p = int(str(prio_raw).strip())
    except (TypeError, ValueError):
        return "info"
    if p <= 3:
        return "err"
    if p == 4:
        return "warn"
    return "info"


def get_journal_entries(unit="all", level="warn", limit=60, extra_secrets=()):
    """Возвращает (ok, entries, err) из journalctl -o json с маскированием секретов (от новых к старым)."""
    if not isinstance(unit, str):
        return False, [], "Некорректный параметр unit."
    unit_s = unit.strip()
    if unit_s != "all" and unit_s not in SERVICES_LIST and unit_s not in JOURNAL_SYSLOG_TAGS:
        return False, [], f"Недопустимая служба: {unit_s[:40] or '-'}"
    if not isinstance(level, str):
        return False, [], "Некорректный параметр level."
    level_s = level.strip().lower()
    if level_s not in JOURNAL_LEVEL_PRIO:
        return False, [], "Некорректный параметр level (ожидается warn или info)."
    if limit is None:
        n_limit = 60
    elif isinstance(limit, bool):
        return False, [], "Некорректный параметр limit."
    else:
        try:
            n_limit = max(10, min(100, int(limit)))
        except (TypeError, ValueError):
            return False, [], "Некорректный параметр limit."

    cmd = [
        "journalctl", "--no-pager",
        "-n", str(n_limit),
        "-p", JOURNAL_LEVEL_PRIO[level_s],
        "-o", "json",
        "--output-fields=__REALTIME_TIMESTAMP,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE",
    ]
    if unit_s == "all":
        # В systemd -u и -t соединяются через AND; для OR используем позиционные match-термы с '+'
        terms = [f"_SYSTEMD_UNIT={svc}.service" for svc in SERVICES_LIST]
        terms.extend(f"UNIT={svc}.service" for svc in SERVICES_LIST)
        terms.extend(f"SYSLOG_IDENTIFIER={tag}" for tag in JOURNAL_SYSLOG_TAGS)
        for idx, term in enumerate(terms):
            if idx > 0:
                cmd.append("+")
            cmd.append(term)
    elif unit_s in JOURNAL_SYSLOG_TAGS:
        cmd.append(f"SYSLOG_IDENTIFIER={unit_s}")
    else:
        cmd.extend(["-u", unit_s])

    env, secrets = _load_log_redact_context(extra_secrets=extra_secrets)
    _JOURNAL_MAX_LINE_BYTES = 16384
    _JOURNAL_MAX_TOTAL_BYTES = 1048576
    raw_lines = []
    total_bytes = 0
    err_chunks = []
    timed_out = [False]
    rc = 0
    proc = None
    timer = None
    t_err = None
    try:
        proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.PIPE)

        def _drain_j_err():
            try:
                got = 0
                while True:
                    c = proc.stderr.read(1024)
                    if not c:
                        break
                    if got < 4096:
                        take = c[:4096 - got]
                        err_chunks.append(take)
                        got += len(take)
            except Exception:
                pass

        t_err = threading.Thread(target=_drain_j_err, daemon=True)
        t_err.start()

        def _kill_j():
            timed_out[0] = True
            try:
                proc.kill()
            except Exception:
                pass

        timer = threading.Timer(8.0, _kill_j)
        timer.daemon = True
        timer.start()

        if proc.stdout is not None:
            while total_bytes < _JOURNAL_MAX_TOTAL_BYTES:
                ln_bytes = proc.stdout.readline(_JOURNAL_MAX_LINE_BYTES + 1)
                if not ln_bytes:
                    break
                if len(ln_bytes) > _JOURNAL_MAX_LINE_BYTES:
                    # Пропускаем остаток сверхдлинной строки до '\n', учитывая её размер в общем бюджете
                    total_bytes += len(ln_bytes)
                    while not ln_bytes.endswith(b"\n") and total_bytes < _JOURNAL_MAX_TOTAL_BYTES:
                        skip = proc.stdout.readline(4096)
                        if not skip:
                            break
                        total_bytes += len(skip)
                        ln_bytes = skip
                    continue
                total_bytes += len(ln_bytes)
                raw_lines.append(ln_bytes.decode("utf-8", errors="replace"))
        if total_bytes >= _JOURNAL_MAX_TOTAL_BYTES:
            try:
                proc.kill()
            except Exception:
                pass
        rc = proc.wait(timeout=3)
    except Exception as e:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        return False, [], _mask_log_text(str(e), env=env, secrets=secrets)
    finally:
        if timer is not None:
            timer.cancel()
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
        if t_err is not None:
            t_err.join(timeout=1.0)
            if t_err.is_alive() and proc is not None:
                try:
                    proc.kill()
                except Exception:
                    pass
                t_err.join(timeout=0.5)
        if proc is not None and proc.stderr is not None and (t_err is None or not t_err.is_alive()):
            try:
                proc.stderr.close()
            except Exception:
                pass

    if timed_out[0] and not raw_lines:
        return False, [], _mask_log_text("таймаут чтения journalctl", env=env, secrets=secrets)
    stderr_txt = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
    if rc != 0 and not raw_lines:
        err = stderr_txt or f"код {rc}"
        return False, [], _mask_log_text(err, env=env, secrets=secrets)

    if not raw_lines or (len(raw_lines) == 1 and raw_lines[0].strip() == "-- No entries --"):
        return True, [], ""

    parsed = []
    for idx, line in enumerate(raw_lines):
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            rec = json.loads(s)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        raw_ts = rec.get("__REALTIME_TIMESTAMP")
        try:
            rt_us = int(str(raw_ts).strip()) if raw_ts is not None else 0
        except (TypeError, ValueError):
            rt_us = 0
        ts_sec = rt_us // 1_000_000 if rt_us > 1_000_000_000_000 else max(0, rt_us)
        raw_unit = str(rec.get("_SYSTEMD_UNIT") or "").strip()
        raw_ident = str(rec.get("SYSLOG_IDENTIFIER") or "").strip()
        if raw_unit and raw_unit != "init.scope":
            unit_lbl = raw_unit[:-8] if raw_unit.endswith(".service") else raw_unit
        else:
            unit_lbl = raw_ident or raw_unit or unit_s
        if unit_lbl.endswith(".service"):
            unit_lbl = unit_lbl[:-8]
        msg_raw = _decode_journal_message(rec.get("MESSAGE"))
        msg_masked = _mask_log_text(msg_raw, env=env, secrets=secrets)
        msg_clean = " ".join(_CTRL_BIDI_RE.sub(" ", _ANSI_ESC_RE.sub("", msg_masked)).split())
        if len(msg_clean) > 600:
            msg_clean = msg_clean[:599] + "…"
        parsed.append((
            rt_us,
            idx,
            {
                "ts": ts_sec,
                "unit": _sanitize_ctrl(unit_lbl, max_len=32),
                "level": _journal_prio_to_level(rec.get("PRIORITY")),
                "msg": msg_clean,
            },
        ))

    parsed.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return True, [item[2] for item in parsed], ""


def _bak_meta(path):
    if not os.path.exists(path):
        return {"exists": False, "size": 0, "mtime": 0}
    try:
        st = os.stat(path)
        return {"exists": st.st_size > 0, "size": int(st.st_size), "mtime": int(st.st_mtime)}
    except OSError:
        return {"exists": False, "size": 0, "mtime": 0}


def rollback_status():
    """Возвращает метаданные резервных копий wg0.conf.bak и config.json.bak без чтения секретов."""
    return {
        "wg": _bak_meta(WG_CONF + ".bak"),
        "xray": _bak_meta(XRAY_CFG + ".bak"),
    }


def rollback_wg():
    """Откатывает wg0.conf из wg0.conf.bak с валидацией, перезапуском и автооткатом при сбое."""
    p = WG_CONF
    b = p + ".bak"
    with _wg_file_lock():
        if not os.path.exists(b):
            return False, "Резервная копия wg0.conf.bak не найдена."
        try:
            with open(b, encoding="utf-8") as f:
                bak_cfg = f.read()
        except Exception as e:
            return False, f"Ошибка чтения wg0.conf.bak: {e}"
        cleaned = clean_wg(bak_cfg)
        missing = _validate_wg(cleaned)
        if missing:
            return False, f"wg0.conf.bak повреждён (нет {', '.join(missing)})."
        old_cfg = ""
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    old_cfg = f.read()
            except Exception as e:
                return False, f"Ошибка чтения текущего wg0.conf: {e}"

        def _restart():
            try:
                res = sp.run(["systemctl", "restart", "wg-quick@wg0"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30)
                return res.returncode == 0
            except Exception:
                return False

        try:
            _atomic_write(p, cleaned, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка записи wg0.conf: {e}"
        if not _restart():
            if old_cfg:
                try:
                    _atomic_write(p, old_cfg, mode=0o600, root_own=True)
                    _restart()
                except Exception as e:
                    sys.stderr.write(f"[rollback_wg] Ошибка возврата прежнего wg0.conf: {e}\n")
            return False, "Не удалось перезапустить wg-quick@wg0 с wg0.conf.bak — возвращён прежний конфиг."
        time.sleep(3)
        if _wg_ok_unlocked():
            if old_cfg:
                try:
                    _atomic_write(b, old_cfg, mode=0o600, root_own=True)
                except Exception as e:
                    sys.stderr.write(f"[rollback_wg] Не удалось обновить wg0.conf.bak: {e}\n")
            if os.path.exists(WG_PROFILE_NAME_FILE):
                try:
                    os.unlink(WG_PROFILE_NAME_FILE)
                    _fsync_dir(os.path.dirname(WG_PROFILE_NAME_FILE) or ".")
                except OSError:
                    pass
            return True, "WireGuard откатан из wg0.conf.bak и активен."
        if old_cfg:
            try:
                _atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart()
                time.sleep(3)
            except Exception as e:
                sys.stderr.write(f"[rollback_wg] Ошибка возврата прежнего wg0.conf: {e}\n")
        else:
            try:
                os.unlink(p)
            except OSError:
                pass
        return False, "Резервный wg0.conf.bak не поднял туннель — возвращён прежний конфиг."


def rollback_xray():
    """Откатывает /etc/xray/config.json из config.json.bak с валидацией, перезапуском и автооткатом при сбое."""
    p = XRAY_CFG
    b = p + ".bak"
    with ai_node_file_lock():
        if not os.path.exists(b):
            return False, "Резервная копия config.json.bak не найдена."
        try:
            with open(b, encoding="utf-8") as f:
                bak_cfg = f.read()
        except Exception as e:
            return False, f"Ошибка чтения config.json.bak: {_redact_sub_secrets(e)}"
        try:
            parsed = json.loads(bak_cfg)
            if not isinstance(parsed, dict) or not parsed.get("outbounds"):
                return False, "config.json.bak не содержит валидной конфигурации Xray."
        except Exception:
            return False, "config.json.bak содержит некорректный JSON."
        if migrate_xray_vnext_to_flat(parsed):
            bak_cfg = json.dumps(parsed, indent=2, ensure_ascii=False) + N
        ok_val, err_val = _validate_xray_cfg_text(bak_cfg)
        if not ok_val:
            return False, f"config.json.bak не прошёл проверку xray -test: {_redact_sub_secrets(err_val)}"
        old_cfg = ""
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    old_cfg = f.read()
            except Exception as e:
                return False, f"Ошибка чтения текущего config.json: {_redact_sub_secrets(e)}"

        def _restart_and_check():
            try:
                res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=25)
                if res.returncode != 0:
                    return False
            except Exception:
                return False
            for _ in range(4):
                if ai_service_active():
                    return True
                time.sleep(0.5)
            return False

        try:
            _atomic_write(p, bak_cfg, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка записи config.json: {_redact_sub_secrets(e)}"
        if _restart_and_check():
            if old_cfg:
                try:
                    _atomic_write(b, old_cfg, mode=0o600, root_own=True)
                except Exception as e:
                    sys.stderr.write(f"[rollback_xray] Не удалось обновить config.json.bak: {_redact_sub_secrets(e)}\n")
            # Синхронизируем метаданные слотов, отсутствующих или изменившихся в откатанном конфиге
            try:
                rb_by_tag = {
                    ob.get("tag"): ob for ob in parsed.get("outbounds", [])
                    if isinstance(ob, dict) and ob.get("tag")
                }
                old_by_tag = {}
                if old_cfg:
                    try:
                        old_parsed = json.loads(old_cfg)
                        if isinstance(old_parsed, dict) and isinstance(old_parsed.get("outbounds"), list):
                            old_by_tag = {
                                ob.get("tag"): ob for ob in old_parsed["outbounds"]
                                if isinstance(ob, dict) and ob.get("tag")
                            }
                    except Exception:
                        old_by_tag = {}

                def _ob_changed(tag):
                    rb_ob = rb_by_tag.get(tag)
                    old_ob = old_by_tag.get(tag)
                    if rb_ob is None and old_ob is None:
                        return False
                    if rb_ob is None or old_ob is None:
                        return True
                    return _outbound_cmp_key(rb_ob) != _outbound_cmp_key(old_ob)

                for tag, meta_path in (("best", AI_BEST_META_FILE), (FAST_NODE_TAG, AI_FAST_META_FILE)):
                    if (tag not in rb_by_tag or _ob_changed(tag)) and os.path.exists(meta_path):
                        os.unlink(meta_path)
                        _fsync_dir(os.path.dirname(meta_path) or ".")
                if ((not any(t in rb_by_tag for t in TG_NODE_TAGS)) or any(_ob_changed(t) for t in TG_NODE_TAGS)) and os.path.exists(AI_TG_META_FILE):
                    os.unlink(AI_TG_META_FILE)
                    _fsync_dir(os.path.dirname(AI_TG_META_FILE) or ".")
            except OSError as meta_e:
                sys.stderr.write(f"[rollback_xray] Ошибка очистки устаревших meta: {meta_e}\n")
            return True, "Xray откатан из config.json.bak и активен."
        if old_cfg:
            try:
                _atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart_and_check()
            except Exception as e:
                sys.stderr.write(f"[rollback_xray] Ошибка возврата прежнего config.json: {_redact_sub_secrets(e)}\n")
        else:
            try:
                os.unlink(p)
            except OSError:
                pass
        return False, "Резервный config.json.bak не запустил xray-ai — возвращён прежний конфиг."


def restart_service(svc_name):
    """Точечно перезапускает разрешённую службу (xray-ai или pi-dash) и проверяет is-active."""
    name = str(svc_name or "").strip()
    if name not in ALLOWED_RESTART_SERVICES:
        return False, f"Служба {name or '-'} недоступна для точечного рестарта."

    def _do():
        try:
            res = sp.run(["systemctl", "restart", name], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=25)
            if res.returncode != 0:
                err = (res.stderr or "").strip() or f"код {res.returncode}"
                return False, f"Ошибка рестарта {name}: {_redact_sub_secrets(err)}"
        except Exception as e:
            return False, f"Ошибка рестарта {name}: {_redact_sub_secrets(e)}"
        for _ in range(6):
            try:
                st = sp.run(["systemctl", "is-active", name], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=5)
                if (st.stdout or "").strip() == "active":
                    return True, f"Служба {name} перезапущена и активна."
            except Exception:
                pass
            time.sleep(0.5)
        return False, f"Служба {name} перезапущена, но не перешла в состояние active."

    if name == "xray-ai":
        with ai_node_file_lock():
            return _do()
    return _do()


def diag(msg, edit=None, mid=None, include_probe=False):
    """Проверяет роутер, провайдер, VPN, ИИ-прокси, базу РФ, NAT и питание в едином HTML-формате."""
    if mid and edit:
        edit(mid, chr(0x23f3) + " Проверяю связь...")
    else:
        mid = msg(chr(0x23f3) + " Проверяю связь...")
    xall_active = bool(xray_all_get_mode())
    r1 = "🟢 ОК" if gateway_ok() else "🔴 СБОЙ"
    if wg_ok():
        r2 = "🟢 ОК"
    elif xall_active:
        r2 = "🟡 выключен (идёт Xray)"
    else:
        r2 = "🔴 СБОЙ"
    isp_ok = isp_direct_ok()
    isp_s = "🟢 ОК" if isp_ok else "🔴 СБОЙ"
    mode = ai_get_mode()
    if mode == "best" and ai_best_exists():
        best_lbl = ai_best_label()
        mode_lbl = best_lbl[:24] if best_lbl else AI_MODES.get(mode, mode)
    else:
        mode_lbl = AI_MODES.get(mode, mode)
    ai_active = ai_service_active()
    xray_ok = "🟢 ОК" if ai_active else "🔴 СБОЙ"
    ai_head = ""
    if ai_active:
        ai_out = _run_out(["curl", "-4", "-sI", "-m", "8", "--proxy", AI_SOCKS, "https://gemini.google.com/app"], timeout=10)
        ai_head = ai_out.splitlines()[0].strip() if ai_out else ""
    ai_line = f"Xray ИИ ({html.escape(str(mode_lbl), quote=True)}): {xray_ok} | Gemini: <code>{html.escape(ai_head or 'СБОЙ', quote=True)}</code>"
    ru_h = ru_zone_health()
    ru_age = html.escape(format_ru_zone_age(ru_h), quote=True)
    ru_mark = "" if ru_h.get("ok") else " ⚠️"
    cn = "0"
    if os.path.exists("/proc/sys/net/netfilter/nf_conntrack_count"):
        try:
            with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
                cn = f.read().strip()
        except Exception:
            pass
    if shutil.which("vcgencmd"):
        thr = _run_out(["vcgencmd", "get_throttled"], timeout=3)
        m_thr = re.search(r"0x([0-9a-fA-F]+)", thr)
        if m_thr:
            pw = "ОК" if int(m_thr.group(1), 16) == 0 else "ПРОСАДКА"
        else:
            pw = "Н/Д"
    else:
        pw = "Н/Д"
    body_lines = [
        f"Роутер: {r1} | VPN: {r2}",
        f"Провайдер (прямо): {isp_s}",
        ai_line,
        f"База РФ: <code>{ru_age}</code>{ru_mark}",
        f"Сессий NAT: <code>{html.escape(cn, quote=True)}</code> | Питание: {pw}",
    ]
    lines = [
        f"<b>{chr(0x1fa7a)} Диагностика</b>",
        f"<blockquote>{N.join(body_lines)}</blockquote>",
    ]
    if include_probe:
        probe_items = smoke_probe()
        circuits = [x for x in probe_items if not str(x.get("id", "")).startswith("route_")]
        routes = [x for x in probe_items if str(x.get("id", "")).startswith("route_")]
        c_lines = []
        for item in circuits:
            is_warn = (item.get("status") == "warn" or item.get("code") == "WARN")
            icon = "🟡" if is_warn else ("🟢" if item["ok"] else "🔴")
            det = f" — {html.escape(str(item['detail']), quote=True)}" if item.get("detail") else ""
            c_lines.append(
                f"{icon} {html.escape(str(item['name']), quote=True)}: "
                f"<code>{int(item['ms'])} мс</code> (<code>{html.escape(str(item['code']), quote=True)}</code>){det}"
            )
        if c_lines:
            lines.append(f"{N}<b>🧪 Проверка связи ({len(circuits)})</b>")
            lines.append(f"<blockquote>{N.join(c_lines)}</blockquote>")
        if routes:
            r_lines = []
            for item in routes:
                st_r = item.get("status")
                is_warn = (st_r == "warn" or item.get("code") == "WARN")
                icon = "🟡" if is_warn else ("🟢" if item["ok"] else "🔴")
                det = f" — {html.escape(str(item['detail']), quote=True)}" if item.get("detail") else ""
                r_lines.append(f"{icon} {html.escape(str(item['name']), quote=True)}{det}")
            lines.append(f"{N}<b>🧭 Маршруты</b>")
            lines.append(f"<blockquote>{N.join(r_lines)}</blockquote>")
    btns = [
        [{"text": "🔄 Повторить", "callback_data": "st:diag"}, {"text": "🌍 Скорость", "callback_data": "st:speed"}],
        [{"text": "📊 Кто шумит", "callback_data": "st:nettop"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    out = N.join(lines)
    (edit(mid, out, inline_kb=btns) if (edit and mid) else msg(out, inline_kb=btns))


def load_env_file(path="/etc/default/tg-bot"):
    """Читает KEY=VALUE пары из EnvironmentFile без запуска shell."""
    env = {}
    if not os.path.exists(path):
        return env
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                env[k] = v
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[env] Ошибка чтения {path}: {e}\n")
    return env


def load_install_env():
    """Читает параметры среды из /etc/vpnpi/install.env (при отсутствии файла возвращает {})."""
    data = load_env_file(INSTALL_ENV)
    return data if isinstance(data, dict) else {}


def get_xray_temp_gomemlimit():
    """Возвращает валидный GOMEMLIMIT для временных процессов xray из install.env/профиля."""
    env = load_install_env()
    val = str(env.get("XRAY_TEMP_GOMEMLIMIT") or "").strip()
    if val and _GOMEMLIMIT_RE.match(val):
        return val
    profile = str(env.get("VPNPI_PROFILE") or "").strip().lower()
    return "64MiB" if profile == "standard" else "24MiB"


def _parse_temp_millic(raw):
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if val > 1000.0:
        val /= 1000.0
    if -20.0 <= val <= 125.0:
        return round(val, 1)
    return None


def read_cpu_temp_c():
    """Читает температуру CPU из hwmon (AMD/Intel/ARM) или thermal_zone*, возвращает float или None."""
    hwmon_root = "/sys/class/hwmon"
    hwmon_dirs = []
    if os.path.isdir(hwmon_root):
        try:
            hwmon_dirs = sorted(glob.glob(os.path.join(hwmon_root, "hwmon*")))
        except OSError:
            hwmon_dirs = []
    if hwmon_dirs:
        by_driver = {}
        for hdir in hwmon_dirs:
            name_path = os.path.join(hdir, "name")
            if not os.path.isfile(name_path):
                continue
            try:
                with open(name_path, encoding="utf-8", errors="ignore") as f:
                    drv = f.read().strip().lower()
            except OSError:
                continue
            if drv in _HWMON_CPU_DRIVERS and drv not in by_driver:
                by_driver[drv] = hdir
        for drv in _HWMON_CPU_DRIVERS:
            hdir = by_driver.get(drv)
            if not hdir:
                continue
            try:
                inputs = sorted(glob.glob(os.path.join(hdir, "temp*_input")))
            except OSError:
                inputs = []
            labeled_temp = None
            first_temp = None
            for inp in inputs:
                try:
                    with open(inp, encoding="utf-8", errors="ignore") as f:
                        tval = _parse_temp_millic(f.read())
                except OSError:
                    continue
                if tval is None:
                    continue
                if first_temp is None:
                    first_temp = tval
                lbl_path = inp[:-len("_input")] + "_label"
                if os.path.isfile(lbl_path):
                    try:
                        with open(lbl_path, encoding="utf-8", errors="ignore") as f:
                            lbl = f.read().strip().lower()
                    except OSError:
                        lbl = ""
                    if any(tok in lbl for tok in _HWMON_CPU_LABELS):
                        labeled_temp = tval
                        break
            if labeled_temp is not None:
                return labeled_temp
            if first_temp is not None:
                return first_temp

    tz_root = "/sys/class/thermal"
    tz_dirs = []
    if os.path.isdir(tz_root):
        try:
            tz_dirs = sorted(glob.glob(os.path.join(tz_root, "thermal_zone*")))
        except OSError:
            tz_dirs = []
    tz0_temp = None
    for tzdir in tz_dirs:
        temp_path = os.path.join(tzdir, "temp")
        type_path = os.path.join(tzdir, "type")
        if not os.path.isfile(temp_path):
            continue
        try:
            with open(temp_path, encoding="utf-8", errors="ignore") as f:
                tval = _parse_temp_millic(f.read())
        except OSError:
            continue
        if tval is None:
            continue
        if os.path.basename(tzdir) == "thermal_zone0" and tz0_temp is None:
            tz0_temp = tval
        if os.path.isfile(type_path):
            try:
                with open(type_path, encoding="utf-8", errors="ignore") as f:
                    ztype = f.read().strip().lower()
            except OSError:
                ztype = ""
            if any(tok in ztype for tok in _THERMAL_CPU_TYPES):
                return tval
    if tz0_temp is not None:
        return tz0_temp
    direct_tz0 = os.path.join(tz_root, "thermal_zone0", "temp")
    if os.path.isfile(direct_tz0):
        try:
            with open(direct_tz0, encoding="utf-8", errors="ignore") as f:
                return _parse_temp_millic(f.read())
        except OSError:
            return None
    return None


def detect_device_model():
    """Определяет модель устройства: install.env -> device-tree -> DMI -> hostname -> Linux Gateway."""
    env_model = str(load_install_env().get("DEVICE_MODEL") or "").strip()
    if env_model:
        return _sanitize_ctrl(env_model, max_len=80) or "Linux Gateway"
    dt_path = "/proc/device-tree/model"
    if os.path.isfile(dt_path):
        try:
            with open(dt_path, "rb") as f:
                raw = f.read(256).replace(b"\x00", b"").decode("utf-8", errors="ignore")
            val = _sanitize_ctrl(raw, max_len=80)
            if val:
                return val
        except OSError:
            pass
    dmi_path = "/sys/devices/virtual/dmi/id/product_name"
    if os.path.isfile(dmi_path):
        try:
            with open(dmi_path, encoding="utf-8", errors="ignore") as f:
                val = _sanitize_ctrl(f.read(256), max_len=80)
            if val and val.lower() not in _DMI_JUNK_NAMES:
                return val
        except OSError:
            pass
    try:
        host = _sanitize_ctrl(socket.gethostname(), max_len=80)
        if host:
            return host
    except OSError:
        pass
    return "Linux Gateway"


def _open_tg_https_conn(use_proxy=True, timeout=30.0, allow_direct=True):
    """Открывает IPv4 HTTPS-соединение к api.telegram.org (через Xray HTTP-прокси; откат на wg0 лишь при allow_direct=True)."""
    conn = None
    if use_proxy:
        try:
            conn = ProxyHTTPSConnection(TG_PROXY_HOST, TG_HTTP_PORT, TG_HOST, 443, timeout=timeout)
            conn.connect()
        except Exception:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            if not allow_direct:
                raise
    if conn is None:
        if not allow_direct:
            raise RuntimeError("Прямое соединение запрещено в режиме Xray-All")
        conn = IPv4HTTPSConnection(TG_HOST, 443, timeout=timeout)
        conn.connect()
    conn.timeout = timeout
    if conn.sock is not None:
        conn.sock.settimeout(timeout)
    return conn


def _utf16_len(s):
    return len(str(s).encode("utf-16-le")) // 2


def _slice_utf16(s, max_units):
    """Возвращает (prefix, rest), где prefix укладывается в max_units UTF-16 code units без разрыва суррогатной пары."""
    if max_units <= 0:
        return "", s
    used = 0
    for idx, ch in enumerate(s):
        w = 2 if ord(ch) > 0xFFFF else 1
        if used + w > max_units:
            return s[:idx], s[idx:]
        used += w
    return s, ""


def _html_close_tags(stack):
    return "".join(f"</{tag}>" for tag, _ in reversed(stack))


def _html_open_tags(stack):
    return "".join(raw for _, raw in stack)


def _update_html_stack(stack, token):
    m = _TG_HTML_TAG_RE.fullmatch(token)
    if not m:
        return
    is_close = bool(m.group(1))
    name = m.group(2).lower()
    if name not in _TG_SUPPORTED_HTML_TAGS:
        return
    if is_close:
        for i in range(len(stack) - 1, -1, -1):
            if stack[i][0] == name:
                del stack[i]
                break
    elif not token.endswith("/>"):
        stack.append((name, token))


def _split_tg_chunks(text, limit=4000):
    """Разбивает текст для Telegram Bot API на фрагменты <= 4096 UTF-16 code units без разрыва HTML-тегов и сущностей."""
    s = str(text or "")
    max_len = max(100, min(4000, int(limit or 4000)))
    if _utf16_len(s) <= max_len:
        return [s]

    if "<" not in s and "&" not in s:
        chunks = []
        cur = []
        cur_len = 0
        for line in s.splitlines(True):
            while _utf16_len(line) > max_len:
                if cur:
                    chunks.append("".join(cur).rstrip(N))
                    cur = []
                    cur_len = 0
                head, line = _slice_utf16(line, max_len)
                if head:
                    chunks.append(head)
            line_len = _utf16_len(line)
            if cur and cur_len + line_len > max_len:
                chunks.append("".join(cur).rstrip(N))
                cur = [line]
                cur_len = line_len
            else:
                cur.append(line)
                cur_len += line_len
        if cur:
            chunks.append("".join(cur).rstrip(N))
        return [c for c in chunks if c] or [_slice_utf16(s, 4096)[0]]

    tokens = []
    pos = 0
    for m in re.finditer(r"<(?:/?[a-zA-Z][a-zA-Z0-9-]*(?:\s[^>]*)?)>|&(?:[a-zA-Z]+|#\d+|#x[0-9a-fA-F]+);", s):
        if m.start() > pos:
            tokens.append(("text", s[pos:m.start()]))
        tok = m.group(0)
        tokens.append(("tag" if tok.startswith("<") else "ent", tok))
        pos = m.end()
    if pos < len(s):
        tokens.append(("text", s[pos:]))

    chunks = []
    stack = []
    cur = []
    cur_len = 0

    def _flush():
        nonlocal cur, cur_len
        if not cur:
            return
        close_str = _html_close_tags(stack)
        piece = "".join(cur).rstrip(N) + close_str
        if piece and piece != _html_open_tags(stack) + close_str:
            chunks.append(piece)
        reopen = _html_open_tags(stack)
        cur = [reopen] if reopen else []
        cur_len = _utf16_len(reopen)

    def _close_budget():
        return sum(_utf16_len(tag) + 3 for tag, _ in stack)

    for kind, tok in tokens:
        tok_len = _utf16_len(tok)
        if kind == "tag":
            m_tag = _TG_HTML_TAG_RE.fullmatch(tok)
            extra_close = 0
            if m_tag and not m_tag.group(1) and not tok.endswith("/>"):
                t_name = m_tag.group(2).lower()
                if t_name in _TG_SUPPORTED_HTML_TAGS:
                    extra_close = _utf16_len(t_name) + 3
            need = tok_len + _close_budget() + extra_close
            if cur and cur_len + need > max_len and cur_len > _utf16_len(_html_open_tags(stack)):
                _flush()
            cur.append(tok)
            cur_len += tok_len
            _update_html_stack(stack, tok)
            continue

        if kind == "ent":
            if cur and cur_len + tok_len + _close_budget() > max_len and cur_len > _utf16_len(_html_open_tags(stack)):
                _flush()
            cur.append(tok)
            cur_len += tok_len
            continue

        rem = tok
        while rem:
            avail = max_len - cur_len - _close_budget()
            open_len = _utf16_len(_html_open_tags(stack))
            need_first = 2 if ord(rem[0]) > 0xFFFF else 1
            if avail < need_first and cur_len > open_len:
                _flush()
                avail = max_len - cur_len - _close_budget()
            budget = avail if avail > 0 else 1
            if _utf16_len(rem) <= budget:
                cur.append(rem)
                cur_len += _utf16_len(rem)
                break
            pref, _ = _slice_utf16(rem, budget)
            nl = pref.rfind(N)
            if nl > 0:
                part = pref[:nl + 1]
                cur.append(part)
                cur_len += _utf16_len(part)
                rem = rem[len(part):]
                _flush()
            else:
                if cur_len > open_len:
                    _flush()
                    avail = max_len - cur_len - _close_budget()
                    budget = avail if avail > 0 else 1
                    pref, _ = _slice_utf16(rem, budget)
                sp_idx = pref.rfind(" ")
                cut = sp_idx + 1 if sp_idx > len(pref) // 2 else len(pref)
                if cut <= 0:
                    cut = 1
                part = rem[:cut]
                cur.append(part)
                cur_len += _utf16_len(part)
                rem = rem[cut:]
                if rem:
                    _flush()

    if cur and "".join(cur).strip():
        close_str = _html_close_tags(stack)
        tail = "".join(cur).rstrip(N) + close_str
        if tail and tail != _html_open_tags(stack) + close_str:
            chunks.append(tail)
    return chunks or [s]


def strip_alert_ack_from_kb(inline_kb=None):
    """Возвращает копию inline-клавиатуры без кнопки подтверждения прочтения."""
    cleaned = []
    for row in (inline_kb or []):
        if not isinstance(row, list):
            continue
        new_row = [
            dict(btn)
            for btn in row
            if isinstance(btn, dict) and btn.get("callback_data") != TG_ALERT_ACK_CB
        ]
        if new_row:
            cleaned.append(new_row)
    return cleaned


def build_alert_inline_kb(inline_kb=None):
    """Возвращает копию inline-клавиатуры с компактной кнопкой «✅ Прочитано» внизу."""
    kb = strip_alert_ack_from_kb(inline_kb)
    kb.append([dict(TG_ALERT_ACK_BTN)])
    return kb


def _alerts_use_mem_store():
    return TG_ALERTS_FILE == "/run/tg-alerts.json" and not os.path.isdir("/run")


def _load_tg_alerts_unlocked(now_ts=None):
    now_int = int(time.time() if now_ts is None else now_ts)
    if _alerts_use_mem_store():
        raw = _mem_tg_alerts
    else:
        if not os.path.exists(TG_ALERTS_FILE):
            return {}, False
        try:
            with open(TG_ALERTS_FILE, encoding="utf-8") as f:
                raw = json.load(f)
        except Exception as e:
            sys.stderr.write(f"[alerts] Ошибка чтения {TG_ALERTS_FILE}: {e}\n")
            return {}, False
    if not isinstance(raw, dict):
        return {}, bool(raw)

    cleaned = {}
    changed = False
    for k, rec in raw.items():
        if not isinstance(rec, dict):
            changed = True
            continue
        try:
            mid = int(rec.get("mid") or k)
        except (TypeError, ValueError):
            changed = True
            continue
        if mid <= 0:
            changed = True
            continue
        try:
            sent_ts = int(rec.get("sent_ts") or now_int)
        except (TypeError, ValueError):
            sent_ts = now_int
            changed = True
        if now_int - sent_ts >= TG_DELETE_MAX_AGE_SEC:
            changed = True
            continue
        state = "read" if rec.get("state") == "read" else "unread"
        try:
            ack_ts = int(rec.get("ack_ts") or 0)
        except (TypeError, ValueError):
            ack_ts = 0
            changed = True
        try:
            delete_ts = int(rec.get("delete_ts") or 0)
        except (TypeError, ValueError):
            delete_ts = 0
            changed = True
        if state == "read" and delete_ts <= 0:
            delete_ts = (ack_ts or now_int) + TG_ALERT_TTL_SEC
            changed = True
        cleaned[str(mid)] = {
            "mid": mid,
            "sent_ts": sent_ts,
            "state": state,
            "ack_ts": ack_ts,
            "delete_ts": delete_ts,
            "has_btn": bool(rec.get("has_btn", True)),
            "base_kb": strip_alert_ack_from_kb(rec.get("base_kb")),
        }

    if len(cleaned) > TG_ALERTS_MAX_ITEMS:
        ordered = sorted(cleaned.items(), key=lambda kv: (kv[1]["sent_ts"], kv[1]["mid"]))
        cleaned = dict(ordered[-TG_ALERTS_MAX_ITEMS:])
        changed = True
    return cleaned, changed


def _save_tg_alerts_unlocked(alerts):
    if _alerts_use_mem_store():
        _mem_tg_alerts.clear()
        _mem_tg_alerts.update(alerts)
        return
    try:
        _atomic_write(TG_ALERTS_FILE, json.dumps(alerts, ensure_ascii=False) + N, mode=0o600, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[alerts] Ошибка записи {TG_ALERTS_FILE}: {e}\n")


def register_tg_alert(mid, base_kb=None, has_btn=True, sent_ts=None):
    """Сохраняет message_id отправленного уведомления в очередь непрочитанных (/run/tg-alerts.json)."""
    try:
        mid_int = int(mid or 0)
    except (TypeError, ValueError):
        return False
    if mid_int <= 0:
        return False
    now_int = int(time.time() if sent_ts is None else sent_ts)
    with _alerts_file_lock():
        alerts, _ = _load_tg_alerts_unlocked(now_ts=now_int)
        alerts[str(mid_int)] = {
            "mid": mid_int,
            "sent_ts": now_int,
            "state": "unread",
            "ack_ts": 0,
            "delete_ts": 0,
            "has_btn": bool(has_btn),
            "base_kb": strip_alert_ack_from_kb(base_kb),
        }
        if len(alerts) > TG_ALERTS_MAX_ITEMS:
            ordered = sorted(alerts.items(), key=lambda kv: (kv[1]["sent_ts"], kv[1]["mid"]))
            alerts = dict(ordered[-TG_ALERTS_MAX_ITEMS:])
        _save_tg_alerts_unlocked(alerts)
    return True


def ack_tg_alerts(mids=None, delay_sec=TG_ALERT_TTL_SEC, now_ts=None):
    """Переводит непрочитанные уведомления в состояние read и назначает удаление через delay_sec секунд."""
    now_int = int(time.time() if now_ts is None else now_ts)
    delay_int = max(0, int(delay_sec))
    target_set = None
    if mids is not None:
        target_set = set()
        for m in mids:
            try:
                mi = int(m)
                if mi > 0:
                    target_set.add(mi)
            except (TypeError, ValueError):
                continue
        if not target_set:
            return []

    acked = []
    with _alerts_file_lock():
        alerts, changed = _load_tg_alerts_unlocked(now_ts=now_int)
        for key, rec in alerts.items():
            if rec["state"] != "unread":
                continue
            if target_set is not None and rec["mid"] not in target_set:
                continue
            rec["state"] = "read"
            rec["ack_ts"] = now_int
            rec["delete_ts"] = now_int + delay_int
            changed = True
            acked.append({
                "mid": rec["mid"],
                "sent_ts": rec["sent_ts"],
                "ack_ts": rec["ack_ts"],
                "delete_ts": rec["delete_ts"],
                "has_btn": rec["has_btn"],
                "base_kb": strip_alert_ack_from_kb(rec.get("base_kb")),
            })
        if changed:
            _save_tg_alerts_unlocked(alerts)
    acked.sort(key=lambda item: (item["sent_ts"], item["mid"]))
    return acked


def remove_tg_alerts(mids):
    """Удаляет message_id из очереди отслеживаемых уведомлений."""
    keys = []
    for m in (mids or []):
        try:
            mi = int(m)
            if mi > 0:
                keys.append(str(mi))
        except (TypeError, ValueError):
            continue
    if not keys:
        return
    with _alerts_file_lock():
        alerts, changed = _load_tg_alerts_unlocked()
        for k in keys:
            if k in alerts:
                alerts.pop(k, None)
                changed = True
        if changed:
            _save_tg_alerts_unlocked(alerts)


def get_pending_read_alerts(now_ts=None):
    """Возвращает прочитанные уведомления моложе 48 часов, ожидающие отложенного удаления."""
    now_int = int(time.time() if now_ts is None else now_ts)
    with _alerts_file_lock():
        alerts, changed = _load_tg_alerts_unlocked(now_ts=now_int)
        if changed:
            _save_tg_alerts_unlocked(alerts)
        pending = [
            {
                "mid": rec["mid"],
                "sent_ts": rec["sent_ts"],
                "ack_ts": rec["ack_ts"],
                "delete_ts": rec["delete_ts"],
                "has_btn": rec["has_btn"],
                "base_kb": strip_alert_ack_from_kb(rec.get("base_kb")),
            }
            for rec in alerts.values()
            if rec["state"] == "read"
        ]
    pending.sort(key=lambda item: (item["delete_ts"], item["mid"]))
    return pending


def _tg_post_api(method, payload, tok, use_proxy=True, timeout=15.0, allow_direct=None):
    body = urllib.parse.urlencode(payload).encode() if payload else b""
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Connection": "close"}
    if allow_direct is None:
        allow_direct = not xray_all_get_mode()
    conn = None
    try:
        conn = _open_tg_https_conn(use_proxy=use_proxy, timeout=timeout, allow_direct=allow_direct)
        conn.request("POST", f"/bot{tok}/{method}", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(1048576).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {}
        if resp.status >= 400:
            desc = str(parsed.get("description", "")) if isinstance(parsed, dict) else ""
            err = _redact_sub_secrets(f"HTTP {resp.status}: {desc or raw[:200]}", extra_secrets=(tok,))
            sys.stderr.write(f"[alerts] Метод {method} завершился с ошибкой: {err}\n")
        return parsed if isinstance(parsed, dict) else {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def send_tg_alert(text, k=True, inline_kb=None, silent=False, tok=None, adm=None):
    """Отправляет уведомление администратору из внешнего модуля/cron с кнопкой «✅ Прочитано» и трекером."""
    if not tok or not adm:
        env = load_env_file("/etc/default/tg-bot")
        tok = (tok or os.environ.get("TG_BOT_TOKEN") or env.get("TG_BOT_TOKEN", "")).strip()
        adm = (adm or os.environ.get("TG_ADMIN_ID") or env.get("TG_ADMIN_ID", "")).strip()
    if not tok or not adm:
        return None
    chunks = _split_tg_chunks(html.escape(str(text or ""), quote=True))
    use_proxy = (tg_get_mode() != "wg0" or xray_all_get_mode())
    last_mid = None
    sent_ts = int(time.time())
    try:
        for idx, chunk in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            payload = {"chat_id": adm, "text": _slice_utf16(chunk, 4096)[0], "parse_mode": "HTML"}
            if is_last:
                payload["reply_markup"] = json.dumps({"inline_keyboard": build_alert_inline_kb(inline_kb)})
            if silent:
                payload["disable_notification"] = True
            res = _tg_post_api("sendMessage", payload, tok, use_proxy=use_proxy, timeout=15.0)
            mid = (res.get("result") or {}).get("message_id") if res.get("ok") else None
            if mid:
                register_tg_alert(mid, base_kb=inline_kb if is_last else None, has_btn=is_last, sent_ts=sent_ts)
                last_mid = mid
    except Exception as e:
        err = _redact_sub_secrets(e, extra_secrets=(tok,))
        sys.stderr.write(f"[alerts] Ошибка отправки уведомления: {err}\n")
    return last_mid


def backup(tok=None, adm=None):
    """Собирает tar.gz-бэкап конфигов, скриптов и служб и отправляет администратору в Telegram."""
    if not tok or not adm:
        env = load_env_file("/etc/default/tg-bot")
        tok = (tok or os.environ.get("TG_BOT_TOKEN") or env.get("TG_BOT_TOKEN", "")).strip()
        adm = (adm or os.environ.get("TG_ADMIN_ID") or env.get("TG_ADMIN_ID", "")).strip()
    if not tok or not adm:
        return False
    candidates = [
        "/etc/wireguard",
        "/etc/wireguard/profiles",
        "/etc/wireguard/wg-profile.name",
        "/etc/wireguard/p2p-block.flag",
        "/etc/xray",
        "/usr/local/bin/ai-node.sh",
        "/opt/AdGuardHome/AdGuardHome.yaml",
        "/opt/AdGuardHome/data/leases.json",
        *glob.glob("/opt/*.py"),
        "/etc/tg-bot.env",
        "/etc/default/tg-bot",
        "/etc/default/pi-dash",
        "/etc/default/ai-sub",
        *glob.glob("/etc/NetworkManager/system-connections/*.nmconnection"),
        *glob.glob("/etc/netplan/*.yaml"),
        *glob.glob("/etc/systemd/network/*.network"),
        "/etc/network/interfaces",
        *glob.glob("/etc/network/interfaces.d/*"),
        "/etc/vpnpi/install.env",
        "/etc/vpnpi-installed.env",
        "/etc/devices.json",
        "/etc/bot-links.txt",
        *glob.glob("/etc/bot-*.txt"),
        "/etc/modules-load.d/nf_conntrack.conf",
        "/etc/sysctl.d/98-low-mem.conf",
        "/etc/sysctl.d/98-rpi.conf",
        "/etc/sysctl.d/99-net-tune.conf",
        "/etc/systemd/system.conf.d/10-watchdog.conf",
        "/etc/systemd/journald.conf.d/00-volatile.conf",
        "/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf",
        "/etc/cron.d/vpnpi",
        *glob.glob("/etc/systemd/system/tg-bot*"),
        *glob.glob("/etc/systemd/system/pi-dash*"),
        "/etc/systemd/system/xray-ai.service",
        "/etc/systemd/system/xray-ai.service.d",
        "/etc/systemd/system/AdGuardHome.service",
        "/etc/systemd/system/AdGuardHome.service.d",
        "/etc/systemd/system/tailscaled.service.d",
        "/etc/systemd/system/wg-quick@wg0.service.d",
        "/etc/ssh/sshd_config.d/00-no-password.conf",
        "/etc/ssl/vpnpi",
        "/var/lib/tailscale/tailscaled.state",
    ]
    existing = sorted({p for p in candidates if os.path.exists(p) and not os.path.islink(p)})
    raw_targets = [p for p in existing if os.path.dirname(p) not in existing]
    if not raw_targets:
        return False
    targets = []
    seen_targets = set()
    for p in raw_targets:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p, followlinks=False):
                dirs[:] = [d for d in sorted(dirs) if not os.path.islink(os.path.join(root, d))]
                for fn in sorted(files):
                    fp = os.path.join(root, fn)
                    if os.path.islink(fp):
                        continue
                    if ".tmp-" in fn or fn.startswith((".xray-chk-", "xray-probe-")):
                        continue
                    if fp not in seen_targets:
                        seen_targets.add(fp)
                        targets.append(fp)
        elif p not in seen_targets:
            seen_targets.add(p)
            targets.append(p)
    if not targets:
        return False
    total_src_bytes = 0
    for tp in targets:
        try:
            total_src_bytes += os.path.getsize(tp)
        except OSError:
            pass
    if total_src_bytes > _BACKUP_SRC_MAX_BYTES:
        err_src = f"суммарный размер файлов бэкапа {total_src_bytes} байт превышает лимит"
        sys.stderr.write(f"[backup] {err_src}\n")
        send_tg_alert(f"⚠️ Ошибка создания бэкапа: {err_src}", tok=tok, adm=adm)
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="vpnpi-bak-", dir="/tmp") as tmpdir:
            f = os.path.join(tmpdir, "vpnpi-backup.tar.gz")
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            tar_args = [
                "tar", "-czf", f,
                "--exclude=*.tmp-*",
                "--exclude=.xray-chk-*.json",
                "--exclude=xray-probe-*.json",
                *targets,
            ]
            try:
                cron_res = sp.run(["crontab", "-l"], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=10)
                if cron_res.returncode == 0 and cron_res.stdout.strip():
                    cron_dir = os.path.join(tmpdir, "etc")
                    os.makedirs(cron_dir, exist_ok=True)
                    _write_secret(os.path.join(cron_dir, "vpnpi-root.crontab"), cron_res.stdout.rstrip("\n") + "\n")
                    tar_args.extend(["-C", tmpdir, "etc/vpnpi-root.crontab"])
            except (sp.TimeoutExpired, OSError):
                pass
            res = sp.run(tar_args, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=60)
            os.chmod(f, 0o600)
            if res.returncode != 0:
                err_tar = _redact_sub_secrets(res.stderr.strip() or f"код {res.returncode}", extra_secrets=(tok,))
                sys.stderr.write(f"[backup] tar завершился с кодом {res.returncode}: {err_tar}\n")
                send_tg_alert(f"⚠️ Ошибка создания бэкапа (tar): {err_tar[:200]}", tok=tok, adm=adm)
                return False
            arc_size = os.path.getsize(f)
            if arc_size > _BACKUP_MAX_BYTES:
                err_sz = f"размер архива {arc_size} байт превышает лимит 49 МБ"
                sys.stderr.write(f"[backup] {err_sz}\n")
                send_tg_alert(f"⚠️ Ошибка создания бэкапа: {err_sz}", tok=tok, adm=adm)
                return False
            boundary = f"----WebKitFormBoundary{int(time.time() * 1000)}"
            filename = os.path.basename(f)
            head = (
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{adm}\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{chr(0x1f4be)} Бэкап настроек vpnpi\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\nContent-Type: application/gzip\r\n\r\n"
            ).encode()
            tail = f"\r\n--{boundary}--\r\n".encode()
            mp_size = len(head) + arc_size + len(tail)
            if mp_size > _BACKUP_MAX_BYTES + 4096:
                err_sz = f"размер запроса {mp_size} байт превышает лимит 49 МБ"
                sys.stderr.write(f"[backup] {err_sz}\n")
                send_tg_alert(f"⚠️ Ошибка отправки бэкапа: {err_sz}", tok=tok, adm=adm)
                return False
            path = f"/bot{tok}/sendDocument"
            xall = xray_all_get_mode()
            use_proxy = (tg_get_mode() != "wg0" or xall)
            allow_direct = not xall
            last_err = None
            for attempt in range(2):
                conn = None
                try:
                    cur_proxy = use_proxy if (attempt == 0 or xall) else False
                    try:
                        conn = _open_tg_https_conn(use_proxy=cur_proxy, timeout=30.0, allow_direct=allow_direct)
                    except TypeError:
                        conn = _open_tg_https_conn(use_proxy=cur_proxy, timeout=30.0)
                    conn.putrequest("POST", path)
                    conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
                    conn.putheader("Content-Length", str(mp_size))
                    conn.putheader("Connection", "close")
                    conn.endheaders()
                    conn.send(head)
                    with open(f, "rb") as bf:
                        while True:
                            chunk = bf.read(65536)
                            if not chunk:
                                break
                            conn.send(chunk)
                    conn.send(tail)
                    resp = conn.getresponse()
                    resp_raw = resp.read(65536).decode("utf-8", errors="replace")
                    parsed_resp = None
                    try:
                        parsed_resp = json.loads(resp_raw) if resp_raw else {}
                    except Exception:
                        parsed_resp = None
                    if resp.status == 429 and attempt == 0:
                        ra_val = None
                        if isinstance(parsed_resp, dict):
                            ra_val = (parsed_resp.get("parameters") or {}).get("retry_after")
                        if ra_val is None and hasattr(resp, "getheader"):
                            ra_val = resp.getheader("Retry-After")
                        try:
                            wait_s = max(1, min(15, int(ra_val or 2)))
                        except (TypeError, ValueError):
                            wait_s = 2
                        last_err = RuntimeError(f"HTTP 429: retry_after={wait_s}")
                        time.sleep(wait_s)
                        continue
                    if resp.status >= 400:
                        raise RuntimeError(f"HTTP {resp.status}: {resp_raw[:200]}")
                    if not (isinstance(parsed_resp, dict) and parsed_resp.get("ok") is True):
                        raise RuntimeError(f"Telegram ответил без ok=true: {resp_raw[:200]}")
                    return True
                except Exception as up_err:
                    last_err = up_err
                    if attempt == 0:
                        time.sleep(0.5)
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
            raise last_err
    except Exception as e:
        err = _redact_sub_secrets(e, extra_secrets=(tok,))
        sys.stderr.write(f"[backup] Ошибка отправки бэкапа: {err}\n")
        try:
            send_tg_alert(f"⚠️ Ошибка отправки бэкапа в чат: {err[:200]}", tok=tok, adm=adm)
        except Exception:
            pass
        return False


t_ai = 0.0
_ai_alert_ts = -1800.0


def ai_check(msg):
    """Раз в 15 минут проверяет активность xray-ai и перезапускает службу при падении."""
    global t_ai, _ai_alert_ts
    now = time.monotonic()
    if t_ai and (now - t_ai < 900):
        return
    t_ai = now
    need_alert = False
    with ai_node_file_lock():
        try:
            sp.run(["ipset", "create", "ai_ips", "hash:net", "maxelem", "10000", "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
        except (sp.TimeoutExpired, OSError) as e:
            sys.stderr.write(f"[ai_check] Ошибка ipset create ai_ips: {e}\n")
        if not ai_service_active():
            sys.stderr.write("[ai_check] xray-ai.service не запущена! Перезапуск...\n")
            try:
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except (sp.TimeoutExpired, OSError) as e:
                sys.stderr.write(f"[ai_check] Ошибка перезапуска xray-ai: {e}\n")
            time.sleep(2)
            if not ai_service_active() and (now - _ai_alert_ts >= 1800):
                _ai_alert_ts = now
                need_alert = True
    if need_alert:
        msg(f"{chr(0x26a0)} Авто-сторож: служба xray-ai не запущена!")


def _sync_agh_after_ag_ipset_change_unlocked():
    """Перезапускает AdGuardHome и ждёт поднятия порта 53 при уже взятом agh.lock."""
    try:
        res = sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=20)
    except (sp.TimeoutExpired, OSError) as e:
        err_msg = f"Ошибка перезапуска AdGuardHome: {e}"
        sys.stderr.write(f"[ag_ipset] {err_msg}\n")
        return False, err_msg
    if res.returncode != 0 or not _wait_agh_port_53(timeout=12.0):
        err_msg = (res.stderr or "").strip() or "AdGuardHome не поднял порт 53 после перезапуска"
        sys.stderr.write(f"[ag_ipset] {err_msg}\n")
        return False, err_msg
    return True, ""


def _ipset_has(set_name, ip):
    try:
        res = sp.run(["ipset", "test", set_name, ip], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=5)
        if res.returncode == 0:
            return True
        if res.returncode == 1:
            return False
        return None
    except (sp.TimeoutExpired, OSError):
        return None


def _parse_ag_ipset_line(raw_line):
    """Единый парсер строк ag-ipset.txt -> (список доменов в нижнем регистре, группа) или ([], '')."""
    line = str(raw_line or "").split("#", 1)[0].strip()
    if not line or "/" not in line:
        return [], ""
    left, right = line.rsplit("/", 1)
    grp = right.strip().lower()
    doms = []
    for part in left.split(","):
        d = part.strip().lower().lstrip("*.").rstrip(".")
        if d:
            doms.append(d)
    return doms, grp


def _is_ai_protected_domain(raw_lines, d, bd):
    """Проверяет, закреплён ли домен (или его родительский домен) в /ai_ips (без учёта регистра, # и мультидоменов)."""
    targets = {x.strip().lower().rstrip(".") for x in (d, bd) if x}
    for raw in raw_lines:
        doms, grp = _parse_ag_ipset_line(raw)
        if grp != "ai_ips":
            continue
        for ai_d in doms:
            for tgt in targets:
                if tgt == ai_d or tgt.endswith("." + ai_d):
                    return True
    return False


def _remove_domain_from_ag_lines(raw_lines, bd, groups=("vpn_ips", "ru_ips")):
    """Удаляет домен bd из строк ag-ipset.txt указанных групп (сохраняя соседние домены на мультидоменной строке)."""
    bd_low = bd.strip().lower().rstrip(".")
    out = []
    removed_grp = ""
    for raw in raw_lines:
        doms, grp = _parse_ag_ipset_line(raw)
        if grp not in groups or bd_low not in doms:
            out.append(raw)
            continue
        removed_grp = grp
        kept_doms = [x for x in doms if x != bd_low]
        if kept_doms:
            out.append(f"{','.join(kept_doms)}/{grp}")
    return out, removed_grp


def route_cmd(t, msg):
    """Добавляет или обновляет пользовательское правило маршрутизации домена (впн/мимо)."""
    p = t.split()
    if len(p) < 2:
        msg("❌ Укажи домен: впн site.com | мимо site.com")
        return
    m = p[0].lower()
    if m not in ("впн", "мимо"):
        msg("❌ Неизвестная команда маршрутизации.")
        return
    d = parse_domain(p[1])
    bd = d[4:] if d.startswith("www.") else d
    if not d or not _DOMAIN_RE.match(bd):
        msg("❌ Некорректный домен.")
        return
    af = AG_IPSET_FILE
    grp = "vpn_ips" if m == "впн" else "ru_ips"
    with agh_file_lock():
        old_exists = os.path.exists(af)
        old_raw = ""
        resolved_ips = []
        prev_sets = {}
        with vpn_route_file_lock():
            raw_lines = []
            if old_exists:
                with open(af, encoding="utf-8") as f:
                    old_raw = f.read()
                    raw_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _is_ai_protected_domain(raw_lines, d, bd):
                msg(f"{chr(0x26a0)} {bd} закреплён за ИИ-маршрутизацией (ai_ips). Правило не изменено.")
                return
        # DNS-резолв вынесен за пределы vpn-route.lock
        resolved_ips = [ip for ip in _resolve_ipv4s(d, bd) if _is_routable_public_ipv4(ip)]
        with vpn_route_file_lock():
            old_exists = os.path.exists(af)
            raw_lines = []
            if old_exists:
                with open(af, encoding="utf-8") as f:
                    old_raw = f.read()
                    raw_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _is_ai_protected_domain(raw_lines, d, bd):
                msg(f"{chr(0x26a0)} {bd} закреплён за ИИ-маршрутизацией (ai_ips). Правило не изменено.")
                return
            lines, _ = _remove_domain_from_ag_lines(raw_lines, bd, groups=("vpn_ips", "ru_ips"))
            _atomic_write(af, N.join(lines + [f"{bd}/{grp}"]) + N)
            for ip in resolved_ips:
                prev_sets[ip] = {
                    s_name: _ipset_has(s_name, ip)
                    for s_name in ("ai_ips", "vpn_ips", "ru_ips")
                }
                _apply_ip_route(ip, m, keep_ai=bool(prev_sets[ip]["ai_ips"]))
        ok_sync, err_sync = _sync_agh_after_ag_ipset_change_unlocked()
        if not ok_sync:
            with vpn_route_file_lock():
                if old_exists:
                    _atomic_write(af, old_raw)
                elif os.path.exists(af):
                    os.unlink(af)
                    _fsync_dir(os.path.dirname(af) or ".")
                for ip in resolved_ips:
                    old_m = prev_sets.get(ip) or {}
                    target_set = "vpn_ips" if m == "впн" else "ru_ips"
                    other_set = "ru_ips" if m == "впн" else "vpn_ips"
                    try:
                        if old_m.get(target_set) is False:
                            sp.run(["ipset", "del", target_set, ip], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get(other_set) is True:
                            sp.run(["ipset", "add", other_set, ip, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ai_ips") is True:
                            sp.run(["ipset", "add", "ai_ips", ip, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                    except (sp.TimeoutExpired, OSError) as e:
                        sys.stderr.write(f"[route_cmd] Ошибка отката ipset для {ip}: {e}\n")
            try:
                sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
            except (sp.TimeoutExpired, OSError) as e:
                sys.stderr.write(f"[route_cmd] Ошибка перезапуска AdGuardHome при откате: {e}\n")
            msg(f"❌ Не удалось применить правило {bd}: {err_sync} (выполнен откат)")
            return
    msg(f"{chr(0x2705)} {bd} (+поддомены) -> " + ("ВНУТРЬ VPN" if m == "впн" else "МИМО VPN"))


def xray(t, msg, edit=None):
    """Выполняет рентген-проверку DNS, маршрута и доступности сайта через VPN, ИИ и РФ."""
    parts = t.split()
    d = parse_domain(parts[-1]) if parts else ""
    if not d:
        msg("❌ Некорректный домен или ссылка.")
        return
    mid = msg(f"{chr(0x1f50e)} Проверяю {d}...")
    ip = q_dns(d)

    def _out(text, kb=None):
        (edit(mid, text, inline_kb=kb) if (edit and mid) else msg(text, inline_kb=kb))

    if ip == "0.0.0.0":
        return _out(f"{chr(0x1f6d1)} {d} заблокирован AdGuard!{N}Причина: фильтр рекламы.{N}{chr(0x1f527)} Фикс: нажми «Пауза AdGuard».")
    if not ip:
        return _out(f"{chr(0x274c)} {d}: DNS не найден! Проверь адрес.")
    in_ai = _ipset_has("ai_ips", ip)
    in_vpn = _ipset_has("vpn_ips", ip)
    in_ru = _ipset_has("ru_zone", ip) or _ipset_has("ru_ips", ip)
    xall = xray_all_get_mode()
    via_wg0 = False if xall else ("dev wg0" in _run_out(["ip", "route", "get", ip, "mark", "100"], timeout=5))
    vp = in_vpn or via_wg0 or not in_ru
    if in_ai:
        cur_ai_mode = ai_get_mode()
        mode_lbl = AI_MODES.get(cur_ai_mode, "Xray")
        t0 = time.monotonic()
        rt = f"{chr(0x1f916)} ИИ-прокси (Xray: {mode_lbl})"
        raw_st = _run_out(["curl", "-4", "-sI", "-m", "6", "--proxy", AI_SOCKS, f"https://{d}"], timeout=8)
        st = raw_st.splitlines()[0].strip() if raw_st else ""
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            fx = f"{N}{N}{chr(0x26a0)} Сайт не открылся или режет узел. Попробуйте другой узел в «⚡ Узлы Xray»."
    elif xall and vp:
        rt = f"{chr(0x1f6a8)} Xray-All (слот fast; тест через best)"
        t0 = time.monotonic()
        raw_st = _run_out(["curl", "-4", "-sI", "-m", "6", "--proxy", AI_SOCKS, f"https://{d}"], timeout=8)
        st = raw_st.splitlines()[0].strip() if raw_st else ""
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            fx = f"{N}{N}{chr(0x26a0)} Сайт не отвечает или режет Xray-узел. Проверь слоты fast/best."
    else:
        rt = (chr(0x1f30d) + " Внутри VPN (wg0)") if vp else chr(0x1f1f7) + chr(0x1f1fa) + " Напрямую (РФ)"
        lan_if = _lan_if_name()
        primary_if = "wg0" if vp else lan_if
        alt_if = lan_if if vp else "wg0"
        t0 = time.monotonic()
        st = _curl_head(primary_if, d, ip, timeout=4)
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            al = _curl_head(alt_if, d, ip, timeout=4)
            if al and " 403" not in al and " 451" not in al:
                m = "мимо" if vp else "впн"
                fx = f"{N}{N}{chr(0x1f6e0)} Причина: " + ("сайт режет VPN!" if vp else "блок провайдера!") + f"{N}{chr(0x1f4a1)} Нажми кнопку ниже для переключения -> {m.upper()} VPN ({al})."
            elif not wg_ok():
                fx = f"{N}{N}{chr(0x26a0)} Причина: сбой VPN (wg0 не отвечает).{N}{chr(0x1f527)} Нажми «Рестарт VPN»."
            else:
                fx = f"{N}{N}{chr(0x26a0)} Причина: сайт не отвечает ни из VPN, ни из РФ.{N}{chr(0x1f527)} Фикс: впн {d} | мимо {d}"
    btns = []
    if not in_ai:
        route_row = []
        for label, cb in (("🌐 Внутрь VPN", f"route:впн:{d}"), ("🇷🇺 Мимо VPN", f"route:мимо:{d}")):
            if len(cb.encode("utf-8")) <= 64:
                route_row.append({"text": label, "callback_data": cb})
        if route_row:
            btns.append(route_row)
    retry_cb = f"xray:{d}"
    last_row = []
    if len(retry_cb.encode("utf-8")) <= 64:
        last_row.append({"text": "🔄 Повторить тест", "callback_data": retry_cb})
    if in_ai:
        last_row.append({"text": "⚡ Узлы Xray", "callback_data": "ai:node:status"})
    if last_row:
        btns.append(last_row)
    ok_hint = (
        f"{N}{N}{chr(0x2705)} ИИ-домен работает через Xray."
        if in_ai else
        f"{N}{N}{chr(0x2705)} Сайт работает! Не грузит в браузере -> нажми «Сброс DNS».{N}{chr(0x1f4a1)} впн {d} | мимо {d}"
    )
    _out(
        f"{chr(0x1f50e)} РЕНТГЕН: {d}{N}{N}DNS: {ip}{N}Путь: {rt}{N}Ответ: {st or 'Нет ответа'} ({ms} мс)" +
        (fx or ok_hint),
        btns or None
    )


def get_rules():
    """Возвращает список пользовательских правил (домен, впн/мимо) из ag-ipset.txt."""
    af = AG_IPSET_FILE
    res = []
    try:
        with open(af, encoding="utf-8", errors="replace") as f:
            raw_lines = f.read().splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[get_rules] Ошибка чтения {af}: {e}\n")
        return []
    for l in raw_lines:
        doms, grp = _parse_ag_ipset_line(l)
        if grp in ("vpn_ips", "ru_ips"):
            mode = "впн" if grp == "vpn_ips" else "мимо"
            for bd in doms:
                res.append((bd, mode))
    return res


def del_rule(d):
    """Удаляет пользовательское правило домена (без ai_ips) и синхронизирует ipset/AdGuard."""
    d_clean = parse_domain(d)
    if not d_clean:
        return False
    bd = d_clean[4:] if d_clean.startswith("www.") else d_clean
    if not _DOMAIN_RE.match(bd):
        return False
    af = AG_IPSET_FILE
    with agh_file_lock():
        old_raw = ""
        resolved_ips = []
        prev_sets = {}
        with vpn_route_file_lock():
            if not os.path.exists(af):
                return False
            with open(af, encoding="utf-8") as f:
                old_raw = f.read()
                orig_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _is_ai_protected_domain(orig_lines, d_clean, bd):
                return False
            _, removed_grp = _remove_domain_from_ag_lines(orig_lines, bd, groups=("vpn_ips", "ru_ips"))
            if not removed_grp:
                return False
        # DNS-резолв вынесен за пределы vpn-route.lock
        resolved_ips = [ip for ip in _resolve_ipv4s(d_clean, bd) if _is_routable_public_ipv4(ip)]
        with vpn_route_file_lock():
            if not os.path.exists(af):
                return False
            with open(af, encoding="utf-8") as f:
                old_raw = f.read()
                orig_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _is_ai_protected_domain(orig_lines, d_clean, bd):
                return False
            lines, removed_grp = _remove_domain_from_ag_lines(orig_lines, bd, groups=("vpn_ips", "ru_ips"))
            if not removed_grp:
                return False
            _atomic_write(af, N.join(lines) + (N if lines else ""))
            for ip in resolved_ips:
                prev_sets[ip] = {
                    s_name: _ipset_has(s_name, ip)
                    for s_name in ("ai_ips", "vpn_ips", "ru_ips")
                }
                _apply_ip_route(ip, "del", keep_ai=bool(prev_sets[ip]["ai_ips"]))
        ok_sync, _ = _sync_agh_after_ag_ipset_change_unlocked()
        if not ok_sync:
            with vpn_route_file_lock():
                _atomic_write(af, old_raw)
                for ip in resolved_ips:
                    if not _is_routable_public_ipv4(ip):
                        continue
                    old_m = prev_sets.get(ip) or {}
                    try:
                        if old_m.get("vpn_ips") is True:
                            sp.run(["ipset", "add", "vpn_ips", ip, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        elif old_m.get("vpn_ips") is False:
                            sp.run(["ipset", "del", "vpn_ips", ip], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ru_ips") is True:
                            sp.run(["ipset", "add", "ru_ips", ip, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        elif old_m.get("ru_ips") is False:
                            sp.run(["ipset", "del", "ru_ips", ip], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ai_ips") is True:
                            sp.run(["ipset", "add", "ai_ips", ip, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                    except (sp.TimeoutExpired, OSError) as e:
                        sys.stderr.write(f"[del_rule] Ошибка отката ipset для {ip}: {e}\n")
            try:
                sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
            except (sp.TimeoutExpired, OSError) as e:
                sys.stderr.write(f"[del_rule] Ошибка перезапуска AdGuardHome при откате: {e}\n")
            return False
    return True


def _get_ai_domains():
    domains = []
    seen = set()
    try:
        with open(AG_IPSET_FILE, encoding="utf-8", errors="replace") as f:
            for raw in f:
                doms, grp = _parse_ag_ipset_line(raw)
                if grp != "ai_ips":
                    continue
                for cand in doms:
                    d = parse_domain(cand)
                    if d and d not in seen:
                        seen.add(d)
                        domains.append(d)
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[ai_domains] Ошибка чтения {AG_IPSET_FILE}: {e}\n")
    return domains


def _wait_agh_port_53(timeout=12.0):
    deadline = time.monotonic() + float(timeout)
    while time.monotonic() < deadline:
        if sp.run(["systemctl", "is-active", "--quiet", "AdGuardHome"], timeout=5).returncode != 0:
            return False
        try:
            with socket.create_connection(("127.0.0.1", 53), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def _lan_default_route():
    """Возвращает (lan_if, gw_ip): сперва /etc/vpnpi/install.env, затем ip route, fallback eth0/192.168.0.1."""
    env = load_install_env()
    env_if = str(env.get("LAN_IF") or "").strip()
    if not _IFACE_NAME_RE.match(env_if):
        env_if = ""
    env_gw = str(env.get("GW_IP") or "").strip()
    if not is_ipv4(env_gw):
        env_gw = ""
    if env_if and env_gw:
        return env_if, env_gw

    route_cmd = ["ip", "-4", "route", "show", "default"]
    if env_if:
        route_cmd.extend(["dev", env_if])
    out = _run_out(route_cmd, timeout=3)
    lan_if = env_if
    gw_ip = env_gw
    for line in out.splitlines():
        parts = line.split()
        cur_if = env_if
        cur_gw = env_gw
        if not cur_if and "dev" in parts:
            idx = parts.index("dev")
            if idx + 1 < len(parts):
                cand_if = parts[idx + 1]
                if not cand_if.startswith(("wg", "tailscale", "tun", "lo")):
                    cur_if = cand_if
        if not cur_gw and "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts) and is_ipv4(parts[idx + 1]):
                cur_gw = parts[idx + 1]
        if cur_if and cur_gw:
            return cur_if, cur_gw
        if not lan_if and cur_if:
            lan_if = cur_if
        if not gw_ip and cur_gw:
            gw_ip = cur_gw
    return (lan_if or "eth0"), (gw_ip or "192.168.0.1")


def get_lan_network():
    """Возвращает IPv4Network локальной сети: LAN_CIDR -> ip addr show dev <lan_if> -> 192.168.0.0/24."""
    env = load_install_env()
    env_cidr = str(env.get("LAN_CIDR") or "").strip()
    if env_cidr:
        try:
            return ipaddress.IPv4Network(env_cidr, strict=False)
        except ValueError:
            pass
    lan_if, gw_ip = _lan_default_route()
    out = _run_out(["ip", "-4", "-o", "addr", "show", "dev", lan_if], timeout=2)
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            idx = parts.index("inet")
            if idx + 1 < len(parts):
                try:
                    return ipaddress.IPv4Interface(parts[idx + 1]).network
                except ValueError:
                    pass
    if gw_ip and is_ipv4(gw_ip):
        try:
            return ipaddress.IPv4Network(f"{gw_ip}/24", strict=False)
        except ValueError:
            pass
    return ipaddress.IPv4Network("192.168.0.0/24", strict=False)


def _lan_if_name():
    """Возвращает имя LAN-интерфейса маршрута по умолчанию."""
    return _lan_default_route()[0]


def _lan_gateway_ip(lan_if=None):
    """Возвращает IPv4-шлюз по умолчанию для LAN-интерфейса (по умолчанию 192.168.0.1)."""
    env_gw = str(load_install_env().get("GW_IP") or "").strip()
    if env_gw and is_ipv4(env_gw):
        return env_gw
    def_if, def_gw = _lan_default_route()
    if not lan_if or lan_if == def_if:
        return def_gw
    out = _run_out(["ip", "-4", "route", "show", "default", "dev", lan_if], timeout=3)
    for line in out.splitlines():
        parts = line.split()
        if "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts) and is_ipv4(parts[idx + 1]):
                return parts[idx + 1]
    return "192.168.0.1"


def _sync_ai_nat_redirect(enable):
    lan_if = _lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = [
            "PREROUTING", "-i", iface, "-p", "tcp",
            "-m", "mark", "!", "--mark", "255/0xff",
            "-m", "set", "--match-set", "ai_ips", "dst",
            "-j", "REDIRECT", "--to-ports", "12345",
        ]
        if enable:
            chk = sp.run(["iptables", "-w", "5", "-t", "nat", "-C", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
            if chk.returncode != 0:
                res = sp.run(["iptables", "-w", "5", "-t", "nat", "-A", *rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                if res.returncode != 0:
                    return False, res.stderr.strip() or f"Ошибка iptables nat ({iface})"
        else:
            while sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode == 0:
                pass
    return True, ""


def _mangle_ai_fallback_insert_pos():
    """Возвращает 1-based позицию в mangle PREROUTING после mark 255/BYPASS_MAC и до правил MARK."""
    out = _run_out(["iptables", "-w", "5", "-t", "mangle", "-S", "PREROUTING"], timeout=4)
    rules = [l.strip() for l in out.splitlines() if l.strip().startswith("-A PREROUTING ")]
    after_guard = 1
    first_mark = None
    for idx, line in enumerate(rules, 1):
        if "--mark 0xff/0xff" in line or "--mark 255/0xff" in line or "-j BYPASS_MAC" in line:
            after_guard = idx + 1
        elif first_mark is None and ("-j MARK" in line or "--set-mark" in line or "--set-xmark" in line):
            first_mark = idx
    if first_mark is not None and after_guard > first_mark:
        return first_mark
    if first_mark is None and after_guard > len(rules):
        return None
    return after_guard


def _sync_ai_mangle_direct(enable):
    """Управляет обходом wg0 для ai_ips в mangle PREROUTING (трафик ai_ips идёт в Xray)."""
    chk_chain = sp.run(["iptables", "-w", "5", "-t", "mangle", "-L", "AI_DIRECT", "-n"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
    if chk_chain.returncode == 0:
        sp.run(["iptables", "-w", "5", "-t", "mangle", "-F", "AI_DIRECT"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
        if enable:
            res = sp.run(
                ["iptables", "-w", "5", "-t", "mangle", "-A", "AI_DIRECT", "-p", "tcp", "-m", "set", "--match-set", "ai_ips", "dst", "-j", "ACCEPT"],
                stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10
            )
            if res.returncode != 0:
                return False, res.stderr.strip() or "Ошибка iptables mangle (AI_DIRECT)"
        return True, ""

    lan_if = _lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = ["PREROUTING", "-i", iface, "-p", "tcp", "-m", "set", "--match-set", "ai_ips", "dst", "-j", "ACCEPT"]
        while sp.run(["iptables", "-w", "5", "-t", "mangle", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode == 0:
            pass
        if enable:
            pos = _mangle_ai_fallback_insert_pos()
            cmd = ["iptables", "-w", "5", "-t", "mangle"] + (["-I", "PREROUTING", str(pos)] if pos else ["-A", "PREROUTING"]) + rule[1:]
            res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
            if res.returncode != 0:
                return False, res.stderr.strip() or f"Ошибка iptables mangle ({iface})"
    return True, ""


def _ensure_tg_ipset():
    """Создаёт и наполняет ipset tg_ips (9 официальных подсетей Telegram)."""
    sp.run(["ipset", "create", "tg_ips", "hash:net", "maxelem", "1024", "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
    for cidr in TG_CIDRS:
        sp.run(["ipset", "add", "tg_ips", cidr, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)


def _sync_tg_mangle_direct(enable):
    """Управляет обходом wg0 для tg_ips в mangle PREROUTING (только TCP; UDP-звонки идут в wg0)."""
    chk_chain = sp.run(["iptables", "-w", "5", "-t", "mangle", "-L", "TG_DIRECT", "-n"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
    if chk_chain.returncode == 0:
        sp.run(["iptables", "-w", "5", "-t", "mangle", "-F", "TG_DIRECT"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
        if enable:
            res = sp.run(
                ["iptables", "-w", "5", "-t", "mangle", "-A", "TG_DIRECT", "-p", "tcp", "-m", "set", "--match-set", "tg_ips", "dst", "-j", "ACCEPT"],
                stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10,
            )
            if res.returncode != 0:
                return False, res.stderr.strip() or "Ошибка iptables mangle (TG_DIRECT)"
        return True, ""

    lan_if = _lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = ["PREROUTING", "-i", iface, "-p", "tcp", "-m", "set", "--match-set", "tg_ips", "dst", "-j", "ACCEPT"]
        while sp.run(["iptables", "-w", "5", "-t", "mangle", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode == 0:
            pass
        if enable:
            pos = _mangle_ai_fallback_insert_pos()
            cmd = ["iptables", "-w", "5", "-t", "mangle"] + (["-I", "PREROUTING", str(pos)] if pos else ["-A", "PREROUTING"]) + rule[1:]
            res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
            if res.returncode != 0:
                return False, res.stderr.strip() or f"Ошибка iptables mangle ({iface})"
    return True, ""


def _sync_tg_nat_redirect(enable):
    """Управляет перенаправлением TCP Telegram клиентов (tg_ips) в порт 12345 (redir-in)."""
    lan_if = _lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = [
            "PREROUTING", "-i", iface, "-p", "tcp",
            "-m", "mark", "!", "--mark", "255/0xff",
            "-m", "set", "--match-set", "tg_ips", "dst",
            "-j", "REDIRECT", "--to-ports", "12345",
        ]
        if enable:
            chk = sp.run(["iptables", "-w", "5", "-t", "nat", "-C", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
            if chk.returncode != 0:
                res = sp.run(["iptables", "-w", "5", "-t", "nat", "-A", *rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                if res.returncode != 0:
                    return False, res.stderr.strip() or f"Ошибка iptables nat tg_ips ({iface})"
        else:
            while sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode == 0:
                pass
    return True, ""


def tg_get_mode():
    """Возвращает текущий маршрут Telegram: 'wg0' (при наличии флага tg-via-wg) или 'xray'."""
    return "wg0" if os.path.exists(TG_WG_FLAG) else "xray"


def tg_set_mode(mode):
    """Переключает маршрут Telegram между 'xray' (bal-tg) и 'wg0' (напрямую) без сброса режима ИИ и YouTube."""
    if mode not in ("xray", "wg0"):
        return False, f"Неизвестный режим Telegram: {mode}"
    with vpn_route_file_lock():
        if mode == "wg0" and xray_all_get_mode():
            return False, "Нельзя переключить Telegram на wg0 при активном режиме «Всё через Xray» — сначала верни штатный режим."
        prev_wg = os.path.exists(TG_WG_FLAG)
        if mode == "wg0":
            try:
                _atomic_write(TG_WG_FLAG, "1" + N, mode=0o644, root_own=True)
                ok_nat, err_nat = _sync_tg_nat_redirect(False)
            except (sp.TimeoutExpired, OSError) as e:
                ok_nat, err_nat = False, str(e)
            if not ok_nat:
                if not prev_wg:
                    try:
                        os.unlink(TG_WG_FLAG)
                        _fsync_dir(os.path.dirname(TG_WG_FLAG) or ".")
                    except OSError:
                        pass
                    try:
                        _sync_tg_nat_redirect(True)
                    except (sp.TimeoutExpired, OSError):
                        pass
                return False, err_nat
            try:
                ok_mng, err_mng = _sync_tg_mangle_direct(False)
            except (sp.TimeoutExpired, OSError) as e:
                ok_mng, err_mng = False, str(e)
            if not ok_mng:
                if not prev_wg:
                    try:
                        os.unlink(TG_WG_FLAG)
                        _fsync_dir(os.path.dirname(TG_WG_FLAG) or ".")
                    except OSError:
                        pass
                    try:
                        _sync_tg_mangle_direct(True)
                        _sync_tg_nat_redirect(True)
                    except (sp.TimeoutExpired, OSError):
                        pass
                return False, err_mng
            return True, "Telegram переключён напрямую на wg0"

        try:
            _ensure_tg_ipset()
        except (sp.TimeoutExpired, OSError) as e:
            return False, str(e)
        if prev_wg:
            try:
                os.unlink(TG_WG_FLAG)
                _fsync_dir(os.path.dirname(TG_WG_FLAG) or ".")
            except OSError as e:
                return False, str(e)
        try:
            ok_mng, err_mng = _sync_tg_mangle_direct(True)
        except (sp.TimeoutExpired, OSError) as e:
            ok_mng, err_mng = False, str(e)
        if not ok_mng:
            if prev_wg:
                try:
                    _atomic_write(TG_WG_FLAG, "1" + N, mode=0o644, root_own=True)
                    _sync_tg_mangle_direct(False)
                except (sp.TimeoutExpired, OSError):
                    pass
            return False, err_mng
        try:
            ok_nat, err_nat = _sync_tg_nat_redirect(True)
        except (sp.TimeoutExpired, OSError) as e:
            ok_nat, err_nat = False, str(e)
        if not ok_nat:
            if prev_wg:
                try:
                    _atomic_write(TG_WG_FLAG, "1" + N, mode=0o644, root_own=True)
                    _sync_tg_nat_redirect(False)
                    _sync_tg_mangle_direct(False)
                except (sp.TimeoutExpired, OSError):
                    pass
            return False, err_nat
        return True, "Telegram переключён на выделенный канал Xray (bal-tg)"


def _no_ci_dups_hook(pairs):
    """object_pairs_hook для json.loads: отклоняет регистронезависимые дубли ключей на любом уровне."""
    seen = set()
    out = {}
    for k, v in pairs:
        kl = str(k).lower()
        if kl in seen:
            raise ValueError(f"Duplicate JSON key (case-insensitive): {k}")
        seen.add(kl)
        out[k] = v
    return out


def _has_ci_dup_keys(obj, _depth=0):
    """Проверяет dict/list на регистронезависимые дубли ключей (с лимитом глубины)."""
    if _depth > _MAX_STREAM_DEPTH:
        raise ValueError("Превышена глубина вложенности streamSettings")
    if isinstance(obj, dict):
        seen = set()
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in seen:
                return True
            seen.add(kl)
            if _has_ci_dup_keys(v, _depth + 1):
                return True
    elif isinstance(obj, list):
        for x in obj:
            if _has_ci_dup_keys(x, _depth + 1):
                return True
    return False


def _strip_dangerous_stream_keys(obj, _depth=0):
    """Рекурсивно удаляет allowInsecure/sockopt/dsSettings/proxySettings/sendThrough (глубина <= 16)."""
    if _depth > _MAX_STREAM_DEPTH:
        raise ValueError("Превышена глубина вложенности streamSettings")
    if _depth == 0 and _has_ci_dup_keys(obj, 0):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в streamSettings")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _STRIP_STREAM_KEYS:
                continue
            out[k] = _strip_dangerous_stream_keys(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [_strip_dangerous_stream_keys(x, _depth + 1) for x in obj]
    return obj


_sub_dns_tls = threading.local()


@contextlib.contextmanager
def _sub_dns_budget(budget_sec=8.0):
    """Кэширует DNS-резолв downloadSettings в рамках одного вызова _fetch_sub_nodes() с бюджетом времени."""
    prev_cache = getattr(_sub_dns_tls, "cache", None)
    prev_deadline = getattr(_sub_dns_tls, "deadline", None)
    _sub_dns_tls.cache = {}
    _sub_dns_tls.deadline = time.monotonic() + max(0.5, float(budget_sec))
    try:
        yield
    finally:
        _sub_dns_tls.cache = prev_cache
        _sub_dns_tls.deadline = prev_deadline


def _sanitize_download_settings(ds, depth=0):
    """Санитизирует xhttpSettings.extra.downloadSettings (depth<=1, security tls/reality, network allowlist, mark=255)."""
    if depth > 1 or not isinstance(ds, dict):
        return None
    try:
        if _has_ci_dup_keys(ds):
            return None
    except ValueError:
        return None
    addr = None
    port = None
    sec = ""
    net = "tcp"
    for k, v in ds.items():
        kl = str(k).lower()
        if kl == "address":
            addr = str(v or "").strip()
        elif kl == "port":
            port = v
        elif kl == "security":
            sec = str(v or "").strip().lower()
        elif kl == "network":
            net = str(v or "").strip().lower() or "tcp"
    if addr is None or _is_disallowed_vless_host(addr):
        return None
    addr_clean = addr.strip().strip("[]").rstrip(".")
    if not is_ipv4(addr_clean) and ":" not in addr_clean:
        dns_cache = getattr(_sub_dns_tls, "cache", None)
        dns_deadline = getattr(_sub_dns_tls, "deadline", None)
        if dns_cache is not None and addr_clean in dns_cache:
            if not dns_cache[addr_clean]:
                return None
        else:
            if dns_deadline is not None and time.monotonic() >= dns_deadline:
                return None
            try:
                infos = socket.getaddrinfo(addr_clean, None, socket.AF_INET, socket.SOCK_STREAM)
            except OSError:
                if dns_cache is not None:
                    dns_cache[addr_clean] = False
                return None
            if not infos:
                if dns_cache is not None:
                    dns_cache[addr_clean] = False
                return None
            for info in infos:
                ip_s = info[4][0] if info[4] else ""
                if not ip_s or _is_disallowed_vless_ip(ip_s):
                    if dns_cache is not None:
                        dns_cache[addr_clean] = False
                    return None
            if dns_cache is not None:
                dns_cache[addr_clean] = True
    if port is not None:
        if isinstance(port, bool):
            return None
        try:
            p_int = int(port)
        except (TypeError, ValueError):
            return None
        if not (1 <= p_int <= 65535):
            return None
    if sec not in ("tls", "reality"):
        return None
    if net not in _ALLOWED_XRAY_NETWORKS:
        return None
    clean = {}
    try:
        for k, v in ds.items():
            kl = str(k).lower()
            if kl in _STRIP_STREAM_KEYS:
                continue
            if kl == "extra" and isinstance(v, dict):
                extra_clean = {}
                for ek, ev in v.items():
                    if str(ek).lower() == "downloadsettings":
                        if depth < 1:
                            nested = _sanitize_download_settings(ev, depth=depth + 1)
                            if nested is not None:
                                extra_clean["downloadSettings"] = nested
                        continue
                    extra_clean[ek] = _strip_dangerous_stream_keys(ev, 1)
                clean[k] = extra_clean
            elif kl in ("xhttpsettings", "splithttpsettings") and isinstance(v, dict):
                clean[k] = _sanitize_xhttp_settings(v, _ds_depth=depth + 1)
            else:
                clean[k] = _strip_dangerous_stream_keys(v, 1)
    except (ValueError, RecursionError):
        return None
    clean["sockopt"] = {"mark": 255}
    return clean


def _sanitize_xhttp_settings(xhttp, _ds_depth=0):
    """Копирует xhttpSettings с рекурсивной санитизацией extra.downloadSettings (sockopt.mark=255, без allowInsecure)."""
    if not isinstance(xhttp, dict):
        return xhttp
    if _has_ci_dup_keys(xhttp):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в xhttpSettings")
    out = {}
    for k, v in xhttp.items():
        kl = str(k).lower()
        if kl == "extra" and isinstance(v, dict):
            extra_clean = {}
            for ek, ev in v.items():
                if str(ek).lower() == "downloadsettings":
                    san_ds = _sanitize_download_settings(ev, depth=_ds_depth)
                    if san_ds is not None:
                        extra_clean["downloadSettings"] = san_ds
                    continue
                extra_clean[ek] = _strip_dangerous_stream_keys(ev, 1)
            out[k] = extra_clean
        elif kl in _STRIP_STREAM_KEYS:
            continue
        else:
            out[k] = _strip_dangerous_stream_keys(v, 1)
    return out


def _sanitize_stream_settings(ob):
    """Извлекает и очищает streamSettings: отклоняет дубли ключей, проверяет whitelist network, ставит sockopt.mark=255."""
    if isinstance(ob, dict) and _has_ci_dup_keys(ob):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в outbound")
    merged_ss = {}
    if isinstance(ob, dict):
        for k, v in ob.items():
            if str(k).lower() == "streamsettings" and isinstance(v, dict):
                merged_ss.update(copy.deepcopy(v))
    if _has_ci_dup_keys(merged_ss):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в streamSettings")
    ss = {}
    tls_key = None
    tls_cfg = {}
    net_val = "tcp"
    for k, v in merged_ss.items():
        kl = str(k).lower()
        if kl in _STRIP_STREAM_KEYS:
            continue
        if kl == "network":
            net_val = str(v or "").strip().lower() or "tcp"
            if net_val not in _ALLOWED_XRAY_NETWORKS:
                raise ValueError(f"Недопустимый транспорт Xray: {net_val}")
            ss["network"] = net_val
            continue
        if kl == "tlssettings" and isinstance(v, dict):
            tls_key = "tlsSettings"
            tls_cfg.update({tk: _strip_dangerous_stream_keys(tv, 1) for tk, tv in v.items() if str(tk).lower() not in _STRIP_STREAM_KEYS})
            continue
        if kl in ("xhttpsettings", "splithttpsettings") and isinstance(v, dict):
            ss[k] = _sanitize_xhttp_settings(v)
            continue
        ss[k] = _strip_dangerous_stream_keys(v, 1)
    if net_val not in _ALLOWED_XRAY_NETWORKS:
        raise ValueError(f"Недопустимый транспорт Xray: {net_val}")
    if tls_key is not None:
        ss[tls_key] = tls_cfg
    ss["sockopt"] = {"mark": 255}
    return ss


def _migrate_vless_outbound_vnext_to_flat(ob):
    """Переводит один VLESS outbound из legacy settings.vnext в плоский settings (Xray-core v26.12.22).

    При конфликте приоритет имеют плоские поля верхнего уровня settings (как в _read_vless_settings).
    """
    if not isinstance(ob, dict):
        return False
    if str(ob.get("protocol") or "").strip().lower() != "vless":
        return False
    settings = ob.get("settings")
    if not isinstance(settings, dict) or "vnext" not in settings:
        return False
    vnext = settings.get("vnext")
    if not isinstance(vnext, list):
        return False
    new_s = {}
    for k, v in settings.items():
        if k == "vnext" or v is None:
            continue
        if k == "level" and isinstance(v, bool):
            continue
        if k == "flow" and (not isinstance(v, str) or not v):
            continue
        new_s[k] = v
    if vnext and isinstance(vnext[0], dict):
        vn0 = vnext[0]
        if "address" not in new_s and "address" in vn0 and vn0.get("address") is not None:
            new_s["address"] = vn0["address"]
        if "port" not in new_s and "port" in vn0 and vn0.get("port") is not None:
            new_s["port"] = vn0["port"]
        users = vn0.get("users")
        if isinstance(users, list) and users and isinstance(users[0], dict):
            u0 = users[0]
            if "id" not in new_s and "id" in u0 and u0.get("id") is not None:
                new_s["id"] = u0["id"]
            if new_s.get("encryption") in (None, ""):
                enc = u0.get("encryption")
                new_s["encryption"] = str(enc) if enc not in (None, "") else "none"
            if "flow" not in new_s:
                flow = u0.get("flow")
                if isinstance(flow, str) and flow:
                    new_s["flow"] = flow
            if "level" not in new_s and "level" in u0 and u0["level"] is not None and not isinstance(u0["level"], bool):
                new_s["level"] = u0["level"]
        elif new_s.get("encryption") in (None, ""):
            new_s["encryption"] = "none"
        ob["settings"] = new_s
        return True
    if not vnext:
        ob["settings"] = new_s
        return True
    return False


def migrate_xray_vnext_to_flat(cfg):
    """Идемпотентно мигрирует все VLESS outbound'ы в cfg из settings.vnext в плоский settings; возвращает True при изменениях."""
    if not isinstance(cfg, dict):
        return False
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    changed = False
    for ob in outbounds:
        if _migrate_vless_outbound_vnext_to_flat(ob):
            changed = True
    return changed


def _read_vless_settings(ob):
    """Читает поля VLESS outbound (приоритет плоских полей settings, fallback на legacy settings.vnext[0])."""
    if not isinstance(ob, dict):
        return {}
    settings = ob.get("settings")
    if not isinstance(settings, dict):
        return {}
    vn0 = {}
    u0 = {}
    vnext = settings.get("vnext")
    if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
        vn0 = vnext[0]
        users = vn0.get("users")
        if isinstance(users, list) and users and isinstance(users[0], dict):
            u0 = users[0]
    out = {
        "address": settings.get("address") if settings.get("address") is not None else vn0.get("address"),
        "port": settings.get("port") if settings.get("port") is not None else vn0.get("port"),
        "id": settings.get("id") if settings.get("id") is not None else u0.get("id"),
        "encryption": settings.get("encryption") if settings.get("encryption") not in (None, "") else u0.get("encryption"),
        "flow": settings.get("flow") if settings.get("flow") not in (None, "") else u0.get("flow"),
    }
    if "level" in settings and settings["level"] is not None and not isinstance(settings["level"], bool):
        out["level"] = settings["level"]
    elif "level" in u0 and u0["level"] is not None and not isinstance(u0["level"], bool):
        out["level"] = u0["level"]
    return out


def _sanitize_outbound(ob, tag=None):
    """Возвращает копию outbound Xray с плоским VLESS settings, sockopt.mark=255 и без allowInsecure/dsSettings/proxySettings/sendThrough."""
    raw = copy.deepcopy(ob)
    clean = {k: v for k, v in raw.items() if str(k).lower() not in ("streamsettings", "proxysettings", "sendthrough", "dssettings")}
    if tag:
        clean["tag"] = tag
    _migrate_vless_outbound_vnext_to_flat(clean)
    clean["streamSettings"] = _sanitize_stream_settings(raw)
    return clean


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


def _detect_xray_cfg_mode(cfg):
    """Определяет активный режим маршрутизации внутри уже загруженного dict конфига Xray."""
    socks_target = ""
    for rule in (cfg.get("routing") or {}).get("rules", []):
        if not isinstance(rule, dict):
            continue
        if rule.get("outboundTag") == "block" or rule.get("domain") or rule.get("ip"):
            continue
        inb = rule.get("inboundTag", [])
        if "redir-in" in inb and "socks-in" in inb:
            if rule.get("outboundTag"):
                return str(rule["outboundTag"])
        elif inb == ["socks-in"] and rule.get("outboundTag"):
            socks_target = str(rule["outboundTag"])
    if socks_target:
        return socks_target
    return "unknown"


def xray_all_get_mode():
    """Возвращает True, если активен аварийный режим «Всё через Xray»."""
    return os.path.exists(XRAY_ALL_FLAG)


def xray_all_is_auto():
    """Возвращает True, если режим «Всё через Xray» включён автоматически сторожем wg0."""
    return os.path.exists(XRAY_ALL_FLAG) and os.path.exists(XRAY_ALL_AUTO_FLAG)


def _is_managed_xray_rule(r, yt_domains):
    if not isinstance(r, dict):
        return False
    inb = r.get("inboundTag") or []
    inb_set = set(inb)
    ob = r.get("outboundTag")
    if ob == "block" and {"socks-in", "tg-http-in"} <= inb_set and inb_set <= {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"}:
        if r.get("ip"):
            return True
        if set(r.get("domain") or []) == set(_LOCAL_DOMAIN_BLOCK_LIST):
            return True
    if ob == "block" and inb == ["redir-in"] and r.get("ip") and not r.get("domain"):
        ssrf_ips = set(_XRAY_PROXY_SSRF_BLOCK_RULE["ip"])
        if set(r.get("ip") or []).issubset(ssrf_ips):
            return True
    if ob == "wg-direct" or r.get("balancerTag") == "bal-tg" or inb == ["tg-http-in"]:
        return True
    if inb == ["socks-fast-in"] and not r.get("domain") and not r.get("ip") and ob in ("best", FAST_NODE_TAG, "wg-direct"):
        return True
    if inb == ["redir-in"] and set(r.get("domain") or []) == yt_domains:
        return True
    if not r.get("domain") and not r.get("ip") and ob in ("best", FAST_NODE_TAG):
        if inb in (["socks-in"], ["redir-in"], ["redir-in", "socks-in"]):
            return True
    if inb == ["redir-in"] and ob == "best" and r.get("domain") and not r.get("ip"):
        return True
    return False


def _ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=None, xray_all=None):
    """Гарантирует наличие wg-direct, tg-http-in, socks-fast-in, bal-tg, observatory, плоского VLESS settings и правил YouTube/AI/Telegram."""
    before = json.dumps(cfg, sort_keys=True, ensure_ascii=False)
    migrate_xray_vnext_to_flat(cfg)
    is_xray_all = xray_all_get_mode() if xray_all is None else bool(xray_all)

    inbounds = list(cfg.get("inbounds") or [])
    new_inbounds = []
    has_tg_http = False
    has_fast_socks = False
    for inb in inbounds:
        if not isinstance(inb, dict):
            new_inbounds.append(inb)
            continue
        if inb.get("tag") == "redir-in":
            snf = dict(inb.get("sniffing") or {})
            snf["enabled"] = True
            snf.setdefault("destOverride", ["http", "tls", "quic"])
            snf["routeOnly"] = True
            inb["sniffing"] = snf
            new_inbounds.append(inb)
        elif inb.get("tag") == "tg-http-in":
            if not has_tg_http:
                new_inbounds.append(dict(_XRAY_TG_HTTP_INBOUND))
                has_tg_http = True
        elif inb.get("tag") == "socks-fast-in":
            if not has_fast_socks:
                new_inbounds.append(copy.deepcopy(_XRAY_FAST_SOCKS_INBOUND))
                has_fast_socks = True
        else:
            new_inbounds.append(inb)
    if not has_tg_http:
        new_inbounds.append(dict(_XRAY_TG_HTTP_INBOUND))
    if not has_fast_socks:
        new_inbounds.append(copy.deepcopy(_XRAY_FAST_SOCKS_INBOUND))
    cfg["inbounds"] = new_inbounds

    outbounds = list(cfg.get("outbounds") or [])
    wg_direct = copy.deepcopy(_XRAY_WG_DIRECT_OUTBOUND)
    new_outbounds = []
    replaced_wg = False
    for ob in outbounds:
        if isinstance(ob, dict) and ob.get("tag") == "wg-direct":
            if not replaced_wg:
                new_outbounds.append(wg_direct)
                replaced_wg = True
        elif isinstance(ob, dict) and ob.get("tag") in (*TG_NODE_TAGS, FAST_NODE_TAG):
            new_outbounds.append(_sanitize_outbound(ob, tag=ob.get("tag")))
        else:
            new_outbounds.append(ob)
    if not replaced_wg:
        blk_idx = next((i for i, ob in enumerate(new_outbounds) if isinstance(ob, dict) and ob.get("tag") == "block"), None)
        if blk_idx is None:
            new_outbounds.append(wg_direct)
        else:
            new_outbounds.insert(blk_idx, wg_direct)
    cfg["outbounds"] = new_outbounds

    ob_tags = {ob.get("tag") for ob in new_outbounds if isinstance(ob, dict) and ob.get("tag")}
    present_tg = [tg_tag for tg_tag in TG_NODE_TAGS if tg_tag in ob_tags]
    has_fast = FAST_NODE_TAG in ob_tags
    has_best = "best" in ob_tags
    if is_xray_all:
        direct_or_general = FAST_NODE_TAG if has_fast else ("best" if has_best else "wg-direct")
    else:
        direct_or_general = "wg-direct"

    obs = cfg.get("observatory")
    if isinstance(obs, dict):
        obs["subjectSelector"] = list(present_tg)

    routing = dict(cfg.get("routing") or {})
    if present_tg:
        bal = copy.deepcopy(_XRAY_TG_BALANCER)
        bal["selector"] = list(present_tg)
        bal["fallbackTag"] = direct_or_general
        routing["balancers"] = [bal]
        tg_http_rule = copy.deepcopy(_XRAY_TG_HTTP_RULE)
        tg_ip_rule = copy.deepcopy(_XRAY_TG_IP_RULE)
    else:
        routing["balancers"] = []
        tg_http_rule = {"type": "field", "inboundTag": ["tg-http-in"], "outboundTag": direct_or_general}
        tg_ip_rule = {"type": "field", "inboundTag": ["redir-in"], "ip": list(TG_CIDRS), "outboundTag": direct_or_general}

    yt_domains = set(_XRAY_YOUTUBE_RULE["domain"])
    rules = [r for r in (routing.get("rules") or []) if not _is_managed_xray_rule(r, yt_domains)]
    ssrf_rule = copy.deepcopy(_XRAY_PROXY_SSRF_BLOCK_RULE)
    local_dom_rule = copy.deepcopy(_XRAY_PROXY_LOCAL_DOMAIN_BLOCK_RULE)
    yt_rule = copy.deepcopy(_XRAY_YOUTUBE_RULE)
    yt_rule["outboundTag"] = direct_or_general
    fast_socks_target = FAST_NODE_TAG if has_fast else ("best" if has_best else "wg-direct")
    fast_socks_rule = {"type": "field", "inboundTag": ["socks-fast-in"], "outboundTag": fast_socks_target}
    protected_rules = [ssrf_rule, local_dom_rule, yt_rule, tg_http_rule, tg_ip_rule, fast_socks_rule]

    if is_xray_all and has_fast:
        if has_best:
            ai_doms = _get_ai_domains()
            if ai_doms:
                protected_rules.append({
                    "type": "field",
                    "inboundTag": ["redir-in"],
                    "domain": [f"domain:{d}" for d in ai_doms],
                    "outboundTag": "best",
                })
            protected_rules.append({
                "type": "field",
                "inboundTag": ["socks-in"],
                "outboundTag": "best",
            })
            protected_rules.append({
                "type": "field",
                "inboundTag": ["redir-in"],
                "outboundTag": FAST_NODE_TAG,
            })
        else:
            protected_rules.append({
                "type": "field",
                "inboundTag": ["redir-in", "socks-in"],
                "outboundTag": FAST_NODE_TAG,
            })
    else:
        catch_tag = "best" if has_best else (FAST_NODE_TAG if has_fast else "wg-direct")
        protected_rules.append({
            "type": "field",
            "inboundTag": ["redir-in", "socks-in"],
            "outboundTag": catch_tag,
        })

    block_idx = next(
        (
            i for i, r in enumerate(rules)
            if isinstance(r, dict) and r.get("outboundTag") == "block" and "redir-in" in (r.get("inboundTag") or [])
        ),
        None,
    )
    insert_idx = (block_idx + 1) if block_idx is not None else 0
    for offset, pr in enumerate(protected_rules):
        rules.insert(insert_idx + offset, pr)
    routing["rules"] = rules
    cfg["routing"] = routing

    after = json.dumps(cfg, sort_keys=True, ensure_ascii=False)
    return before != after


def _apply_xray_cfg_unlocked(old_text, new_text):
    """Валидирует, атомарно сохраняет и применяет новый /etc/xray/config.json с автооткатом."""
    validated_text = getattr(_xray_all_tls, "validated_text", None)
    if validated_text is None or new_text != validated_text:
        ok_v, err_v = _validate_xray_cfg_text(new_text)
        if not ok_v:
            return False, f"Ошибка валидации xray: {err_v}"
    if not getattr(_xray_all_tls, "preserve_bak", False):
        _atomic_write(XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
    _atomic_write(XRAY_CFG, new_text, mode=0o600, root_own=True)
    try:
        res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15)
        ok_run = (res.returncode == 0)
        if ok_run:
            deadline = time.monotonic() + 2.5
            ok_run = ai_service_active()
            while not ok_run and time.monotonic() < deadline:
                time.sleep(0.25)
                ok_run = ai_service_active()
        err_note = "Служба xray-ai не запустилась — выполнен откат"
    except (sp.TimeoutExpired, OSError) as e:
        ok_run = False
        err_note = f"Ошибка перезапуска xray-ai ({e}) — выполнен откат"
    if not ok_run:
        _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
        try:
            sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
        except (sp.TimeoutExpired, OSError) as rb_e:
            sys.stderr.write(f"[xray_cfg] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
        return False, err_note
    return True, ""


_xray_all_tls = threading.local()


def _switch_xray_node_unlocked(mode):
    """Переключает активный outbound в /etc/xray/config.json под уже взятым /run/ai-node.lock."""
    if mode != "best":
        return False, f"Недопустимый узел Xray: {mode} (доступен только best)."
    if not os.path.exists(XRAY_CFG):
        return False, f"Не найден {XRAY_CFG}"
    with open(XRAY_CFG, encoding="utf-8") as f:
        old_text = f.read()
    cfg = json.loads(old_text)
    tags = {ob.get("tag") for ob in cfg.get("outbounds", []) if isinstance(ob, dict) and ob.get("tag")}
    if "best" not in tags:
        return False, "Слот best пуст — нажмите «🔎 Найти ИИ»."
    updated = False
    for rule in cfg.get("routing", {}).get("rules", []):
        if not isinstance(rule, dict):
            continue
        if rule.get("outboundTag") == "block" or rule.get("domain") or rule.get("ip"):
            continue
        inb = rule.get("inboundTag", [])
        if ("redir-in" in inb and "socks-in" in inb) or inb == ["socks-in"]:
            rule.pop("balancerTag", None)
            rule["outboundTag"] = "best"
            updated = True
            break
    if not updated:
        return False, "Не найдено правило маршрутизации для redir-in/socks-in"
    target_xall = getattr(_xray_all_tls, "target_xray_all", None)
    _ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=mode, xray_all=target_xall)

    new_text = json.dumps(cfg, indent=2, ensure_ascii=False) + N
    ok_app, err_app = _apply_xray_cfg_unlocked(old_text, new_text)
    if not ok_app:
        return False, err_app
    return True, f"Активен режим {AI_MODES.get(mode, mode)}"


def ai_get_mode():
    """Возвращает активный режим ИИ-маршрутизации ('best' или 'unknown')."""
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        return _detect_xray_cfg_mode(cfg)
    except Exception as e:
        sys.stderr.write(f"[ai_get_mode] Ошибка чтения {XRAY_CFG}: {e}\n")
    return "unknown"


def ai_service_active():
    """Возвращает True, если служба xray-ai.service активна."""
    try:
        return sp.run(["systemctl", "is-active", "--quiet", "xray-ai"], timeout=3).returncode == 0
    except Exception:
        return False


def _sync_xray_observatory_unlocked(mode, xray_all=None):
    """Синхронизирует observatory/wg-direct/fast в config.json под взятым ai_node.lock."""
    if not os.path.exists(XRAY_CFG):
        return True, ""
    with open(XRAY_CFG, encoding="utf-8") as f:
        old_text = f.read()
    cfg = json.loads(old_text)
    if not _ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=mode, xray_all=xray_all):
        return True, ""
    new_text = json.dumps(cfg, indent=2, ensure_ascii=False) + N
    return _apply_xray_cfg_unlocked(old_text, new_text)


def _ai_set_mode_unlocked(mode):
    """Переключает режим ИИ ('best') под уже взятыми замками ai_node, agh_file_lock и vpn_route_file_lock."""
    if mode not in AI_MODES:
        return False, f"Неизвестный режим: {mode} (доступен только: best)"
    try:
        ok_x, out = _switch_xray_node_unlocked(mode)
        if not ok_x:
            return False, out
        ok_mng, err_mng = _sync_ai_mangle_direct(True)
        if not ok_mng:
            return False, err_mng
        ok_nat, err_nat = _sync_ai_nat_redirect(True)
        if not ok_nat:
            return False, err_nat
        return True, out or f"Активен режим {AI_MODES[mode]}"
    except Exception as e:
        return False, str(e)


def ai_set_mode(mode):
    """Переключает режим ИИ-обхода ('best') под полной иерархией файл-локов."""
    if mode not in AI_MODES:
        return False, f"Неизвестный режим: {mode} (доступен только: best)"
    with ai_node_file_lock():
        with agh_file_lock():
            with vpn_route_file_lock():
                return _ai_set_mode_unlocked(mode)


def xray_all_set_mode(enable, auto=False):
    """Переключает аварийный режим «Всё через Xray» (/etc/wireguard/xray-all.flag + xray-all-auto.flag + iptables + xray-ai)."""
    enable = bool(enable)
    auto = bool(auto)
    with ai_node_file_lock():
        with agh_file_lock():
            with vpn_route_file_lock():
                prev = os.path.exists(XRAY_ALL_FLAG)
                prev_auto = os.path.exists(XRAY_ALL_AUTO_FLAG)
                if not enable and auto and prev and not prev_auto:
                    return False, "Режим «Всё через Xray» включён вручную — авто-сторож его не сбрасывает."
                if enable and auto and prev and not prev_auto:
                    return False, "Режим «Всё через Xray» включён вручную — авто-сторож не перезаписывает его."

                def _rollback_flag():
                    # Восстанавливаем xray-all-auto.flag раньше xray-all.flag, чтобы читатели без лока не увидели ложный manual.
                    try:
                        if prev_auto:
                            _atomic_write(XRAY_ALL_AUTO_FLAG, "1" + N, mode=0o644, root_own=True)
                        elif os.path.exists(XRAY_ALL_AUTO_FLAG) and prev:
                            os.unlink(XRAY_ALL_AUTO_FLAG)
                    except OSError as rb_exc:
                        sys.stderr.write(f"[xray_all] Ошибка отката флага xray-all-auto: {rb_exc}\n")
                    try:
                        if prev:
                            _atomic_write(XRAY_ALL_FLAG, "1" + N, mode=0o644, root_own=True)
                        elif os.path.exists(XRAY_ALL_FLAG):
                            os.unlink(XRAY_ALL_FLAG)
                    except OSError as rb_exc:
                        sys.stderr.write(f"[xray_all] Ошибка отката флага xray-all: {rb_exc}\n")
                    if not prev and not prev_auto and os.path.exists(XRAY_ALL_AUTO_FLAG):
                        try:
                            os.unlink(XRAY_ALL_AUTO_FLAG)
                        except OSError as rb_exc:
                            sys.stderr.write(f"[xray_all] Ошибка удаления xray-all-auto: {rb_exc}\n")
                    _fsync_dir(os.path.dirname(XRAY_ALL_FLAG))

                def _safe_sync_obs():
                    try:
                        _sync_xray_observatory_unlocked(None)
                    except Exception as obs_exc:
                        sys.stderr.write(f"[xray_all] Ошибка синхронизации observatory при откате: {obs_exc}\n")

                def _safe_rerun_vpn_route(env_dict):
                    try:
                        sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30, env=env_dict)
                    except (sp.TimeoutExpired, OSError) as rb_vr_exc:
                        sys.stderr.write(f"[xray_all] Ошибка отката vpn-route.sh: {rb_vr_exc}\n")

                xray_cfg_corrupt = False
                configured_tags = set()
                if enable:
                    if not os.path.exists(XRAY_CFG):
                        return False, f"Не найден {XRAY_CFG}"
                    try:
                        with open(XRAY_CFG, encoding="utf-8") as f:
                            cfg = json.load(f)
                    except Exception as e:
                        return False, f"Ошибка чтения {XRAY_CFG}: {e}"
                    outbounds = cfg.get("outbounds", []) if isinstance(cfg, dict) else []
                    configured_tags = {
                        ob.get("tag")
                        for ob in (outbounds if isinstance(outbounds, list) else [])
                        if isinstance(ob, dict) and ob.get("tag") in (FAST_NODE_TAG, "best") and _is_xray_outbound_configured(ob)
                    }
                    if FAST_NODE_TAG not in configured_tags and "best" not in configured_tags:
                        return False, "Слоты fast и best не настроены (пусты или шаблонные) — сначала выбери узел."
                    try:
                        # При auto=True сначала пишем auto-флаг, затем основной (чтобы читатели без лока не увидели ложный manual).
                        if auto:
                            _atomic_write(XRAY_ALL_AUTO_FLAG, "1" + N, mode=0o644, root_own=True)
                            _atomic_write(XRAY_ALL_FLAG, "1" + N, mode=0o644, root_own=True)
                        else:
                            _atomic_write(XRAY_ALL_FLAG, "1" + N, mode=0o644, root_own=True)
                            if prev_auto:
                                os.unlink(XRAY_ALL_AUTO_FLAG)
                                _fsync_dir(os.path.dirname(XRAY_ALL_AUTO_FLAG))
                    except OSError as e:
                        _rollback_flag()
                        return False, str(e)
                else:
                    if os.path.exists(XRAY_CFG):
                        try:
                            with open(XRAY_CFG, encoding="utf-8") as f:
                                json.load(f)
                        except Exception as e:
                            # Аварийное снятие флагов разрешено даже при повреждённом config.json Xray
                            xray_cfg_corrupt = True
                            sys.stderr.write(f"[xray_all] {XRAY_CFG} повреждён при выключении Xray-All: {_redact_sub_secrets(e)}\n")
                    try:
                        # Сначала снимаем основной флаг, затем auto-флаг.
                        if prev:
                            os.unlink(XRAY_ALL_FLAG)
                        if prev_auto:
                            os.unlink(XRAY_ALL_AUTO_FLAG)
                        _fsync_dir(os.path.dirname(XRAY_ALL_FLAG))
                    except OSError as e:
                        _rollback_flag()
                        return False, str(e)

                if not xray_cfg_corrupt:
                    try:
                        ok_obs, err_obs = _sync_xray_observatory_unlocked(None)
                    except Exception as e:
                        _rollback_flag()
                        return False, f"Ошибка синхронизации xray-ai: {e}"
                    if not ok_obs:
                        _rollback_flag()
                        return False, err_obs

                if enable and not ai_service_active():
                    try:
                        sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=12)
                    except (sp.TimeoutExpired, OSError) as e:
                        _rollback_flag()
                        _safe_sync_obs()
                        return False, _redact_sub_secrets(f"Таймаут/ошибка запуска xray-ai: {e}")
                    deadline = time.monotonic() + 2.5
                    started = ai_service_active()
                    while not started and time.monotonic() < deadline:
                        time.sleep(0.25)
                        started = ai_service_active()
                    if not started:
                        _rollback_flag()
                        _safe_sync_obs()
                        return False, "Не удалось запустить xray-ai — аварийный режим не включён."

                env = _sanitized_subprocess_env({
                    "VPN_ROUTE_LOCK_HELD": "1",
                    "SKIP_RU_DOWNLOAD": "1",
                    "FLUSH_CONNTRACK": "1",
                })
                try:
                    res = sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30, env=env)
                except (sp.TimeoutExpired, OSError) as e:
                    _rollback_flag()
                    _safe_sync_obs()
                    _safe_rerun_vpn_route(env)
                    return False, _redact_sub_secrets(f"Таймаут/ошибка vpn-route.sh: {e}")
                if res.returncode != 0:
                    _rollback_flag()
                    _safe_sync_obs()
                    _safe_rerun_vpn_route(env)
                    return False, _redact_sub_secrets(res.stderr.strip()) or f"Ошибка vpn-route.sh (код {res.returncode})"

                if enable:
                    slot_note = f"fast: {ai_fast_label()}" if FAST_NODE_TAG in configured_tags else "fallback: best"
                    kind = " (АВТО-failover)" if auto else ""
                    return True, f"{chr(0x1f6a8)} Режим «Всё через Xray»{kind} ВКЛЮЧЁН ({slot_note})."
                if xray_cfg_corrupt:
                    return True, f"{chr(0x1f6e1)}{chr(0xfe0f)} Режим «Штатный (WG)» восстановлен (внимание: config.json Xray повреждён)."
                return True, f"{chr(0x1f6e1)}{chr(0xfe0f)} Режим «Штатный (WG)» восстановлен."


def ai_probe(timeout=8):
    """Проверяет внешний IP и отклик Gemini через Xray."""
    t0 = time.monotonic()
    raw_ip = _run_out(["curl", "-4", "-s", "-m", str(timeout), "--proxy", AI_SOCKS, "https://ifconfig.me"], timeout=timeout + 2).strip()
    ip = raw_ip if is_ipv4(raw_ip) else ""
    gem = _run_out([
        "curl", "-4", "-sI", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}",
        "-m", str(timeout), "--proxy", AI_SOCKS, "https://gemini.google.com/app"
    ], timeout=timeout + 2).strip()
    ms = round((time.monotonic() - t0) * 1000)
    return ip, gem, ms


def _alloc_local_ports(count):
    socks = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
        return ports
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def _curl_head_probe(url, proxy_url=None, interface=None, timeout=7, resolve=None, connect_timeout=None):
    """Выполняет HEAD-запрос через curl и возвращает (final_code, location, ms)."""
    cmd = [
        "curl", "-4", "-sI", "-D", "-", "-o", "/dev/null",
        "-w", "\n__TIME__:%{time_total}\n__LOC__:%{redirect_url}",
        "-m", str(timeout), "-A", _PROBE_UA,
    ]
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(max(1, int(connect_timeout)))])
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    if interface:
        cmd.extend(["--interface", interface])
    if resolve:
        cmd.extend(["--resolve", resolve])
    cmd.append(url)
    t0 = time.monotonic()
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, errors="replace", timeout=timeout + 2)
        raw = res.stdout or ""
    except Exception:
        return "000", "", round((time.monotonic() - t0) * 1000)

    statuses = []
    hdr_loc = ""
    w_loc = ""
    w_ms = None
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("__TIME__:"):
            try:
                w_ms = round(float(s.split(":", 1)[1].replace(",", ".")) * 1000)
            except ValueError:
                pass
        elif s.startswith("__LOC__:"):
            w_loc = s.split(":", 1)[1].strip()
        elif s.startswith("HTTP/"):
            parts = s.split()
            if len(parts) > 1 and parts[1].isdigit():
                statuses.append(parts[1])
        elif s.lower().startswith("location:"):
            hdr_loc = s.split(":", 1)[1].strip()
    ms = w_ms if w_ms is not None else round((time.monotonic() - t0) * 1000)
    code = statuses[-1] if statuses else "000"
    if res.returncode != 0 and not statuses:
        code = "000"
    return code, (w_loc or hdr_loc), ms


_TG_OK_CODES = ("200", "301", "302", "401", "404")


def _is_tg_probe_code_ok(code):
    s = str(code or "").strip()
    return (s.isdigit() and 200 <= int(s) < 400) or s in _TG_OK_CODES


def _probe_tg_head(proxy_url, timeout=6, connect_timeout=None):
    """Проверяет доступность api.telegram.org через локальный SOCKS5-прокси."""
    ct = connect_timeout if connect_timeout is not None else min(2, max(1, int(timeout)))
    code, _, ms = _curl_head_probe(
        "https://api.telegram.org/",
        proxy_url=proxy_url,
        timeout=max(1, int(timeout)),
        connect_timeout=ct,
    )
    return _is_tg_probe_code_ok(code), code, ms


def _probe_tg_slots_temp(proxy_outbounds, timeout=6):
    """Поднимает временный xray и параллельно проверяет переданные TG-outbounds."""
    if not proxy_outbounds:
        return {}
    with _ai_probe_lock:
        cleanup_stale_probe_files(min_age_sec=300)
        proc, tmp_cfg, node_ports = _start_temp_xray(proxy_outbounds, gomemlimit=get_xray_temp_gomemlimit())
        try:
            if proc.poll() is not None:
                return {ob["tag"]: {"ok": False, "code": "000", "ms": 0} for ob in proxy_outbounds}

            def _one(item):
                tag, port = item
                ok, code, ms = _probe_tg_head(f"socks5h://127.0.0.1:{port}", timeout=timeout)
                return tag, {"ok": ok, "code": code, "ms": ms}

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, len(node_ports))) as pool:
                return dict(pool.map(_one, node_ports))
        finally:
            _stop_temp_xray(proc, tmp_cfg)


def _classify_google_probe(nb_code, nb_loc, gem_code, gem_loc):
    """Классифицирует результат откалиброванных Google-маркеров (notebooklm + gemini)."""
    nb_low = (nb_loc or "").lower()
    gem_low = (gem_loc or "").lower()
    if "location=unsupported" in nb_low:
        return {"google_ok": False, "google_ru": True, "google_captcha": False, "status": "ru_block"}
    if (
        "sorry/index" in gem_low
        or "sorry/index" in nb_low
        or nb_code in ("403", "429", "451")
        or gem_code in ("403", "429", "451")
    ):
        return {"google_ok": False, "google_ru": False, "google_captcha": True, "status": "captcha_cf"}
    if nb_code == "301" and gem_code == "200":
        return {"google_ok": True, "google_ru": False, "google_captcha": False, "status": "clean"}
    return {"google_ok": False, "google_ru": False, "google_captcha": False, "status": "fail"}


def _parse_chatgpt_response(raw_stdout, returncode=0):
    """Разбирает ответ curl -D - https://chatgpt.com/ на предмет OK, CF challenge или geo-блока."""
    raw = raw_stdout or ""
    hdr, sep, body = raw.partition("\r\n\r\n")
    if not sep:
        hdr, _, body = raw.partition("\n\n")
    hdr_lines = [l.strip() for l in hdr.splitlines() if l.strip()]
    statuses = [l.split()[1] for l in hdr_lines if l.startswith("HTTP/") and len(l.split()) > 1]
    code = statuses[-1] if statuses else "000"
    if returncode != 0 and not statuses:
        code = "000"
    cf_mit = any("cf-mitigated" in l.lower() and "challenge" in l.lower() for l in hdr_lines)
    body_low = body[:32000].lower()
    if "unsupported_country" in body_low or "not available in your country" in body_low:
        return {"ok": False, "status": "geo", "code": code}
    if cf_mit or "just a moment" in body_low or "challenge-platform" in body_low or "cf-browser-verification" in body_low:
        return {"ok": False, "status": "cf", "code": code}
    if code == "200":
        return {"ok": True, "status": "ok", "code": code}
    if code in ("403", "451"):
        return {"ok": False, "status": "block", "code": code}
    return {"ok": False, "status": "fail", "code": code}


_CHATGPT_MAX_BYTES = 65536


def _probe_chatgpt(proxy_url=None, interface=None, timeout=8, connect_timeout=None):
    cmd = [
        "curl", "-4", "-sS", "-D", "-",
        "--proto", "=http,https", "--proto-redir", "=http,https",
        "--max-filesize", str(_CHATGPT_MAX_BYTES),
        "-m", str(timeout), "-A", _PROBE_UA,
    ]
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(max(1, int(connect_timeout)))])
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    if interface:
        cmd.extend(["--interface", interface])
    cmd.append("https://chatgpt.com/")
    proc = None
    timer = None
    buf = bytearray()
    rc = 0
    try:
        proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL)

        def _kill_cg():
            try:
                proc.kill()
            except Exception:
                pass

        timer = threading.Timer(float(timeout) + 2.0, _kill_cg)
        timer.daemon = True
        timer.start()

        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(8192)
                if not chunk:
                    break
                left = _CHATGPT_MAX_BYTES - len(buf)
                if left <= 0:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                if len(chunk) > left:
                    buf.extend(chunk[:left])
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                buf.extend(chunk)
        rc = proc.wait(timeout=3)
    except Exception:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        return {"ok": False, "status": "fail", "code": "000"}
    finally:
        if timer is not None:
            timer.cancel()
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
    return _parse_chatgpt_response(buf.decode("utf-8", errors="replace"), rc)


def _parse_claude_codes(plat_code, api_code=None):
    """Определяет доступность Claude по platform.claude.com (200) и fallback api.anthropic.com (405)."""
    p = str(plat_code or "000")
    if p == "200":
        return {"ok": True, "status": "ok", "code": p, "source": "platform"}
    if p == "403":
        return {"ok": False, "status": "block", "code": p, "source": "platform"}
    if api_code is not None:
        a = str(api_code or "000")
        if a == "405":
            return {"ok": True, "status": "ok", "code": a, "source": "api"}
        if a == "403":
            return {"ok": False, "status": "block", "code": a, "source": "api"}
        return {"ok": False, "status": "fail", "code": a, "source": "api"}
    return {"ok": False, "status": "fail", "code": p, "source": "platform"}


def _probe_claude(proxy_url=None, interface=None, timeout=7, connect_timeout=None):
    plat_code, _, _ = _curl_head_probe("https://platform.claude.com/", proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
    if plat_code in ("200", "403"):
        return _parse_claude_codes(plat_code)
    api_code, _, _ = _curl_head_probe("https://api.anthropic.com/v1/models", proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
    return _parse_claude_codes(plat_code, api_code=api_code)


def probe_node_quality(proxy_url=None, interface=None, timeout=7, attempts=1, check_chatgpt=True, check_claude=True, connect_timeout=None, fail_fast=False):
    """Единая проверка качества узла по откалиброванным HTTP-маркерам Google, ChatGPT и Claude."""
    attempts = max(1, int(attempts))
    clean_count = 0
    ru_count = 0
    captcha_count = 0
    reach_count = 0
    ok_times = []
    all_times = []
    nb_codes = []
    gem_codes = []

    nb_timeout = min(timeout, 3) if fail_fast else timeout
    for _ in range(attempts):
        nb_code, nb_loc, nb_ms = _curl_head_probe(
            "https://notebooklm.google.com/",
            proxy_url=proxy_url,
            interface=interface,
            timeout=nb_timeout,
            connect_timeout=connect_timeout,
        )
        if fail_fast and nb_code == "000":
            gem_code, gem_loc, gem_ms = "000", "", 0
        else:
            gem_code, gem_loc, gem_ms = _curl_head_probe(
                "https://gemini.google.com/app",
                proxy_url=proxy_url,
                interface=interface,
                timeout=timeout,
                connect_timeout=connect_timeout,
            )
        cls = _classify_google_probe(nb_code, nb_loc, gem_code, gem_loc)
        nb_codes.append(nb_code)
        gem_codes.append(gem_code)
        lat = nb_ms or gem_ms
        all_times.append(lat)
        if nb_code != "000" or gem_code != "000":
            reach_count += 1
        if cls["google_ok"]:
            clean_count += 1
            ok_times.append(lat)
        elif cls["google_ru"]:
            ru_count += 1
            ok_times.append(lat)
        elif cls["google_captcha"]:
            captcha_count += 1
            ok_times.append(lat)

    gpt = {"ok": False, "status": "skip", "code": "-"}
    claude = {"ok": False, "status": "skip", "code": "-"}
    if reach_count > 0:
        if check_chatgpt:
            gpt = _probe_chatgpt(proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
        if check_claude:
            claude = _probe_claude(proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)

    avg_ms = round(sum(ok_times) / len(ok_times)) if ok_times else (round(sum(all_times) / len(all_times)) if all_times else 0)
    if reach_count == 0:
        status = "fail"
    elif ru_count > 0 and clean_count == 0 and (reach_count == attempts or ru_count == reach_count):
        status = "ru_block" if reach_count == attempts else "unstable"
    elif captcha_count > 0:
        status = "captcha_cf"
    elif clean_count == attempts:
        status = "clean"
    elif clean_count > 0 or reach_count > 0:
        status = "unstable"
    else:
        status = "fail"

    rep_nb = next((c for c in nb_codes if c != "000"), "000")
    rep_gem = next((c for c in gem_codes if c != "000"), "000")
    return {
        "status": status,
        "google_ok": clean_count == attempts,
        "google_ru": ru_count > 0 and clean_count == 0,
        "google_captcha": captcha_count > 0,
        "gem_ok": rep_gem == "200",
        "nb_code": rep_nb,
        "gem_code": rep_gem,
        "chatgpt_ok": gpt["ok"],
        "chatgpt_status": gpt["status"],
        "chatgpt_code": gpt["code"],
        "claude_ok": claude["ok"],
        "claude_status": claude["status"],
        "claude_code": claude["code"],
        "ok_count": clean_count,
        "reach_count": reach_count,
        "total": attempts,
        "ms": avg_ms,
    }


def _probe_tmp_dir():
    """Возвращает каталог в tmpfs (/run при доступности записи) для временных конфигов Xray."""
    return "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()


def _active_xray_probe_configs():
    """Возвращает множество путей к конфигам xray-probe-*.json, занятых живыми процессами xray."""
    active = set()
    if not os.path.isdir("/proc"):
        return active
    try:
        for pid_dir in os.listdir("/proc"):
            if not pid_dir.isdigit():
                continue
            try:
                with open(f"/proc/{pid_dir}/cmdline", "rb") as f:
                    raw = f.read()
                if not raw:
                    continue
                args = [a.decode("utf-8", errors="ignore") for a in raw.split(b"\x00") if a]
                if not args or "xray" not in os.path.basename(args[0]):
                    continue
                for a in args:
                    if "xray-probe-" in a and a.endswith(".json"):
                        active.add(os.path.abspath(a))
            except OSError:
                continue
    except OSError:
        pass
    return active


def cleanup_stale_probe_files(min_age_sec=300):
    """Удаляет осиротевшие xray-probe-*.json в /run и /tmp, не занятые активными процессами xray."""
    dirs = []
    for d in (_probe_tmp_dir(), "/tmp", tempfile.gettempdir()):
        if d and os.path.isdir(d) and d not in dirs:
            dirs.append(d)
    active = _active_xray_probe_configs()
    now = time.time()
    removed = 0
    for d in dirs:
        for path in glob.glob(os.path.join(d, "xray-probe-*.json")):
            abs_p = os.path.abspath(path)
            if abs_p in active:
                continue
            try:
                if min_age_sec > 0 and (now - os.stat(path).st_mtime) < min_age_sec:
                    continue
                os.unlink(path)
                removed += 1
            except OSError:
                pass
    return removed


def _start_temp_xray(outbounds, gomemlimit=None):
    """Поднимает временный процесс xray с отдельным SOCKS5-портом на каждый outbound и SSRF-блокировкой."""
    if not gomemlimit:
        gomemlimit = get_xray_temp_gomemlimit()
    ports = _alloc_local_ports(len(outbounds))
    inbounds = []
    probe_inb_tags = []
    rules = []
    node_ports = []
    for ob, port in zip(outbounds, ports):
        tag = ob["tag"]
        inb_tag = f"probe-{tag}"
        probe_inb_tags.append(inb_tag)
        inbounds.append({
            "tag": inb_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        })
        rules.append({
            "type": "field",
            "inboundTag": [inb_tag],
            "outboundTag": tag,
        })
        node_ports.append((tag, port))

    if probe_inb_tags:
        rules = [
            {
                "type": "field",
                "inboundTag": list(probe_inb_tags),
                "ip": list(_XRAY_PROXY_SSRF_BLOCK_RULE["ip"]),
                "outboundTag": "block",
            },
            {
                "type": "field",
                "inboundTag": list(probe_inb_tags),
                "domain": list(_LOCAL_DOMAIN_BLOCK_LIST),
                "outboundTag": "block",
            },
            *rules,
        ]
    probe_outbounds = list(outbounds)
    if not any(isinstance(ob, dict) and ob.get("tag") == "block" for ob in probe_outbounds):
        probe_outbounds.append({
            "tag": "block",
            "protocol": "freedom",
            "settings": {
                "firewall": [
                    {"action": "block", "delay": 0, "logLevel": "none"}
                ]
            },
        })

    probe_cfg = {
        "log": {"loglevel": "none", "access": "none"},
        "inbounds": inbounds,
        "outbounds": probe_outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    probe_dir = _probe_tmp_dir()
    fd, tmp_cfg = tempfile.mkstemp(prefix="xray-probe-", suffix=".json", dir=probe_dir)
    fd_owned = True
    stderr_f = None
    proc = None
    try:
        os.fchmod(fd, 0o600)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd_owned = False
            json.dump(probe_cfg, f, ensure_ascii=False)
        env = _sanitized_subprocess_env({"GOMEMLIMIT": gomemlimit})
        stderr_f = tempfile.TemporaryFile(mode="w+", encoding="utf-8", dir=probe_dir)
        proc = sp.Popen([XRAY_BIN, "run", "-c", tmp_cfg], stdout=sp.DEVNULL, stderr=stderr_f, text=True, env=env)
        proc._stderr_file = stderr_f
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if stderr_f is not None:
            try:
                stderr_f.close()
            except Exception:
                pass
        try:
            os.unlink(tmp_cfg)
        except OSError:
            pass
        raise
    try:
        deadline = time.monotonic() + 3.5
        pending = set(ports)
        while pending and time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            for p in list(pending):
                try:
                    with socket.create_connection(("127.0.0.1", p), timeout=0.2):
                        pending.discard(p)
                except OSError:
                    pass
            if pending:
                time.sleep(0.06)
        return proc, tmp_cfg, node_ports
    except Exception:
        _stop_temp_xray(proc, tmp_cfg)
        raise


def _stop_temp_xray(proc, tmp_cfg):
    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        sf = getattr(proc, "_stderr_file", None)
        if sf is not None:
            try:
                sf.close()
            except Exception:
                pass
    if tmp_cfg:
        try:
            os.unlink(tmp_cfg)
        except OSError:
            pass


def ai_probe_all_nodes(timeout=7):
    """Запускает временный xray для best (качество ИИ) и tg1/tg2 (доступность api.telegram.org)."""
    if not os.path.exists(XRAY_CFG):
        return False, [], f"Не найден {XRAY_CFG}"
    with _ai_probe_lock:
        cleanup_stale_probe_files(min_age_sec=300)
        try:
            with open(XRAY_CFG, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            return False, [], f"Ошибка чтения {XRAY_CFG}: {e}"

        by_tag = {
            ob.get("tag"): ob
            for ob in cfg.get("outbounds", [])
            if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
        }
        probe_tags = [t for t in ("best", *TG_NODE_TAGS) if t in by_tag]
        proxy_outbounds = [_sanitize_outbound(by_tag[t]) for t in probe_tags]
        if not proxy_outbounds:
            return False, [], "В конфиге Xray нет узлов для проверки (best / tg1..tg2)"

        proc, tmp_cfg, node_ports = _start_temp_xray(proxy_outbounds, gomemlimit=get_xray_temp_gomemlimit())
        try:
            if proc.poll() is not None:
                err = ""
                sf = getattr(proc, "_stderr_file", None)
                if sf is not None:
                    try:
                        sf.seek(0)
                        err = sf.read(512)
                    except Exception:
                        pass
                return False, [], f"Временный xray завершился: {_redact_sub_secrets(err.strip())[:160]}"

            def _check_one(item):
                tag, port = item
                proxy_url = f"socks5h://127.0.0.1:{port}"
                if tag in TG_NODE_TAGS:
                    ok, code, ms = _probe_tg_head(proxy_url, timeout=min(6, max(1, int(timeout))))
                    return {
                        "tag": tag,
                        "kind": "tg",
                        "ok": ok,
                        "status": "ok" if ok else "fail",
                        "code": code,
                        "ms": ms,
                    }
                q = probe_node_quality(
                    proxy_url=proxy_url,
                    timeout=timeout,
                    attempts=3,
                    check_chatgpt=True,
                    check_claude=True,
                )
                q["tag"] = tag
                q["kind"] = "ai"
                return q

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, len(node_ports))) as pool:
                results = list(pool.map(_check_one, node_ports))
            return True, results, ""
        finally:
            _stop_temp_xray(proc, tmp_cfg)


_EXTRA_SUB_KEY_RE = re.compile(r"^AI_SUB_URL_EXTRA_(\d+)$")
_SUB_BAD_COUNTRY_RE = re.compile(
    r"(?:🇷🇺|🇧🇾|🇨🇳|🇭🇰|🇮🇷|росси|russia|moscow|москв|spb|питер|санкт-петербург|"
    r"беларус|belarus|minsk|минск|кита|china|hong\s*kong|гонконг|iran|иран|"
    r"(?<![a-z0-9])(?:ru|by|cn|hk|ir)\d*(?![a-z0-9]))",
    re.I,
)


def _ai_sub_sources(env):
    """Возвращает упорядоченный список (key, url) для всех заданных ключей AI_SUB_URL / AI_SUB_URL_{AI,PL,US}."""
    items = []
    for k in _NAMED_SUB_URL_KEYS:
        u = str((env or {}).get(k, "")).strip()
        if u.startswith(("http://", "https://")) and not any(c.isspace() for c in u):
            items.append((k, u))
    return items


def _ai_sub_extra_entries(env):
    """Возвращает отсортированный список (key, url) для всех AI_SUB_URL_EXTRA_N."""
    items = []
    for k, v in (env or {}).items():
        m = _EXTRA_SUB_KEY_RE.match(str(k).strip())
        if not m:
            continue
        u = str(v or "").strip()
        if u.startswith(("http://", "https://")) and not any(c.isspace() for c in u):
            items.append((int(m.group(1)), str(k).strip(), u))
    items.sort(key=lambda x: x[0])
    return [(k, u) for _, k, u in items]


def ai_sub_configured():
    """Возвращает True, если в /etc/default/ai-sub задан хотя бы один URL подписки."""
    env = load_env_file(AI_SUB_ENV)
    return bool(_ai_sub_sources(env) or _ai_sub_extra_entries(env))


def ai_sub_describe():
    """Возвращает текстовое описание числа настроенных источников подписок."""
    env = load_env_file(AI_SUB_ENV)
    cnt = len(_collect_all_sub_jobs(env))
    if not cnt:
        return ""
    if 11 <= (cnt % 100) <= 14:
        word = "источников"
    elif cnt % 10 == 1:
        word = "источник"
    elif cnt % 10 in (2, 3, 4):
        word = "источника"
    else:
        word = "источников"
    return f"{cnt} {word}"


def ai_sub_status():
    """Читает статус последнего обновления подписок из /run/ai-sub-status.json."""
    if not os.path.exists(AI_SUB_STATUS_FILE):
        return {}
    try:
        with open(AI_SUB_STATUS_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_ai_sub_status(ok, changed, message):
    try:
        payload = {"ts": int(time.time()), "ok": bool(ok), "changed": bool(changed), "msg": str(message)}
        _atomic_write(AI_SUB_STATUS_FILE, json.dumps(payload, ensure_ascii=False) + N, mode=0o600, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[ai_sub] Ошибка записи статуса {AI_SUB_STATUS_FILE}: {e}\n")


def set_ai_sub_url(raw_url):
    """Сохраняет или сбрасывает основной URL подписки AI_SUB_URL в /etc/default/ai-sub (0600, root:root)."""
    key = "AI_SUB_URL"
    raw = str(raw_url or "")
    url = raw.strip()
    is_reset = url.lower() in ("сброс", "reset", "off", "удалить", "-")
    if not is_reset:
        try:
            _build_curl_stdin_config(raw)
        except ValueError as e:
            return False, str(e)
    with _ai_sub_file_lock():
        raw_lines = []
        if os.path.exists(AI_SUB_ENV):
            with open(AI_SUB_ENV, encoding="utf-8") as f:
                raw_lines = f.read().splitlines()
        out_lines = []
        found = False
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                out_lines.append(line)
                continue
            k = s.split("=", 1)[0].strip()
            if k == key:
                if not is_reset and not found:
                    out_lines.append(f"{key}={url}")
                    found = True
                continue
            out_lines.append(line)
        if not is_reset and not found:
            out_lines.append(f"{key}={url}")
        _atomic_write(AI_SUB_ENV, (N.join(out_lines) + N) if out_lines else "", mode=0o600, root_own=True)
    return True, f"URL основной подписки {'удалён' if is_reset else 'сохранён'}."


def add_ai_sub_extra_url(raw_url):
    """Добавляет новую доп. подписку AI_SUB_URL_EXTRA_N (N <= 20), сохраняя комментарии и существующие ключи."""
    raw = str(raw_url or "")
    url = raw.strip()
    try:
        _build_curl_stdin_config(raw)
    except ValueError as e:
        return False, str(e)
    with _ai_sub_file_lock():
        raw_lines = []
        if os.path.exists(AI_SUB_ENV):
            with open(AI_SUB_ENV, encoding="utf-8") as f:
                raw_lines = f.read().splitlines()
        used_nums = set()
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            m = _EXTRA_SUB_KEY_RE.match(k)
            if m:
                used_nums.add(int(m.group(1)))
                if v == url:
                    return True, f"Эта доп. подписка уже сохранена ({k})."
        next_num = 1
        while next_num in used_nums:
            next_num += 1
        if len(used_nums) >= _MAX_EXTRA_SUBS or next_num > _MAX_EXTRA_SUBS:
            return False, f"Достигнут лимит доп. подписок (максимум {_MAX_EXTRA_SUBS})."
        new_key = f"AI_SUB_URL_EXTRA_{next_num}"
        out_lines = list(raw_lines) + [f"{new_key}={url}"]
        _atomic_write(AI_SUB_ENV, N.join(out_lines) + N, mode=0o600, root_own=True)
    return True, f"Доп. подписка сохранена ({new_key})."


def clear_ai_sub_extra_urls():
    """Удаляет только ключи AI_SUB_URL_EXTRA_* из /etc/default/ai-sub, сохраняя комментарии и прочие ключи."""
    with _ai_sub_file_lock():
        if not os.path.exists(AI_SUB_ENV):
            return True, "Доп. подписок не найдено."
        with open(AI_SUB_ENV, encoding="utf-8") as f:
            raw_lines = f.read().splitlines()
        out_lines = []
        removed = 0
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                out_lines.append(line)
                continue
            k = s.split("=", 1)[0].strip()
            if _EXTRA_SUB_KEY_RE.match(k):
                removed += 1
                continue
            out_lines.append(line)
        if removed:
            _atomic_write(AI_SUB_ENV, (N.join(out_lines) + N) if out_lines else "", mode=0o600, root_own=True)
    return True, f"Удалены доп. подписки ({removed} шт.)." if removed else "Доп. подписок не найдено."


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


def _is_valid_vless_uuid(uid):
    s = str(uid or "").strip()
    if not s:
        return False
    try:
        u = uuid.UUID(s)
    except ValueError:
        return False
    return str(u) != "00000000-0000-0000-0000-000000000000"


def _ai_sub_hwid(env=None):
    """Возвращает HWID из AI_SUB_HWID или стабильный детерминированный хэш на базе /etc/machine-id."""
    if env:
        custom = (env.get("AI_SUB_HWID") or "").strip()
        if custom:
            return custom
    mid = ""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    mid = f.read().strip()
                if mid:
                    break
            except Exception:
                pass
    if not mid:
        mid = socket.gethostname() or "vpnpi"
    return hashlib.sha256(f"vpnpi-sub:{mid}".encode("utf-8")).hexdigest()[:24]


_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_URL_RE = re.compile(r"(?:https?|vless|trojan|ss|ssr|vmess|hysteria2|hy2)://[^\s'\"<>]+", re.I)
_PRIVATE_KEY_RE = re.compile(r"(?i)((?:PrivateKey|PresharedKey)\s*=\s*)(\S+)")
AI_SUB_RETRY_BTN_TEXT = f"{chr(0x1f504)} Обновить подписки"
AI_SUB_RETRY_CB = "ai:sub:retry"
AI_SUB_RETRY_KB = [[{"text": AI_SUB_RETRY_BTN_TEXT, "callback_data": AI_SUB_RETRY_CB}]]


def _redact_sub_secrets(text, env=None, extra_secrets=()):
    """Удаляет секретные URL подписок, прокси-ссылки, UUID, PrivateKey, /bot токены и переданные секреты."""
    s = str(text or "").strip()
    if not s:
        return ""
    if isinstance(env, dict):
        for k, v in env.items():
            if str(k).startswith("AI_SUB_") and isinstance(v, str):
                val = v.strip()
                if val and (val.startswith(("http://", "https://")) or len(val) >= 8):
                    s = s.replace(val, "<url>")
    for sec in (extra_secrets or ()):
        s_val = str(sec or "").strip()
        if not s_val:
            continue
        if len(s_val) >= 6:
            s = s.replace(s_val, "***")
        elif len(s_val) >= 4:
            s = re.sub(rf"(?<![0-9A-Za-z]){re.escape(s_val)}(?![0-9A-Za-z])", "***", s)
    s = _TG_BOT_TOKEN_PATH_RE.sub("/bot***", s)
    s = _PRIVATE_KEY_RE.sub(r"\1<secret>", s)
    s = _URL_RE.sub("<url>", s)
    s = _UUID_RE.sub("<uuid>", s)
    return s


def _sanitize_sub_err(err_text, url):
    s = str(err_text or "").strip()
    if url and url in s:
        s = s.replace(url, "<url>")
    return _redact_sub_secrets(s)


def _format_sub_job_label(job):
    """Возвращает короткое название и ключ подписки для отчёта об ошибке."""
    src_label = str(job.get("src_label") or "").strip()
    sub_keys = [str(k).strip() for k in (job.get("sub_keys") or []) if str(k).strip()]
    keys_str = "/".join(sub_keys)
    if src_label and keys_str and src_label != keys_str:
        return f"{src_label} [{keys_str}]"
    return src_label or keys_str or "подписка"


def format_ai_sub_error_alert(info, attempt_ts=None):
    """Форматирует постоянное уведомление об ошибке автообновления подписок без секретов."""
    reason = _redact_sub_secrets(info) or "неизвестная ошибка"
    lines = [f"{chr(0x26a0)} Ошибка обновления подписок ИИ (Xray):", reason]
    if attempt_ts is not None:
        ts_str = time.strftime("%d.%m %H:%M:%S", time.localtime(attempt_ts))
        lines.append(f"Попытка: {ts_str}")
    return N.join(lines)


def _is_disallowed_local_or_private_host(host):
    """Возвращает True для пустых, локальных (.local/.internal/.lan/.invalid/localhost) и приватных/CGNAT/неглобальных IP."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".lan", ".invalid")):
        return True
    return _is_disallowed_vless_ip(h)


def _build_curl_stdin_config(url):
    """Формирует конфиг curl (-K -) для безопасной передачи секретного URL через stdin вместо argv."""
    raw = str(url or "")
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("Некорректный URL подписки")
    u = raw.strip()
    if not u or any(c.isspace() for c in u) or "\\" in u:
        raise ValueError("Некорректный URL подписки")
    parsed = urllib.parse.urlparse(u)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Некорректный URL подписки (допустимы только http/https)")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("Запрещён userinfo в URL подписки")
    if _is_disallowed_local_or_private_host(parsed.hostname):
        raise ValueError("Запрещённый локальный/приватный адрес подписки")
    escaped = u.replace("\\", "\\\\").replace('"', '\\"')
    return f'url = "{escaped}"\n'


def _format_curl_header_lines(extra_headers):
    """Формирует строки header = "..." для curl -K - с валидацией от CRLF/управляющих символов."""
    if not extra_headers:
        return ""
    lines = []
    for k, v in extra_headers.items():
        ks = str(k or "")
        vs = str(v or "")
        if not ks or ":" in ks or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in ks):
            raise ValueError("Некорректное имя заголовка подписки")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in vs):
            raise ValueError("Некорректное значение заголовка подписки")
        hdr = f"{ks}: {vs}"
        escaped = hdr.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'header = "{escaped}"\n')
    return "".join(lines)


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
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def _is_disallowed_vless_ip(host):
    """Возвращает True для неглобальных/локальных/приватных/CGNAT IP (включая NAT64, 6to4, ipv4-mapped и нестандартный IPv4)."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(h)
    except ValueError:
        if ":" not in h:
            try:
                ip_obj = ipaddress.IPv4Address(socket.inet_aton(h))
            except OSError:
                return False
        else:
            return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in _NAT64_NET:
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        elif ip_obj in _SIXTOFOUR_NET and ip_obj.sixtofour is not None:
            ip_obj = ip_obj.sixtofour
    if not ip_obj.is_global:
        return True
    return any(ip_obj in net for net in _DISALLOWED_VLESS_NETS if ip_obj.version == net.version)


def _is_disallowed_vless_host(host):
    """Возвращает True для локальных/приватных/CGNAT/заглушечных адресов (защита сканера с mark 255)."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h == "localhost" or h in _SUB_DUMMY_HOSTS or h.endswith((".localhost", ".example.com", ".example.org", ".example.net", ".invalid", ".local", ".internal", ".lan")):
        return True
    return _is_disallowed_vless_ip(h)


def _check_sub_dns_not_private(url):
    """Резолвит AF_INET хост подписки (без fail-open), проверяет ВСЕ IP и возвращает (ok, valid_ip, err)."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        host = (parsed.hostname or "").strip().strip("[]").rstrip(".")
        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
    except ValueError:
        return False, "", "Некорректный URL подписки"
    if not host or _is_disallowed_local_or_private_host(host):
        return False, "", "Запрещённый локальный/приватный адрес подписки"
    if is_ipv4(host):
        if _is_disallowed_vless_ip(host):
            return False, "", "Запрещённый локальный/приватный IP подписки"
        return True, host, ""
    if ":" in host:
        return False, "", "IPv6-адрес подписки не поддерживается"
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return False, "", "Не удалось разрешить DNS-имя подписки"
    if not infos:
        return False, "", "DNS не вернул IPv4-адрес подписки"
    valid_ip = ""
    for info in infos:
        sockaddr = info[4]
        ip_s = sockaddr[0] if sockaddr else ""
        if not ip_s or _is_disallowed_vless_ip(ip_s):
            return False, "", "Запрещённый локальный/приватный IP подписки"
        if not valid_ip:
            valid_ip = ip_s
    if not valid_ip:
        return False, "", "DNS не вернул допустимый IPv4-адрес подписки"
    return True, valid_ip, ""


def _split_http_headers_and_body(raw_stdout):
    """Отделяет HTTP-заголовки (curl -D -), пропуская блоки 1xx; возвращает (status_code, location, body)."""
    txt = str(raw_stdout or "")
    code = 200
    loc = ""
    while txt.startswith("HTTP/"):
        sep_rn = txt.find("\r\n\r\n")
        sep_nn = txt.find("\n\n")
        if sep_rn != -1 and (sep_nn == -1 or sep_rn <= sep_nn):
            hdr_block, rest = txt[:sep_rn], txt[sep_rn + 4:]
        elif sep_nn != -1:
            hdr_block, rest = txt[:sep_nn], txt[sep_nn + 2:]
        else:
            break
        lines = hdr_block.splitlines()
        cur_code = 200
        if lines:
            parts = lines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_code = int(parts[1])
        if 100 <= cur_code < 200:
            txt = rest
            continue
        code = cur_code
        loc = ""
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                if k.strip().lower() == "location":
                    loc = v.strip()
                    break
        return code, loc, rest.strip()
    return code, loc, txt.strip()


def _run_curl_sub_bounded(cmd, stdin_text, max_bytes=_SUB_MAX_BYTES, timeout=15.0):
    """Запускает curl через Popen, потоково читает stdout с жёстким лимитом max_bytes и убивает процесс при превышении."""
    proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
    err_chunks = []
    err_size = [0]

    def _drain_stderr():
        try:
            while True:
                c = proc.stderr.read(1024)
                if not c:
                    break
                if err_size[0] < 4096:
                    take = c[:4096 - err_size[0]]
                    err_chunks.append(take)
                    err_size[0] += len(take)
        except Exception:
            pass

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    timed_out = [False]

    def _kill_on_timeout():
        timed_out[0] = True
        try:
            proc.kill()
        except Exception:
            pass

    timer = threading.Timer(float(timeout), _kill_on_timeout)
    timer.daemon = True
    t_err_started = False
    buf = bytearray()
    overflow = False
    try:
        t_err.start()
        t_err_started = True
        timer.start()
        try:
            if proc.stdin is not None:
                proc.stdin.write(stdin_text.encode("utf-8"))
                proc.stdin.close()
        except OSError:
            pass
        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_bytes:
                    overflow = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                buf.extend(chunk)
        rc = proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            rc = proc.wait(timeout=2)
        except Exception:
            rc = -9
    finally:
        timer.cancel()
        for strm in (proc.stdin, proc.stdout):
            if strm is not None:
                try:
                    strm.close()
                except Exception:
                    pass
        if t_err_started:
            t_err.join(timeout=1.0)
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    if overflow:
        return -1, "", f"ответ подписки превышает лимит {max_bytes // (1024 * 1024)} МиБ"
    if timed_out[0]:
        return -1, "", "таймаут загрузки подписки"
    return rc, buf.decode("utf-8", errors="replace"), err_text


def _fetch_sub_text(url, user_agent="v2rayN/6.45", extra_headers=None):
    last_err = ""
    try:
        _build_curl_stdin_config(url)
        hdr_cfg = _format_curl_header_lines(extra_headers)
    except ValueError as e:
        return False, str(e)
    for iface_args in ([], ["--interface", "wg0"]):
        cur_url = url
        cur_hdr_cfg = hdr_cfg
        for _hop in range(4):
            try:
                cfg_stdin = _build_curl_stdin_config(cur_url) + cur_hdr_cfg
            except ValueError as e:
                return False, str(e)
            ok_h, valid_ip, err_h = _check_sub_dns_not_private(cur_url)
            if not ok_h:
                return False, err_h
            parsed = urllib.parse.urlparse(cur_url.strip())
            cur_scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").strip().strip("[]").rstrip(".")
            port = parsed.port or (443 if cur_scheme == "https" else 80)
            if (parsed.hostname or "").strip().endswith(".") and host:
                netloc = parsed.netloc
                raw_host = parsed.hostname or ""
                idx_h = netloc.rfind(raw_host)
                if idx_h != -1:
                    netloc = netloc[:idx_h] + host + netloc[idx_h + len(raw_host):]
                    cur_url = urllib.parse.urlunparse(parsed._replace(netloc=netloc))
                    cfg_stdin = _build_curl_stdin_config(cur_url) + cur_hdr_cfg
            resolve_args = ["--resolve", f"{host}:{port}:{valid_ip}"] if (valid_ip and not is_ipv4(host)) else []
            proto_redir = "=https" if cur_scheme == "https" else "=http,https"
            cmd = [
                "curl", "-4fsS", "-D", "-",
                "--proto", "=http,https", "--proto-redir", proto_redir,
                "--max-filesize", str(_SUB_MAX_BYTES),
                *resolve_args,
                *iface_args, "-m", "12", "-A", user_agent, "-K", "-",
            ]
            try:
                rc, stdout_txt, stderr_txt = _run_curl_sub_bounded(cmd, cfg_stdin, max_bytes=_SUB_MAX_BYTES + 16384, timeout=15.0)
                if rc != 0:
                    last_err = _sanitize_sub_err(stderr_txt, cur_url) or f"curl код {rc}"
                    break
                code, loc, body = _split_http_headers_and_body(stdout_txt)
                if 300 <= code < 400:
                    if not loc:
                        return False, f"редирект HTTP {code} без Location"
                    next_url = urllib.parse.urljoin(cur_url, loc)
                    next_parsed = urllib.parse.urlparse(next_url.strip())
                    next_scheme = (next_parsed.scheme or "").lower()
                    if cur_scheme == "https" and next_scheme != "https":
                        return False, "Запрещён downgrade HTTPS -> HTTP при редиректе подписки"
                    next_host = (next_parsed.hostname or "").strip().strip("[]").rstrip(".")
                    next_port = next_parsed.port or (443 if next_scheme == "https" else 80)
                    if next_host.lower() != host.lower() or next_port != port:
                        cur_hdr_cfg = ""
                    cur_url = next_url
                    last_err = "слишком много редиректов подписки"
                    continue
                if body:
                    return True, body
                last_err = f"пустой ответ подписки (HTTP {code})"
                break
            except Exception as e:
                last_err = _sanitize_sub_err(e, cur_url)
                break
    return False, last_err or "Не удалось загрузить подписку"


def _filter_stub_nodes(parsed):
    """Отсеивает фейковые vless://-заглушки и инфо-баннеры по remark/UUID/хосту и возвращает (valid_nodes, stub_reason)."""
    if not parsed:
        return [], ""
    stub_reasons = []
    has_stub_words = False
    for p in parsed:
        rem = (p.get("remark") or "").strip()
        rem_low = rem.lower()
        if any(w in rem_low for w in _SUB_STUB_WORDS) or any(w in rem_low for w in _SUB_INFO_WORDS) or rem.lstrip().startswith(_SUB_INFO_PREFIXES):
            has_stub_words = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)

    valid = []
    for p in parsed:
        rem = (p.get("remark") or "").strip()
        rem_low = rem.lower()
        addr = (p.get("address") or "").strip().lower()
        vs = _read_vless_settings(p.get("outbound"))
        uid = vs.get("id") or ""

        is_stub = (
            any(w in rem_low for w in _SUB_STUB_WORDS)
            or any(w in rem_low for w in _SUB_INFO_WORDS)
            or rem.lstrip().startswith(_SUB_INFO_PREFIXES)
        )
        if not is_stub and has_stub_words and (not rem or any(w in rem_low for w in _SUB_STUB_CTX_WORDS)):
            is_stub = True
        if not is_stub and _is_disallowed_vless_host(addr):
            is_stub = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)
        if not is_stub and not _is_valid_vless_uuid(uid):
            is_stub = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)
        if not is_stub:
            valid.append(p)

    reason = "; ".join(stub_reasons[:3]) if stub_reasons else ""
    if not valid and not reason and has_stub_words:
        reason = "подписка вернула заглушку клиента/HWID"
    return valid, reason


def _extract_xray_json_nodes(raw):
    """Извлекает VLESS-узлы из JSON-подписки с отклонением регистронезависимых дублей ключей и защитой от RecursionError."""
    text = (raw or "").strip()
    if not text.startswith(("[", "{")):
        return []
    try:
        data = json.loads(text, object_pairs_hook=_no_ci_dups_hook)
    except (ValueError, RecursionError):
        return []
    items = data if isinstance(data, list) else [data]
    nodes = []
    for entry in items:
        if len(nodes) >= _MAX_NODES_PER_SOURCE:
            break
        if not isinstance(entry, dict):
            continue
        remark = _sanitize_ctrl(entry.get("remarks") or entry.get("remark") or entry.get("name") or "", max_len=64)
        outbounds = entry.get("outbounds")
        if not isinstance(outbounds, list):
            continue
        for ob in outbounds:
            if not isinstance(ob, dict) or str(ob.get("protocol") or "").strip().lower() != "vless":
                continue
            settings = ob.get("settings")
            if not isinstance(settings, dict):
                continue
            if "vnext" in settings:
                vnext = settings.get("vnext")
                if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
                    continue
                vn0 = vnext[0]
                addr = str(vn0.get("address") or "").strip().rstrip(".")
                raw_port = vn0.get("port")
                users = vn0.get("users")
                if not isinstance(users, list) or not users or not isinstance(users[0], dict):
                    continue
                u0 = users[0]
                uid = str(u0.get("id") or "").strip()
                enc = str(u0.get("encryption") or "none")
                raw_flow = u0.get("flow")
                raw_level = u0.get("level")
            else:
                addr = str(settings.get("address") or "").strip().rstrip(".")
                raw_port = settings.get("port")
                uid = str(settings.get("id") or "").strip()
                enc = str(settings.get("encryption") or "none")
                raw_flow = settings.get("flow")
                raw_level = settings.get("level")
            if not addr or _is_disallowed_vless_host(addr):
                continue
            if isinstance(raw_port, bool):
                continue
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                continue
            if not (1 <= port <= 65535):
                continue
            if not _is_valid_vless_uuid(uid):
                continue
            flat_settings = {
                "address": addr,
                "port": port,
                "id": uid,
                "encryption": enc,
            }
            if isinstance(raw_flow, str) and raw_flow:
                flat_settings["flow"] = raw_flow
            if raw_level is not None and not isinstance(raw_level, bool) and isinstance(raw_level, int):
                flat_settings["level"] = raw_level
            try:
                ss = _sanitize_stream_settings(ob)
            except (ValueError, RecursionError):
                continue
            sec = str(ss.get("security") or "none").strip().lower()
            if sec not in ("tls", "reality"):
                continue
            rs = ss.get("realitySettings") if isinstance(ss.get("realitySettings"), dict) else {}
            ts = ss.get("tlsSettings") if isinstance(ss.get("tlsSettings"), dict) else {}
            sni = str(rs.get("serverName") or ts.get("serverName") or addr)
            clean_ob = {
                "protocol": "vless",
                "settings": flat_settings,
                "streamSettings": ss,
            }
            safe_rem = remark or _sanitize_ctrl(ob.get("tag") or "", max_len=64) or "VLESS node"
            nodes.append({"remark": safe_rem, "address": addr, "sni": sni, "outbound": clean_ob})
            break
    return nodes


def _fetch_sub_nodes(url, env):
    """Загружает и парсит подписку; при заглушках или 0 узлах повторяет с заголовками Happ + HWID."""
    hwid = _ai_sub_hwid(env)
    dev_model = str((env or {}).get("XRAY_DEVICE_MODEL") or os.environ.get("XRAY_DEVICE_MODEL") or "Linux").strip() or "Linux"
    happ_headers = {
        "x-hwid": hwid,
        "x-device-os": "Linux",
        "x-ver-os": "6.18",
        "x-device-model": dev_model,
    }
    attempts = (
        ("v2rayN/6.45", None),
        ("Happ", happ_headers),
        ("Happ/2.0.0", happ_headers),
    )
    last_reason = ""
    with _sub_dns_budget(budget_sec=8.0):
        for ua, hdrs in attempts:
            ok_f, raw_or_err = _fetch_sub_text(url, user_agent=ua, extra_headers=hdrs)
            if not ok_f:
                last_reason = f"ошибка загрузки ({raw_or_err})"
                err_low = str(raw_or_err or "").lower()
                if any(marker in err_low for marker in (
                    "запрещён", "запрещен", "не удалось разрешить dns", "dns не вернул",
                    "таймаут загрузки", "некорректный url", "ipv6-адрес подписки",
                    "downgrade", "превышает лимит",
                )):
                    break
                continue
            uris = _decode_vless_links(raw_or_err)
            parsed = [p for p in (_parse_vless_uri(uri) for uri in uris) if p]
            if not parsed:
                parsed = _extract_xray_json_nodes(raw_or_err)
            if not parsed:
                last_reason = "не найдено валидных vless://"
                continue
            valid, stub_reason = _filter_stub_nodes(parsed)
            if valid:
                return True, valid, _redact_sub_secrets(stub_reason, env)
            last_reason = (
                f"заглушка ({_redact_sub_secrets(stub_reason, env)})"
                if stub_reason
                else "только заглушки без рабочих узлов"
            )
    return False, [], _redact_sub_secrets(last_reason or "не удалось загрузить подписку", env)


def _decode_vless_links(raw):
    text = raw.strip()
    if "vless://" not in text:
        compact = re.sub(r"\s+", "", text)
        pad = (-len(compact)) % 4
        if pad:
            compact += "=" * pad
        if (len(compact) * 3) // 4 <= _MAX_DECODED_SUB_BYTES + 1024:
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw_dec = decoder(compact)
                    if len(raw_dec) > _MAX_DECODED_SUB_BYTES:
                        return []
                    decoded = raw_dec.decode("utf-8", errors="ignore")
                    if "vless://" in decoded:
                        text = decoded
                        break
                except Exception:
                    continue
    if len(text.encode("utf-8", errors="ignore")) > _MAX_DECODED_SUB_BYTES:
        return []
    links = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("vless://"):
            links.append(s)
            if len(links) >= _MAX_NODES_PER_SOURCE:
                break
    return links


def _parse_vless_uri(uri):
    try:
        u = urllib.parse.urlparse(uri)
        if u.scheme.lower() != "vless" or not u.username or not u.hostname:
            return None
        if u.port == 0:
            return None
        port = 443 if u.port is None else u.port
    except ValueError:
        return None
    if not (1 <= int(port) <= 65535):
        return None
    host_norm = u.hostname.strip().rstrip(".")
    remark = _sanitize_ctrl(urllib.parse.unquote(u.fragment or ""), max_len=64)
    q = {k: vals[0] for k, vals in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if vals}

    net = q.get("type", "tcp").lower()
    if net not in _ALLOWED_XRAY_NETWORKS:
        return None
    if net == "raw":
        net = "tcp"
    elif net == "splithttp":
        net = "xhttp"
    if _is_disallowed_local_or_private_host(host_norm):
        return None
    sec = q.get("security", "none").lower()
    if sec not in ("tls", "reality"):
        return None

    flat_settings = {
        "address": host_norm,
        "port": int(port),
        "id": urllib.parse.unquote(u.username),
        "encryption": q.get("encryption", "none") or "none",
    }
    if q.get("flow"):
        flat_settings["flow"] = q["flow"]

    stream = {"network": net, "security": sec}
    sni = q.get("sni", "") or q.get("host", "") or host_norm
    fp = q.get("fp", "") or "firefox"

    if sec == "reality":
        r_cfg = {
            "serverName": sni,
            "fingerprint": fp,
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
        }
        if q.get("spx"):
            r_cfg["spiderX"] = q["spx"]
        stream["realitySettings"] = r_cfg
    elif sec == "tls":
        t_cfg = {"serverName": sni, "fingerprint": fp}
        if q.get("alpn"):
            alpn = [x.strip() for x in q["alpn"].split(",") if x.strip()]
            if alpn:
                t_cfg["alpn"] = alpn
        stream["tlsSettings"] = t_cfg

    if net == "grpc":
        g_cfg = {"serviceName": q.get("serviceName", "")}
        if q.get("authority"):
            g_cfg["authority"] = q["authority"]
        if q.get("mode", "").strip().lower() == "multi":
            g_cfg["multiMode"] = True
        stream["grpcSettings"] = g_cfg
    elif net == "tcp" and q.get("headerType", "").strip().lower() == "http":
        raw_path = q.get("path", "/") or "/"
        paths = [p.strip() for p in raw_path.split(",") if p.strip()] or ["/"]
        req_cfg = {"path": paths}
        if q.get("host"):
            hosts = [h.strip() for h in q["host"].split(",") if h.strip()]
            if hosts:
                req_cfg["headers"] = {"Host": hosts}
        stream["tcpSettings"] = {"header": {"type": "http", "request": req_cfg}}
    elif net == "xhttp":
        x_cfg = {"path": q.get("path", "/") or "/", "mode": q.get("mode", "auto") or "auto"}
        if q.get("host"):
            x_cfg["host"] = q["host"]
        raw_extra = q.get("extra", "")
        if isinstance(raw_extra, str) and raw_extra.strip():
            try:
                parsed_extra = json.loads(raw_extra, object_pairs_hook=_no_ci_dups_hook)
            except (ValueError, RecursionError):
                return None
            if not isinstance(parsed_extra, dict):
                return None
            x_cfg["extra"] = parsed_extra
        try:
            stream["xhttpSettings"] = _sanitize_xhttp_settings(x_cfg)
        except (ValueError, RecursionError):
            return None
    elif net == "ws":
        w_cfg = {"path": q.get("path", "/") or "/"}
        if q.get("host"):
            w_cfg["headers"] = {"Host": q["host"]}
        stream["wsSettings"] = w_cfg
    elif net == "httpupgrade":
        h_cfg = {"path": q.get("path", "/") or "/"}
        if q.get("host"):
            h_cfg["host"] = q["host"]
        stream["httpupgradeSettings"] = h_cfg

    stream["sockopt"] = {"mark": 255}
    outbound = {
        "protocol": "vless",
        "settings": flat_settings,
        "streamSettings": stream,
    }
    return {"remark": remark, "address": host_norm, "sni": sni, "outbound": outbound}


def _outbound_cmp_key(ob):
    data = copy.deepcopy(ob)
    _migrate_vless_outbound_vnext_to_flat(data)
    settings = data.get("settings")
    if isinstance(settings, dict) and settings.get("flow") == "":
        settings.pop("flow", None)
    return data


def _node_endpoint_key(node):
    """Возвращает ключ дедупликации эндпоинта (host, port, transport, path/serviceName)."""
    ob = node.get("outbound") or {}
    vs = _read_vless_settings(ob)
    host = str(vs.get("address") or node.get("address") or "").lower().strip()
    try:
        port = int(vs.get("port") or 443)
    except (TypeError, ValueError):
        port = 443
    ss = ob.get("streamSettings") or {}
    net = str(ss.get("network") or "tcp").lower()
    path = ""
    if net == "grpc":
        path = str((ss.get("grpcSettings") or {}).get("serviceName") or "")
    elif net in ("xhttp", "splithttp"):
        path = str((ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}).get("path") or "/")
    elif net == "ws":
        path = str((ss.get("wsSettings") or {}).get("path") or "/")
    elif net == "httpupgrade":
        path = str((ss.get("httpupgradeSettings") or {}).get("path") or "/")
    return (host, port, net, path)


def _node_transport_label(node):
    ss = (node.get("outbound") or {}).get("streamSettings") or {}
    return f"{ss.get('network', 'tcp')}/{ss.get('security', 'none')}"


def _collect_all_sub_jobs(env):
    """Собирает уникальные URL всех подписок (AI_SUB_URL*, включая legacy PL/US/AI и EXTRA_*) с дедупликацией."""
    url_map = {}
    for sub_key, u in _ai_sub_sources(env):
        lbl = _NAMED_SUB_LABELS.get(sub_key, sub_key)
        entry = url_map.setdefault(u, {"url": u, "labels": [], "sub_keys": []})
        if lbl not in entry["labels"]:
            entry["labels"].append(lbl)
        if sub_key not in entry["sub_keys"]:
            entry["sub_keys"].append(sub_key)

    for extra_key, u in _ai_sub_extra_entries(env):
        m = _EXTRA_SUB_KEY_RE.match(extra_key)
        lbl = f"доп#{m.group(1)}" if m else "доп"
        entry = url_map.setdefault(u, {"url": u, "labels": [], "sub_keys": []})
        if lbl not in entry["labels"]:
            entry["labels"].append(lbl)
        if extra_key not in entry["sub_keys"]:
            entry["sub_keys"].append(extra_key)

    jobs = []
    for entry in url_map.values():
        entry["src_label"] = "/".join(entry["labels"])
        entry["primary_key"] = entry["sub_keys"][0]
        jobs.append(entry)
    return jobs


def _compute_sub_fingerprint(nodes):
    """Вычисляет детерминированный SHA256-отпечаток уникальных эндпоинтов из списка валидных узлов."""
    items = set()
    for n in nodes or []:
        host, port, net, path = _node_endpoint_key(n)
        if not host:
            continue
        sni = str(n.get("sni") or "").lower().strip()
        items.add(f"{host}:{port}|{net}|{path}|{sni}")
    sorted_items = sorted(items)
    payload = json.dumps(sorted_items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), len(sorted_items)


def _load_sub_fingerprint():
    if not os.path.exists(AI_SUB_FP_FILE):
        return {}
    try:
        with open(AI_SUB_FP_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_sub_fingerprint(fp_hash, count):
    try:
        payload = {"hash": str(fp_hash), "count": int(count), "ts": int(time.time())}
        _atomic_write(AI_SUB_FP_FILE, json.dumps(payload, ensure_ascii=False) + N, mode=0o644, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[sub_fp] Ошибка сохранения {AI_SUB_FP_FILE}: {e}\n")


def _save_sub_fingerprint_if_changed(fp_hash, count):
    """Сохраняет ai-sub-fp.json только при реальном изменении hash или count."""
    old = _load_sub_fingerprint()
    old_hash = str(old.get("hash") or "")
    try:
        old_count = int(old.get("count") or 0)
    except (TypeError, ValueError):
        old_count = 0
    if str(fp_hash) != old_hash or int(count) != old_count:
        _save_sub_fingerprint(fp_hash, count)
    return old_hash, old_count


def refresh_sub_fingerprint(env=None):
    """Загружает подписки без запуска Xray и сравнивает отпечаток состава серверов с сохранённым."""
    env = env if env is not None else load_env_file(AI_SUB_ENV)
    jobs = _collect_all_sub_jobs(env)
    if not jobs:
        return False, False, 0, 0, "Подписки не настроены"
    all_valid = []
    fetch_errors = []
    for job in jobs:
        ok_f, valid_nodes, _ = _fetch_sub_nodes(job["url"], env)
        if ok_f and valid_nodes:
            all_valid.extend(valid_nodes)
        else:
            fetch_errors.append(job["src_label"])
    if not all_valid:
        return False, False, 0, 0, "Не удалось загрузить ни одну подписку"
    new_hash, new_count = _compute_sub_fingerprint(all_valid)
    if fetch_errors:
        old = _load_sub_fingerprint()
        old_hash = str(old.get("hash") or "")
        try:
            old_count = int(old.get("count") or 0)
        except (TypeError, ValueError):
            old_count = 0
        return True, False, old_count, new_count, f"Частичный сбой: {', '.join(fetch_errors)}"
    with _ai_sub_file_lock():
        old_hash, old_count = _save_sub_fingerprint_if_changed(new_hash, new_count)
    if not old_hash:
        return True, False, 0, new_count, ""
    return True, (old_hash != new_hash), old_count, new_count, ""


_LIMITED_NODE_RE = re.compile(r"(?:бел\w*\s+спис|whitelist|\bwl\b|(?<!без)лимит|\blimit\b)", re.I)


def is_limited_node(remark):
    """Определяет лимитный узел («Белые списки», WL, limit) по remark."""
    return bool(_LIMITED_NODE_RE.search(str(remark or "").strip()))


def ai_best_meta():
    """Читает метаданные слота best из /etc/wireguard/ai-best-meta.json (без секретов)."""
    if not os.path.exists(AI_BEST_META_FILE):
        return {}
    try:
        with open(AI_BEST_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict) or not data:
                return {}
            if not isinstance(data.get("limited"), bool):
                data["limited"] = is_limited_node(data.get("remark") or "")
            return data
    except Exception:
        return {}


def ai_best_is_limited():
    """Возвращает True, если активный узел best помечен как лимитный."""
    meta = ai_best_meta()
    return bool(meta.get("limited")) if meta else False


def ai_tg_meta():
    """Читает метаданные слотов tg1/tg2 из /etc/wireguard/ai-tg-meta.json (без секретов)."""
    if not os.path.exists(AI_TG_META_FILE):
        return {}
    try:
        with open(AI_TG_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        src = data.get("nodes") if isinstance(data.get("nodes"), dict) else data
        res = {}
        for tg_tag in TG_NODE_TAGS:
            entry = src.get(tg_tag)
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            rem = str(item.get("remark") or "").strip()
            if not rem:
                continue
            item["remark"] = rem
            if not isinstance(item.get("limited"), bool):
                item["limited"] = is_limited_node(rem)
            res[tg_tag] = item
        return res
    except Exception:
        return {}


def _build_tg_meta_payload(tg_candidates):
    payload = {"updated_at": int(time.time())}
    for tg_tag, item in zip(TG_NODE_TAGS, tg_candidates):
        rem = str(item.get("remark") or tg_tag).strip()
        lim = item["limited"] if isinstance(item.get("limited"), bool) else is_limited_node(rem)
        payload[tg_tag] = {
            "remark": rem,
            "sub_key": str(item.get("sub_key") or "").strip(),
            "src_label": str(item.get("src_label") or "").strip(),
            "transport": str(item.get("transport") or "").strip(),
            "limited": bool(lim),
        }
    return payload


def ai_best_exists():
    """Проверяет, есть ли настроенный (не шаблонный) outbound с тегом 'best' в /etc/xray/config.json."""
    if not os.path.exists(XRAY_CFG):
        return False
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            return False
        outbounds = cfg.get("outbounds", [])
        if not isinstance(outbounds, list):
            return False
        best_ob = next((ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag") == "best"), None)
        if best_ob is None:
            return False
        return _is_xray_outbound_configured(best_ob)
    except Exception:
        return False


def ai_best_label():
    """Возвращает короткое имя выбранного узла best для меню."""
    rem = str(ai_best_meta().get("remark") or "").strip()
    return rem or "Найденный"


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


def _detect_node_country_code(remark):
    """Извлекает 2-буквенный ISO-код страны из флага или названия узла (без IP/секретов)."""
    rem = str(remark or "").strip()
    if not rem:
        return ""
    m_flag = _FLAG_EMOJI_RE.search(rem)
    if m_flag:
        pair = m_flag.group(1)
        return "".join(chr(ord(ch) - 0x1F1E6 + ord("A")) for ch in pair)
    for iso, pat in _COUNTRY_NAME_PATTERNS:
        if re.search(pat, rem, re.I):
            return iso
    m_iso = _NO_YT_ISO_RE.search(rem)
    if m_iso:
        return m_iso.group(1).upper()
    return ""


def _is_no_yt_ads_country(remark):
    """Возвращает True, если страна узла входит в список стран без рекламы YouTube."""
    return _detect_node_country_code(remark) in _NO_YT_ADS_COUNTRY_CODES


def ai_fast_meta():
    """Читает метаданные слота fast из /etc/wireguard/ai-fast-meta.json (без секретов)."""
    if not os.path.exists(AI_FAST_META_FILE):
        return {}
    try:
        with open(AI_FAST_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not data:
            return {}
        if not isinstance(data.get("limited"), bool):
            data["limited"] = is_limited_node(data.get("remark") or "")
        return data
    except Exception:
        return {}


_XRAY_PLACEHOLDER_RE = re.compile(r"(?:\bYOUR_[A-Z0-9_]*|\bCHANGE_ME|<[^>]+>)", re.IGNORECASE)
_XRAY_PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")


def _is_placeholder_xray_addr(addr):
    s = str(addr or "").strip()
    if not s or _XRAY_PLACEHOLDER_RE.search(s):
        return True
    low = s.lower().strip("[]").rstrip(".")
    return low in _XRAY_PLACEHOLDER_DOMAINS or any(low.endswith("." + d) for d in _XRAY_PLACEHOLDER_DOMAINS)


def _is_placeholder_xray_id(uid):
    s = str(uid or "").strip()
    if not s or _XRAY_PLACEHOLDER_RE.search(s):
        return True
    return s.lower() == "00000000-0000-0000-0000-000000000000"


def _is_xray_outbound_configured(ob):
    """Возвращает True, если outbound задан и не содержит шаблонных плейсхолдеров (flat settings или legacy vnext)."""
    if not isinstance(ob, dict):
        return False
    settings = ob.get("settings")
    if not isinstance(settings, dict):
        return False
    proto = str(ob.get("protocol") or "").strip().lower()
    if proto == "vless":
        vs = _read_vless_settings(ob)
        if _is_placeholder_xray_addr(vs.get("address")):
            return False
        if _is_placeholder_xray_id(vs.get("id")):
            return False
        return True
    if "vnext" in settings and not ("address" in settings or "id" in settings):
        vs = _read_vless_settings(ob)
        if _is_placeholder_xray_addr(vs.get("address")):
            return False
        if _is_placeholder_xray_id(vs.get("id")):
            return False
        return True
    return bool(proto)


def ai_fast_exists():
    """Проверяет, есть ли настроенный (не шаблонный) outbound с тегом 'fast' в /etc/xray/config.json (None при ошибке чтения/битом JSON)."""
    if not os.path.exists(XRAY_CFG):
        return False
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            return None
        outbounds = cfg.get("outbounds", [])
        if not isinstance(outbounds, list):
            return None
        fast_ob = next((ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag") == FAST_NODE_TAG), None)
        if fast_ob is None:
            return False
        return _is_xray_outbound_configured(fast_ob)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    except Exception:
        return None


def ai_fast_is_limited():
    """Возвращает True, если активный узел fast помечен как лимитный."""
    meta = ai_fast_meta()
    return bool(meta.get("limited")) if meta else False


def ai_fast_label():
    """Возвращает короткое имя выбранного узла fast для меню и алертов."""
    rem = str(ai_fast_meta().get("remark") or "").strip()
    return rem or "fast"


def ai_fast_summary():
    """Возвращает краткую сводку слота fast (название, пинг, скорость, лимит)."""
    exists = ai_fast_exists()
    if exists is None:
        return "ошибка чтения config.json"
    if not exists:
        return "не выбран (fallback на best)"
    meta = ai_fast_meta()
    rem = str(meta.get("remark") or "fast").strip()[:28]
    parts = []
    if meta.get("ms"):
        try:
            ms_v = int(meta["ms"])
            if ms_v > 0:
                parts.append(f"{ms_v} мс")
        except (TypeError, ValueError):
            pass
    if meta.get("mbps"):
        try:
            mb_v = float(meta["mbps"])
            if mb_v > 0:
                parts.append(f"{mb_v:.1f} Мбит/с")
        except (TypeError, ValueError):
            pass
    lim = " ⚠️ лимит" if meta.get("limited") else ""
    extra = f" ({', '.join(parts)})" if parts else ""
    return f"{rem}{extra}{lim}"


_probe_lock_tls = threading.local()


def _format_xray_test_err(stderr_text, stdout_text="", max_len=400):
    """Убирает баннер Xray и строку Reading config, возвращая информативный хвост ошибки."""
    combined = N.join(part for part in (str(stderr_text or "").strip(), str(stdout_text or "").strip()) if part)
    lines = []
    for raw_ln in combined.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        low = ln.lower()
        if low.startswith("xray ") or low.startswith("a unified platform for anti-censorship"):
            continue
        if "infra/conf/serial: reading config:" in low:
            continue
        lines.append(ln)
    err_lines = [ln for ln in lines if any(k in ln.lower() for k in ("failed", "error", "illegal", "invalid"))]
    chosen = err_lines if err_lines else lines
    text = _redact_sub_secrets(" | ".join(chosen) if chosen else combined)
    if len(text) > max_len:
        return "…" + text[-(max_len - 1):]
    return text


def _validate_xray_cfg_text(cfg_text):
    """Проверяет JSON-конфиг Xray через xray run -test во временном файле в /run под _ai_probe_lock."""
    def _do_validate():
        target_dir = _probe_tmp_dir()
        fd, tmp_cfg = tempfile.mkstemp(prefix="xray-probe-chk-", suffix=".json", dir=target_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = None
                if hasattr(os, "fchmod"):
                    os.fchmod(f.fileno(), 0o600)
                if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                    os.fchown(f.fileno(), 0, 0)
                f.write(cfg_text)
            env = _sanitized_subprocess_env({"GOMEMLIMIT": get_xray_temp_gomemlimit()})
            chk = sp.run([XRAY_BIN, "run", "-test", "-format", "json", "-c", tmp_cfg], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15, env=env)
            if chk.returncode != 0:
                return False, _format_xray_test_err(chk.stderr, chk.stdout)
            return True, ""
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_cfg)
            except OSError:
                pass

    if getattr(_probe_lock_tls, "held", False):
        return _do_validate()
    with _ai_probe_lock:
        return _do_validate()


def _filter_valid_xray_batch(batch_items):
    """Проверяет пачку outbounds через xray run -test под _ai_probe_lock; при ошибке отсеивает битые бинарным поиском O(log N)."""
    if not batch_items:
        return []

    def _test_list(sub_items):
        obs = [_sanitize_outbound(item["node"]["outbound"], tag=f"t{i}") for i, item in enumerate(sub_items)]
        cfg = {
            "log": {"loglevel": "none", "access": "none"},
            "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": 19999, "protocol": "socks", "settings": {"auth": "noauth"}}],
            "outbounds": obs,
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": ["in0"], "outboundTag": "t0"}]},
        }
        ok, _ = _validate_xray_cfg_text(json.dumps(cfg, ensure_ascii=False))
        return ok

    def _collect(sub_items):
        if not sub_items:
            return []
        if _test_list(sub_items):
            return list(sub_items)
        if len(sub_items) == 1:
            return []
        mid = len(sub_items) // 2
        return _collect(sub_items[:mid]) + _collect(sub_items[mid:])

    with _ai_probe_lock:
        prev = getattr(_probe_lock_tls, "held", False)
        _probe_lock_tls.held = True
        try:
            return _collect(batch_items)
        finally:
            _probe_lock_tls.held = prev


def _select_tg_candidates(tg_pool, limit=2, avoid_hosts=None):
    """Выбирает до limit живых TG-узлов: строго безлимитные с разными хостами, иначе фолбэк на лимитные."""
    if not tg_pool:
        return []
    unlimited = [c for c in tg_pool if not c.get("limited")]
    source = unlimited if unlimited else [c for c in tg_pool if c.get("limited")]
    ordered = sorted(source, key=lambda c: int(c.get("tg_ms") or 99999))
    avoid = {str(h).strip().lower() for h in (avoid_hosts or ()) if str(h).strip()}
    chosen = []
    seen_hosts = set()
    for pass_avoid in (True, False):
        for cand in ordered:
            if len(chosen) >= limit:
                break
            host = str(cand.get("address") or "").strip().lower()
            if not host:
                vs = _read_vless_settings(cand.get("outbound"))
                host = str(vs.get("address") or "").strip().lower()
            if host and host in seen_hosts:
                continue
            if pass_avoid and host and host in avoid:
                continue
            if host:
                seen_hosts.add(host)
            entry = dict(cand)
            entry["tag"] = TG_NODE_TAGS[len(chosen)]
            chosen.append(entry)
        if len(chosen) >= limit or not avoid:
            break
    return chosen


def _cand_host(item_or_cand):
    """Извлекает адрес хоста (address) узла в нижнем регистре."""
    if not isinstance(item_or_cand, dict):
        return ""
    node = item_or_cand.get("node") if isinstance(item_or_cand.get("node"), dict) else item_or_cand
    host = str(node.get("address") or "").strip().lower()
    if not host:
        vs = _read_vless_settings(node.get("outbound"))
        host = str(vs.get("address") or "").strip().lower()
    return host


def _collect_scan_candidates():
    """Загружает подписки, фильтрует страны, дедуплицирует узлы и сохраняет отпечаток."""
    env = load_env_file(AI_SUB_ENV)
    jobs = _collect_all_sub_jobs(env)
    if not jobs:
        return False, {"err": "Подписки не настроены. Задай URL командой «подписка ...» или «подписка доп ...»."}

    all_valid_nodes = []
    fetch_errors = []
    dedup = {}
    total_valid = 0
    skipped_country = 0

    if len(jobs) > 1:
        fetched = []
        for j in jobs:
            fetched.append(_fetch_sub_nodes(j["url"], env))
    else:
        fetched = [_fetch_sub_nodes(j["url"], env) for j in jobs]

    for job, (ok_f, valid_nodes, note) in zip(jobs, fetched):
        if not ok_f:
            fetch_errors.append(f"{job['src_label']}: {note}")
            continue
        all_valid_nodes.extend(valid_nodes)
        total_valid += len(valid_nodes)
        for node in valid_nodes:
            rem = (node.get("remark") or "").strip()
            if _SUB_BAD_COUNTRY_RE.search(rem):
                skipped_country += 1
                continue
            k = _node_endpoint_key(node)
            if k not in dedup:
                dedup[k] = {
                    "node": node,
                    "src_label": job["src_label"],
                    "sub_key": job["primary_key"],
                }
            else:
                prev_lbl = dedup[k]["src_label"]
                if job["src_label"] not in prev_lbl.split(", "):
                    dedup[k]["src_label"] = f"{prev_lbl}, {job['src_label']}"

    if not all_valid_nodes:
        err = "; ".join(fetch_errors) or "Не удалось загрузить ни одну подписку"
        return False, {"err": err}

    if not fetch_errors:
        fp_hash, fp_cnt = _compute_sub_fingerprint(all_valid_nodes)
        with _ai_sub_file_lock():
            _save_sub_fingerprint_if_changed(fp_hash, fp_cnt)

    candidates = list(dedup.values())
    if not candidates:
        return False, {"err": f"После фильтра стран из {total_valid} записей не осталось кандидатов."}

    return True, {
        "candidates": candidates,
        "total_valid": total_valid,
        "skipped_country": skipped_country,
        "fetch_errors": fetch_errors,
    }


def _curl_speed_probe(url=_FAST_SPEED_URL, proxy_url=None, max_time=_FAST_SPEED_MAX_SEC):
    """Потоковый замер скорости загрузки через curl (-o /dev/null) без буферизации в Python."""
    cmd = [
        "curl", "-4", "-sSL", "-o", "/dev/null",
        "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
        "--max-time", str(max_time),
        "-A", _PROBE_UA,
        "-w", "%{http_code} %{speed_download} %{time_starttransfer}",
    ]
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    cmd.append(url)
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, errors="replace", timeout=max_time + 3)
        raw = (res.stdout or "").strip().split()
    except Exception:
        return 0.0, "000", 0
    if not raw:
        return 0.0, "000", 0
    code = raw[0] if raw[0].isdigit() else "000"
    bps = 0.0
    ttfb_ms = 0
    if len(raw) >= 2:
        try:
            bps = float(raw[1])
        except ValueError:
            bps = 0.0
    if len(raw) >= 3:
        try:
            ttfb_ms = round(float(raw[2]) * 1000)
        except ValueError:
            ttfb_ms = 0
    # Код 28 (max-time reached) нормален для потокового теста, если HTTP 200 и байты качались
    if code != "200" or bps <= 0.0:
        return 0.0, code, ttfb_ms
    return round(bps * 8.0 / 1e6, 2), code, ttfb_ms


def _select_best_fast_candidate(tested):
    """Выбирает лучший узел fast: not limited -> no-YT-ads (>=15 Мбит/с или >=60% лидера, <350 мс) -> макс. скорость."""
    valid = [c for c in (tested or []) if float(c.get("mbps") or 0.0) > 0.1]
    if not valid:
        return None
    unlim = [c for c in valid if not c.get("limited")]
    pool = unlim if unlim else valid
    max_mbps = max(float(c.get("mbps") or 0.0) for c in pool)
    no_ads_ok = [
        c for c in pool
        if c.get("no_yt_ads")
        and 0 < int(c.get("ms") or 0) < _FAST_NO_ADS_MAX_MS
        and (
            float(c.get("mbps") or 0.0) >= _FAST_NO_ADS_MIN_MBPS
            or float(c.get("mbps") or 0.0) >= _FAST_NO_ADS_RATIO * max_mbps
        )
    ]
    chosen_pool = no_ads_ok if no_ads_ok else pool
    return max(chosen_pool, key=lambda c: (float(c.get("mbps") or 0.0), -int(c.get("ms") or 99999)))


def _probe_fast_outbound_alive_unlocked(timeout=4):
    """Проверяет живой ли текущий outbound fast через временный xray (при уже взятом _ai_probe_lock)."""
    if not os.path.exists(XRAY_CFG):
        return False
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return False
    fast_ob = next((ob for ob in cfg.get("outbounds", []) if isinstance(ob, dict) and ob.get("tag") == FAST_NODE_TAG), None)
    if not fast_ob:
        return False
    cleanup_stale_probe_files(min_age_sec=300)
    proc = None
    tmp_cfg = None
    try:
        proc, tmp_cfg, node_ports = _start_temp_xray([_sanitize_outbound(fast_ob, tag=FAST_NODE_TAG)], gomemlimit=get_xray_temp_gomemlimit())
        if proc.poll() is not None or not node_ports:
            return False
        proxy_url = f"socks5h://127.0.0.1:{node_ports[0][1]}"
        cf_code, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=proxy_url, timeout=timeout)
        return cf_code in ("200", "204")
    except (ValueError, RecursionError, OSError):
        return False
    finally:
        _stop_temp_xray(proc, tmp_cfg)


def _probe_fast_outbound_alive(timeout=4):
    """Проверяет живой ли текущий outbound fast через временный xray."""
    with _ai_probe_lock:
        return _probe_fast_outbound_alive_unlocked(timeout=timeout)


def ai_fast_needs_refresh(retries=2, retry_delay=5.0, sleep_fn=time.sleep):
    """Возвращает True, если слот fast отсутствует, лимитный или не отвечает после retries проб."""
    if not os.path.exists(XRAY_CFG):
        return False
    exists = ai_fast_exists()
    if exists is None:
        return False
    if not exists:
        return True
    if ai_fast_is_limited():
        return True
    attempts = max(1, int(retries))
    for i in range(attempts):
        if _probe_fast_outbound_alive(timeout=4):
            return False
        if i + 1 < attempts and retry_delay and retry_delay > 0:
            sleep_fn(retry_delay)
    return True


def _probe_outbound_tag_temp_unlocked(tag, timeout=5):
    """Проверяет конкретный outbound (fast/best) через временный xray (при уже взятом _ai_probe_lock)."""
    if not os.path.exists(XRAY_CFG):
        return False
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return False
    ob = next(
        (
            o for o in cfg.get("outbounds", [])
            if isinstance(o, dict) and o.get("tag") == tag and o.get("protocol") not in ("blackhole", "freedom")
        ),
        None,
    )
    if ob is None:
        return False
    cleanup_stale_probe_files(min_age_sec=300)
    proc = None
    tmp_cfg = None
    try:
        proc, tmp_cfg, node_ports = _start_temp_xray([_sanitize_outbound(ob, tag=tag)], gomemlimit=get_xray_temp_gomemlimit())
        if proc.poll() is not None or not node_ports:
            return False
        _, port = node_ports[0]
        cf_code, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=f"socks5h://127.0.0.1:{port}", timeout=timeout)
        return cf_code in ("200", "204")
    except Exception:
        return False
    finally:
        _stop_temp_xray(proc, tmp_cfg)


def _probe_outbound_tag_temp(tag, timeout=5):
    """Проверяет конкретный outbound (fast/best) через временный xray под _ai_probe_lock."""
    with _ai_probe_lock:
        return _probe_outbound_tag_temp_unlocked(tag, timeout=timeout)


def xray_all_candidate_ready(timeout=5, non_blocking_probe=False):
    """Проверяет, есть ли живой Xray-узел (fast, с откатом на best) для безопасного авто-failover (без TOCTOU)."""
    if non_blocking_probe:
        with _try_ai_probe_file_lock() as got_lock:
            if not got_lock:
                if ai_service_active():
                    if ai_fast_exists():
                        cf_fast, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=AI_FAST_SOCKS, timeout=timeout)
                        if cf_fast in ("200", "204"):
                            return True
                    if ai_best_exists():
                        cf_best, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=AI_SOCKS, timeout=timeout)
                        if cf_best in ("200", "204"):
                            return True
                return False
            if ai_fast_exists() and _probe_fast_outbound_alive_unlocked(timeout=timeout):
                return True
            if ai_best_exists():
                if ai_service_active():
                    cf_code, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=AI_SOCKS, timeout=timeout)
                    if cf_code in ("200", "204"):
                        return True
                else:
                    return _probe_outbound_tag_temp_unlocked("best", timeout=timeout)
            return False
    if ai_fast_exists() and _probe_fast_outbound_alive(timeout=timeout):
        return True
    if ai_best_exists():
        if ai_service_active():
            cf_code, _, _ = _curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=AI_SOCKS, timeout=timeout)
            if cf_code in ("200", "204"):
                return True
        else:
            return _probe_outbound_tag_temp("best", timeout=timeout)
    return False


def _install_fast_outbound(chosen):
    """Атомарно записывает outbound fast в config.json и метаданные в ai-fast-meta.json."""
    fast_ob = _sanitize_outbound(chosen["outbound"], tag=FAST_NODE_TAG)
    meta = {
        "remark": str(chosen.get("remark") or "fast").strip(),
        "country": str(chosen.get("country") or ""),
        "sub_key": str(chosen.get("sub_key") or "").strip(),
        "src_label": str(chosen.get("src_label") or "").strip(),
        "transport": str(chosen.get("transport") or "").strip(),
        "limited": bool(chosen.get("limited")),
        "no_yt_ads": bool(chosen.get("no_yt_ads")),
        "ms": int(chosen.get("ms") or 0),
        "mbps": round(float(chosen.get("mbps") or 0.0), 2),
        "updated_at": int(time.time()),
    }
    with ai_node_file_lock():
        if not os.path.exists(XRAY_CFG):
            return False, f"Не найден {XRAY_CFG}"
        try:
            with open(XRAY_CFG, encoding="utf-8") as f:
                old_text = f.read()
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {XRAY_CFG}: {e}"
        new_cfg = copy.deepcopy(cfg)
        outbounds = list(new_cfg.get("outbounds", []))
        new_outbounds = []
        replaced = False
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == FAST_NODE_TAG:
                new_outbounds.append(fast_ob)
                replaced = True
            else:
                new_outbounds.append(ob)
        if not replaced:
            ins_idx = next((i for i, ob in enumerate(new_outbounds) if isinstance(ob, dict) and ob.get("tag") == "wg-direct"), len(new_outbounds))
            new_outbounds.insert(ins_idx, fast_ob)
        new_cfg["outbounds"] = new_outbounds
        _ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + N
        ok_app, err_app = _apply_xray_cfg_unlocked(old_text, new_text)
        if not ok_app:
            return False, err_app
        try:
            _atomic_write(AI_FAST_META_FILE, json.dumps(meta, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
        except Exception as meta_e:
            try:
                _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except Exception as rb_e:
                sys.stderr.write(f"[install_fast] Ошибка отката config.json при сбое meta: {rb_e}\n")
            return False, f"Сбой записи метаданных fast (выполнен откат): {_redact_sub_secrets(meta_e)}"
    return True, meta


def ai_scan_fast_node(progress_cb=None, stage1_timeout=3, speed_timeout=_FAST_SPEED_MAX_SEC, batch_size=12, top_n=5, connect_timeout=2, max_workers=6):
    """Двухэтапный подбор быстрого безлимитного узла fast (RTT+YT -> потоковый тест скорости)."""
    if not _ai_scan_lock.acquire(blocking=False):
        return False, {"busy": True, "err": "Сканирование узлов уже выполняется, подождите..."}
    t0 = time.monotonic()
    try:
        with _ai_probe_lock:
            cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _collect_scan_candidates()
        if not ok_c:
            return False, col

        all_cands = col["candidates"]
        unlimited = [it for it in all_cands if not is_limited_node((it.get("node") or {}).get("remark") or "")]
        # Жёсткий приоритет безлимитных: лимитные берём только если безлимитных 0
        pool_cands = unlimited if unlimited else all_cands
        used_limited_fallback = not bool(unlimited)

        total = len(pool_cands)
        tested = 0
        stage1_ok = []
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(6, int(max_workers)))

        def _rank_key(cand):
            gpt_score = 2 if cand["chatgpt_ok"] else (1 if cand.get("chatgpt_status") == "cf" else 0)
            score = gpt_score + (1 if cand["claude_ok"] else 0)
            return (bool(cand.get("limited")), 0 if cand.get("google_ok") else 1, -score, int(cand.get("ms") or 99999))

        for start in range(0, total, batch_size):
            raw_batch = pool_cands[start:start + batch_size]
            valid_batch = _filter_valid_xray_batch(raw_batch)
            if not valid_batch:
                tested += len(raw_batch)
                if progress_cb:
                    progress_cb("stage1", tested, total, len(stage1_ok))
                continue

            batch_obs = []
            meta_by_tag = {}
            for idx, item in enumerate(valid_batch):
                tag = f"f{start + idx}"
                batch_obs.append(_sanitize_outbound(item["node"]["outbound"], tag=tag))
                meta_by_tag[tag] = item

            with _ai_probe_lock:
                proc, tmp_cfg, node_ports = _start_temp_xray(batch_obs, gomemlimit=get_xray_temp_gomemlimit())
                try:
                    if proc.poll() is None:
                        def _stage1_one(np_item):
                            t, p = np_item
                            proxy_url = f"socks5h://127.0.0.1:{p}"
                            cf_code, _, cf_ms = _curl_head_probe(
                                "https://cp.cloudflare.com/generate_204",
                                proxy_url=proxy_url,
                                timeout=stage1_timeout,
                                connect_timeout=connect_timeout,
                            )
                            if cf_code not in ("200", "204"):
                                return t, False, 0
                            yt_code, _, yt_ms = _curl_head_probe(
                                "https://www.youtube.com/generate_204",
                                proxy_url=proxy_url,
                                timeout=stage1_timeout,
                                connect_timeout=connect_timeout,
                            )
                            if yt_code not in ("200", "204", "301", "302"):
                                return t, False, 0
                            rtt = round((cf_ms + yt_ms) / 2) if (cf_ms and yt_ms) else (yt_ms or cf_ms)
                            return t, True, rtt

                        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                            for t, ok1, rtt in pool.map(_stage1_one, node_ports):
                                if not ok1:
                                    continue
                                item = meta_by_tag[t]
                                node = item["node"]
                                rem = (node.get("remark") or "VLESS node").strip()
                                stage1_ok.append({
                                    "remark": rem,
                                    "country": _detect_node_country_code(rem),
                                    "no_yt_ads": _is_no_yt_ads_country(rem),
                                    "limited": is_limited_node(rem),
                                    "sub_key": item["sub_key"],
                                    "src_label": item["src_label"],
                                    "transport": _node_transport_label(node),
                                    "ms": int(rtt or 0),
                                    "outbound": _sanitize_outbound(node["outbound"]),
                                })
                finally:
                    _stop_temp_xray(proc, tmp_cfg)

            tested += len(raw_batch)
            if progress_cb:
                progress_cb("stage1", tested, total, len(stage1_ok))

        if not stage1_ok:
            return False, {"err": "На этапе 1 ни один кандидат не прошёл проверку Cloudflare + YouTube."}

        stage1_ok.sort(key=lambda c: (bool(c.get("limited")), int(c.get("ms") or 99999)))
        shortlist = list(stage1_ok[:max(1, int(top_n))])
        seen_keys = {c["remark"] + "|" + c.get("sub_key", "") for c in shortlist}
        no_ads_extra = [
            c for c in stage1_ok
            if c.get("no_yt_ads") and (c["remark"] + "|" + c.get("sub_key", "")) not in seen_keys
        ][:2]
        shortlist.extend(no_ads_extra)

        speed_obs = [_sanitize_outbound(c["outbound"], tag=f"sp{i}") for i, c in enumerate(shortlist)]
        speed_results = []
        with _ai_probe_lock:
            proc, tmp_cfg, node_ports = _start_temp_xray(speed_obs, gomemlimit=get_xray_temp_gomemlimit())
            try:
                if proc.poll() is None:
                    for idx, (_, port) in enumerate(node_ports):
                        cand = dict(shortlist[idx])
                        proxy_url = f"socks5h://127.0.0.1:{port}"
                        mbps, sp_code, _ = _curl_speed_probe(
                            _FAST_SPEED_URL,
                            proxy_url=proxy_url,
                            max_time=speed_timeout,
                        )
                        cand["mbps"] = mbps
                        cand["speed_code"] = sp_code
                        speed_results.append(cand)
                        if progress_cb:
                            progress_cb("stage2", idx + 1, len(node_ports), len([x for x in speed_results if x["mbps"] > 0]))
            finally:
                _stop_temp_xray(proc, tmp_cfg)

        chosen = _select_best_fast_candidate(speed_results)
        if not chosen:
            return False, {"err": "Замер скорости не прошёл ни на одном из лучших кандидатов."}

        ok_inst, meta_or_err = _install_fast_outbound(chosen)
        if not ok_inst:
            return False, {"err": f"Не удалось установить слот fast: {meta_or_err}"}

        return True, {
            "chosen": meta_or_err,
            "tested_stage1": total,
            "passed_stage1": len(stage1_ok),
            "tested_stage2": len(speed_results),
            "used_limited_fallback": used_limited_fallback,
            "elapsed": round(time.monotonic() - t0, 1),
            "shortlist": [
                {k: v for k, v in c.items() if k != "outbound"}
                for c in sorted(speed_results, key=lambda x: (-float(x.get("mbps") or 0.0), int(x.get("ms") or 99999)))
            ],
        }
    finally:
        _ai_scan_lock.release()


def ai_scan_nodes(progress_cb=None, timeout=4, batch_size=12, connect_timeout=2, max_workers=6):
    """Сканирует уникальные валидные узлы подписок и сохраняет топ-5 ИИ (clean + partial fallback) и до 2 TG-кандидатов в /run."""
    if not _ai_scan_lock.acquire(blocking=False):
        return False, {"busy": True, "err": "Сканирование узлов уже выполняется, подождите..."}
    try:
        with _ai_probe_lock:
            cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _collect_scan_candidates()
        if not ok_c:
            return False, col

        candidates = col["candidates"]
        total_valid = col["total_valid"]
        skipped_country = col["skipped_country"]
        fetch_errors = col["fetch_errors"]

        total = len(candidates)
        tested = 0
        ai_pool = []
        clean_count = 0
        partial_count = 0
        tg_pool = []
        alt_only_count = 0
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(6, int(max_workers)))
        timeout = max(1, int(timeout))
        tg_timeout = min(4, timeout)

        def _rank_key(cand):
            gpt_score = 2 if cand["chatgpt_ok"] else (1 if cand.get("chatgpt_status") == "cf" else 0)
            score = gpt_score + (1 if cand["claude_ok"] else 0)
            return (bool(cand.get("limited")), 0 if cand.get("google_ok") else 1, -score, int(cand.get("ms") or 99999))

        for start in range(0, total, batch_size):
            raw_batch = candidates[start:start + batch_size]
            valid_batch = _filter_valid_xray_batch(raw_batch)
            if not valid_batch:
                tested += len(raw_batch)
                if progress_cb:
                    progress_cb(tested, total, len(ai_pool))
                continue

            batch_obs = []
            meta_by_tag = {}
            for idx, item in enumerate(valid_batch):
                tag = f"s{start + idx}"
                batch_obs.append(_sanitize_outbound(item["node"]["outbound"], tag=tag))
                meta_by_tag[tag] = item

            with _ai_probe_lock:
                proc, tmp_cfg, node_ports = _start_temp_xray(batch_obs, gomemlimit=get_xray_temp_gomemlimit())
                try:
                    if proc.poll() is None:
                        def _scan_one(np_item):
                            t, p = np_item
                            proxy_url = f"socks5h://127.0.0.1:{p}"
                            q = probe_node_quality(
                                proxy_url=proxy_url,
                                timeout=timeout,
                                attempts=1,
                                check_chatgpt=True,
                                check_claude=True,
                                connect_timeout=connect_timeout,
                                fail_fast=True,
                            )
                            tg_res = {"ok": False, "code": "000", "ms": 0}
                            if q.get("reach_count", 0) > 0:
                                tg_code, _, tg_ms = _curl_head_probe(
                                    "https://api.telegram.org/",
                                    proxy_url=proxy_url,
                                    timeout=tg_timeout,
                                    connect_timeout=connect_timeout,
                                )
                                tg_res = {
                                    "ok": _is_tg_probe_code_ok(tg_code),
                                    "code": tg_code,
                                    "ms": tg_ms,
                                }
                            return t, q, tg_res

                        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                            for t, q, tg_res in pool.map(_scan_one, node_ports):
                                item = meta_by_tag[t]
                                node = item["node"]
                                rem = (node.get("remark") or "VLESS node").strip()
                                limited = is_limited_node(rem)
                                clean_ob = _sanitize_outbound(node["outbound"])
                                is_clean = bool(q.get("google_ok"))
                                gem_ok = bool(q.get("gem_ok", q.get("gem_code") == "200"))
                                gpt_ok = bool(q.get("chatgpt_ok"))
                                cl_ok = bool(q.get("claude_ok"))
                                is_partial = (not is_clean) and (not q.get("google_captcha")) and gem_ok and (gpt_ok or cl_ok)
                                if is_clean or is_partial:
                                    if is_clean:
                                        clean_count += 1
                                    else:
                                        partial_count += 1
                                    ai_pool.append({
                                        "remark": rem,
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _node_transport_label(node),
                                        "limited": limited,
                                        "google_ok": is_clean,
                                        "ai_tier": "clean" if is_clean else "partial",
                                        "gem_ok": gem_ok,
                                        "chatgpt_ok": gpt_ok,
                                        "chatgpt_status": q.get("chatgpt_status", ""),
                                        "claude_ok": cl_ok,
                                        "claude_status": q.get("claude_status", ""),
                                        "ms": q["ms"],
                                        "outbound": clean_ob,
                                    })
                                elif gpt_ok or cl_ok:
                                    alt_only_count += 1
                                if tg_res.get("ok"):
                                    tg_pool.append({
                                        "remark": rem,
                                        "address": str(node.get("address") or "").strip(),
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _node_transport_label(node),
                                        "limited": limited,
                                        "tg_ms": tg_res["ms"],
                                        "tg_code": tg_res["code"],
                                        "outbound": clean_ob,
                                    })
                finally:
                    _stop_temp_xray(proc, tmp_cfg)

            tested += len(raw_batch)
            if len(ai_pool) > 20:
                ai_pool.sort(key=_rank_key)
                del ai_pool[20:]
            if len(tg_pool) > 10:
                tg_pool.sort(key=lambda c: (bool(c.get("limited")), int(c.get("tg_ms") or 99999)))
                del tg_pool[10:]
            if progress_cb:
                progress_cb(tested, total, len(ai_pool))

        ai_pool.sort(key=_rank_key)
        top5 = []
        for idx, cand in enumerate(ai_pool[:5], 1):
            entry = dict(cand)
            entry["idx"] = idx
            top5.append(entry)

        tg_selected = _select_tg_candidates(tg_pool, limit=len(TG_NODE_TAGS))
        payload = {"ts": int(time.time()), "candidates": top5, "tg_candidates": tg_selected}
        _atomic_write(AI_SCAN_CANDIDATES_FILE, json.dumps(payload, ensure_ascii=False) + N, mode=0o600, root_own=True)
        return True, {
            "ts": payload["ts"],
            "total_valid": total_valid,
            "skipped_country": skipped_country,
            "unique_tested": total,
            "clean_total": clean_count,
            "partial_total": partial_count,
            "top": [{k: v for k, v in c.items() if k != "outbound"} for c in top5],
            "tg_candidates": [{k: v for k, v in c.items() if k not in ("outbound", "address")} for c in tg_selected],
            "_top_full": top5,
            "_tg_candidates_full": tg_selected,
            "alt_only_count": alt_only_count,
            "fetch_errors": fetch_errors,
        }
    finally:
        _ai_scan_lock.release()


def _tg_transport_tier(item):
    """Возвращает приоритет транспорта для TG-скана: 0=tcp/reality, 1=не-gRPC reality, 2=прочие не-gRPC, 3=gRPC."""
    ss = ((item.get("node") or {}).get("outbound") or {}).get("streamSettings") or {}
    sec = str(ss.get("security") or "none").lower()
    net = str(ss.get("network") or "tcp").lower()
    if net == "grpc":
        return 3
    if sec == "reality" and net == "tcp":
        return 0
    if sec == "reality":
        return 1
    return 2


def _sort_tg_fast_candidates(cands):
    """Сортирует кандидатов: tcp/reality -> не-gRPC reality -> прочие не-gRPC -> gRPC, с чередованием источников."""
    buckets = {0: {}, 1: {}, 2: {}, 3: {}}
    for item in cands:
        tier = _tg_transport_tier(item)
        src = str(item.get("sub_key") or item.get("src_label") or "").strip()
        buckets[tier].setdefault(src, []).append(item)
    ordered = []
    for tier in (0, 1, 2, 3):
        by_src = buckets[tier]
        if not by_src:
            continue
        queues = list(by_src.values())
        while any(queues):
            for q in queues:
                if q:
                    ordered.append(q.pop(0))
    return ordered


def ai_scan_tg_fast(progress_cb=None, timeout=3, batch_size=12, target_tags=None, avoid_hosts=None, connect_timeout=2, max_workers=8):
    """Быстро ищет живые TG-узлы (только HEAD api.telegram.org) и устанавливает их в target_tags (по умолчанию tg1/tg2)."""
    t0 = time.monotonic()
    need_tags = [t for t in (target_tags or TG_NODE_TAGS) if t in TG_NODE_TAGS]
    if not need_tags:
        need_tags = list(TG_NODE_TAGS)
    avoid_set = {str(h).strip().lower() for h in (avoid_hosts or ()) if str(h).strip()}
    is_partial = len(need_tags) < len(TG_NODE_TAGS)
    if not _ai_scan_lock.acquire(blocking=False):
        return False, "Сканирование узлов уже выполняется, подождите...", [], 0.0
    try:
        with _ai_probe_lock:
            cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _collect_scan_candidates()
        if not ok_c:
            return False, col.get("err", "Ошибка загрузки подписок"), [], round(time.monotonic() - t0, 1)

        candidates = col["candidates"]
        fetch_errors = col["fetch_errors"]
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(8, int(max_workers)))
        timeout = max(1, int(timeout))

        unlimited_cands = []
        limited_cands = []
        for item in candidates:
            node = item["node"]
            rem = (node.get("remark") or "VLESS node").strip()
            if is_limited_node(rem):
                limited_cands.append(item)
            else:
                unlimited_cands.append(item)

        unlimited_cands = _sort_tg_fast_candidates(unlimited_cands)
        limited_cands = _sort_tg_fast_candidates(limited_cands)

        def _scan_phase(phase_cands):
            pool_res = []
            fast_count = 0
            fast_hosts = set()
            alt_fast_found = False
            phase_total = len(phase_cands)
            tested = 0
            for start in range(0, phase_total, batch_size):
                raw_batch = phase_cands[start:start + batch_size]
                valid_batch = _filter_valid_xray_batch(raw_batch)
                if not valid_batch:
                    tested += len(raw_batch)
                    if progress_cb:
                        progress_cb(tested, phase_total, len(pool_res))
                    continue

                batch_obs = []
                meta_by_tag = {}
                for idx, item in enumerate(valid_batch):
                    tag = f"tgf{start + idx}"
                    batch_obs.append(_sanitize_outbound(item["node"]["outbound"], tag=tag))
                    meta_by_tag[tag] = item

                with _ai_probe_lock:
                    proc, tmp_cfg, node_ports = _start_temp_xray(batch_obs, gomemlimit=get_xray_temp_gomemlimit())
                    try:
                        if proc.poll() is None:
                            def _probe_tg_one(np_item):
                                t, p = np_item
                                ok_tg, code, ms = _probe_tg_head(
                                    f"socks5h://127.0.0.1:{p}",
                                    timeout=timeout,
                                    connect_timeout=connect_timeout,
                                )
                                return t, ok_tg, code, ms

                            with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                                for t, ok_tg, code, ms in pool.map(_probe_tg_one, node_ports):
                                    if not ok_tg:
                                        continue
                                    item = meta_by_tag[t]
                                    node = item["node"]
                                    rem = (node.get("remark") or "VLESS node").strip()
                                    addr = _cand_host(item)
                                    pool_res.append({
                                        "remark": rem,
                                        "address": str(node.get("address") or addr).strip(),
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _node_transport_label(node),
                                        "limited": is_limited_node(rem),
                                        "tg_ms": ms,
                                        "tg_code": code,
                                        "outbound": _sanitize_outbound(node["outbound"]),
                                    })
                                    if int(ms) <= TG_FAST_MS:
                                        fast_count += 1
                                        if addr:
                                            fast_hosts.add(addr)
                                            if addr not in avoid_set:
                                                alt_fast_found = True
                    finally:
                        _stop_temp_xray(proc, tmp_cfg)

                tested += len(raw_batch)
                if len(pool_res) > 10:
                    pool_res.sort(key=lambda c: (bool(c.get("limited")), int(c.get("tg_ms") or 99999)))
                    del pool_res[10:]
                if progress_cb:
                    progress_cb(tested, phase_total, len(pool_res))
                if is_partial:
                    if fast_count >= 2 or (avoid_set and alt_fast_found):
                        break
                elif fast_count >= 3 and len(fast_hosts) >= 2:
                    break
            return pool_res

        # Фаза 1: безлимитные узлы с ранним выходом при >=3 быстрых (<=700 мс) на >=2 разных хостах
        tg_pool = _scan_phase(unlimited_cands)
        # Фаза 2 (фолбэк): только если Фаза 1 не нашла ни одного живого узла
        if not tg_pool and limited_cands:
            tg_pool = _scan_phase(limited_cands)

        tg_selected = _select_tg_candidates(tg_pool, limit=len(need_tags), avoid_hosts=avoid_set)
        if not tg_selected:
            elapsed = round(time.monotonic() - t0, 1)
            err_extra = f" (ошибки подписок: {'; '.join(fetch_errors[:2])})" if fetch_errors else ""
            return False, f"Рабочие узлы для Telegram не найдены{err_extra}.", [], elapsed

        for i, item in enumerate(tg_selected):
            item["tag"] = need_tags[i]
        ok_inst, inst_msg = (
            ai_install_tg_candidates(tg_selected, target_tags=need_tags)
            if is_partial
            else ai_install_tg_candidates(tg_selected)
        )
        elapsed = round(time.monotonic() - t0, 1)
        if not ok_inst:
            return False, inst_msg, [], elapsed

        installed_list = [
            {
                "tag": c.get("tag", need_tags[i]),
                "remark": str(c.get("remark") or "").strip(),
                "tg_ms": int(c.get("tg_ms") or 0),
                "limited": bool(c.get("limited")),
                "src_label": str(c.get("src_label") or "").strip(),
                "transport": str(c.get("transport") or "").strip(),
            }
            for i, c in enumerate(tg_selected)
        ]
        parts = [
            f"{it['tag']}: {it['remark']}{' ⚠️ лимит' if it['limited'] else ''} (~{it['tg_ms']} мс)"
            for it in installed_list
        ]
        summary_text = f"TG-пул обновлён за {elapsed:.1f} с: " + ", ".join(parts)
        return True, summary_text, installed_list, elapsed
    finally:
        _ai_scan_lock.release()


def ai_load_scan_payload():
    """Загружает сохранённые ИИ и TG-кандидаты из /run/ai-scan-candidates.json с проверкой TTL 30 мин."""
    if not os.path.exists(AI_SCAN_CANDIDATES_FILE):
        return False, {}, "Список кандидатов не найден. Нажмите «🔎 Найти ИИ»."
    try:
        with open(AI_SCAN_CANDIDATES_FILE, encoding="utf-8") as f:
            data = json.load(f)
        ts = int(data.get("ts") or 0)
        if not ts or (time.time() - ts > _AI_SCAN_TTL):
            return False, {}, "Список кандидатов устарел (>30 мин). Нажмите «🔎 Найти ИИ» заново."
        cands = data.get("candidates") or []
        tg_cands = data.get("tg_candidates") or []
        ok = bool(cands or tg_cands)
        return ok, {"ts": ts, "candidates": cands, "tg_candidates": tg_cands}, ("" if ok else "Список кандидатов пуст.")
    except Exception as e:
        return False, {}, f"Ошибка чтения кандидатов: {e}"


def _apply_tg_outbounds_to_cfg(cfg, tg_candidates, target_tags=None):
    """Заменяет tg1/tg2 (или только указанные target_tags) и удаляет устаревший tg3 в outbounds Xray."""
    slots = [t for t in (target_tags or TG_NODE_TAGS) if t in TG_NODE_TAGS]
    if not slots:
        slots = list(TG_NODE_TAGS)
    items = [c for c in (tg_candidates or [])[:len(slots)] if isinstance(c, dict) and isinstance(c.get("outbound"), dict)]
    if not items:
        return False
    is_partial = len(slots) < len(TG_NODE_TAGS)
    by_new_tag = {slots[i]: _sanitize_outbound(c["outbound"], tag=slots[i]) for i, c in enumerate(items)}
    old_obs = list(cfg.get("outbounds") or [])
    if is_partial:
        new_obs = []
        replaced_tags = set()
        inserted_missing = False
        for ob in old_obs:
            tag = ob.get("tag") if isinstance(ob, dict) else None
            if tag == "tg3":
                continue
            if tag in by_new_tag:
                new_obs.append(by_new_tag[tag])
                replaced_tags.add(tag)
                continue
            if not inserted_missing and tag in ("wg-direct", "block"):
                for t in slots:
                    if t in by_new_tag and t not in replaced_tags and not any(isinstance(o, dict) and o.get("tag") == t for o in old_obs):
                        new_obs.append(by_new_tag[t])
                        replaced_tags.add(t)
                inserted_missing = True
            new_obs.append(ob)
        for t in slots:
            if t in by_new_tag and t not in replaced_tags:
                new_obs.append(by_new_tag[t])
        cfg["outbounds"] = new_obs
        return True

    tg_obs = [by_new_tag[t] for t in slots if t in by_new_tag]
    drop_tags = set(TG_NODE_TAGS) | {"tg3"}
    new_obs = []
    inserted = False
    for ob in old_obs:
        tag = ob.get("tag") if isinstance(ob, dict) else None
        if tag in drop_tags:
            if not inserted:
                new_obs.extend(tg_obs)
                inserted = True
            continue
        if not inserted and tag in ("wg-direct", "block"):
            new_obs.extend(tg_obs)
            inserted = True
        new_obs.append(ob)
    if not inserted:
        new_obs.extend(tg_obs)
    cfg["outbounds"] = new_obs
    return True


def ai_install_tg_candidates(tg_candidates, target_tags=None):
    """Устанавливает 1–2 TG-узла в слоты tg1/tg2 (либо только target_tags), сохраняет ai-tg-meta.json и перезапускает xray-ai."""
    slots = [t for t in (target_tags or TG_NODE_TAGS) if t in TG_NODE_TAGS]
    if not slots:
        slots = list(TG_NODE_TAGS)
    is_partial = len(slots) < len(TG_NODE_TAGS)
    valid_cands = [c for c in (tg_candidates or [])[:len(slots)] if isinstance(c, dict) and isinstance(c.get("outbound"), dict)]
    if not valid_cands:
        return False, "Не найдено рабочих TG-кандидатов для установки."

    with ai_node_file_lock():
        if is_partial:
            existing_meta = ai_tg_meta()
            tg_meta_payload = {"updated_at": int(time.time())}
            for t in TG_NODE_TAGS:
                if t in existing_meta:
                    tg_meta_payload[t] = dict(existing_meta[t])
            for slot_tag, item in zip(slots, valid_cands):
                rem = str(item.get("remark") or slot_tag).strip()
                lim = item["limited"] if isinstance(item.get("limited"), bool) else is_limited_node(rem)
                tg_meta_payload[slot_tag] = {
                    "remark": rem,
                    "sub_key": str(item.get("sub_key") or "").strip(),
                    "src_label": str(item.get("src_label") or "").strip(),
                    "transport": str(item.get("transport") or "").strip(),
                    "limited": bool(lim),
                }
        else:
            tg_meta_payload = _build_tg_meta_payload(valid_cands)
        if not os.path.exists(XRAY_CFG):
            return False, f"Не найден {XRAY_CFG}"
        try:
            with open(XRAY_CFG, encoding="utf-8") as f:
                old_text = f.read()
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {XRAY_CFG}: {e}"

        new_cfg = copy.deepcopy(cfg)
        _apply_tg_outbounds_to_cfg(new_cfg, valid_cands, target_tags=slots if is_partial else None)
        _ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + N

        ok_app, err_app = _apply_xray_cfg_unlocked(old_text, new_text)
        if not ok_app:
            return False, f"Сбой обновления TG-узлов: {err_app}"

        try:
            _atomic_write(AI_TG_META_FILE, json.dumps(tg_meta_payload, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
        except Exception as meta_e:
            try:
                _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except Exception as rb_e:
                sys.stderr.write(f"[ai_install_tg] Ошибка отката config.json при сбое meta: {rb_e}\n")
            return False, f"Сбой записи метаданных TG (выполнен откат): {_redact_sub_secrets(meta_e)}"
        names = [tg_meta_payload[t]["remark"] for t in TG_NODE_TAGS if t in tg_meta_payload]
        any_lim = any(tg_meta_payload[t].get("limited") for t in TG_NODE_TAGS if t in tg_meta_payload)
        lim_s = " (⚠️ лимит)" if any_lim else ""
        return True, f"TG-пул обновлён: {', '.join(names)}{lim_s}"


def ai_install_tg_from_scan():
    """Устанавливает подобранный TG-пул из последнего скана (/run/ai-scan-candidates.json)."""
    ok_p, payload, err_p = ai_load_scan_payload()
    if not ok_p:
        return False, err_p
    tg_cands = payload.get("tg_candidates") or []
    if not tg_cands:
        return False, "В последнем скане нет рабочих TG-кандидатов."
    return ai_install_tg_candidates(tg_cands)


def _ai_install_best_candidate_entry(chosen, tg_cands=None):
    """Устанавливает переданный dict кандидата в слот best (и опциональные tg1/tg2) без перечитывания кэша."""
    if not isinstance(chosen, dict) or not isinstance(chosen.get("outbound"), dict):
        return False, "Некорректный кандидат для установки."
    best_ob = _sanitize_outbound(chosen["outbound"], tag="best")
    best_rem = str(chosen.get("remark") or "Найденный").strip()
    best_lim = bool(chosen["limited"]) if isinstance(chosen.get("limited"), bool) else is_limited_node(best_rem)
    meta = {
        "remark": best_rem,
        "sub_key": str(chosen.get("sub_key") or "").strip(),
        "src_label": str(chosen.get("src_label") or "").strip(),
        "transport": str(chosen.get("transport") or "").strip(),
        "limited": best_lim,
        "updated_at": int(time.time()),
    }
    tg_valid = [
        c for c in (tg_cands or [])[:len(TG_NODE_TAGS)]
        if isinstance(c, dict) and isinstance(c.get("outbound"), dict)
    ]
    tg_meta_payload = _build_tg_meta_payload(tg_valid) if tg_valid else None

    with ai_node_file_lock():
        if not os.path.exists(XRAY_CFG):
            return False, f"Не найден {XRAY_CFG}"
        with open(XRAY_CFG, encoding="utf-8") as f:
            old_text = f.read()
        old_meta = None
        if os.path.exists(AI_BEST_META_FILE):
            try:
                with open(AI_BEST_META_FILE, encoding="utf-8") as mf:
                    old_meta = mf.read()
            except Exception:
                old_meta = None
        old_tg_meta = None
        if os.path.exists(AI_TG_META_FILE):
            try:
                with open(AI_TG_META_FILE, encoding="utf-8") as tmf:
                    old_tg_meta = tmf.read()
            except Exception:
                old_tg_meta = None
        try:
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {XRAY_CFG}: {e}"

        outbounds = list(cfg.get("outbounds", []))
        new_outbounds = []
        replaced = False
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == "best":
                new_outbounds.append(best_ob)
                replaced = True
            else:
                new_outbounds.append(ob)
        if not replaced:
            new_outbounds.insert(0, best_ob)
        new_cfg = dict(cfg)
        new_cfg["outbounds"] = new_outbounds
        if tg_valid:
            _apply_tg_outbounds_to_cfg(new_cfg, tg_valid)
        _ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode="best")
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + N

        # Валидируем ДО захвата agh.lock / vpn-route.lock и не дублируем xray run -test
        ok_v, err_v = _validate_xray_cfg_text(new_text)
        if not ok_v:
            return False, f"Ошибка проверки xray: {err_v}"

        with agh_file_lock():
            with vpn_route_file_lock():
                _atomic_write(XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
                _atomic_write(XRAY_CFG, new_text, mode=0o600, root_own=True)

                prev_preserve_bak = getattr(_xray_all_tls, "preserve_bak", False)
                prev_validated_text = getattr(_xray_all_tls, "validated_text", None)
                _xray_all_tls.preserve_bak = True
                _xray_all_tls.validated_text = new_text
                try:
                    ok_sw, info_sw = _ai_set_mode_unlocked("best")
                finally:
                    _xray_all_tls.preserve_bak = prev_preserve_bak
                    _xray_all_tls.validated_text = prev_validated_text
                if not ok_sw:
                    _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
                    try:
                        sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
                    except (sp.TimeoutExpired, OSError) as rb_e:
                        sys.stderr.write(f"[ai_install_best] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
                    return False, f"Сбой активации best (выполнен откат): {info_sw}"
                _atomic_write(AI_BEST_META_FILE, json.dumps(meta, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
                if tg_meta_payload is not None:
                    try:
                        _atomic_write(AI_TG_META_FILE, json.dumps(tg_meta_payload, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
                    except Exception as meta_e:
                        try:
                            if old_meta is not None:
                                _atomic_write(AI_BEST_META_FILE, old_meta, mode=0o644, root_own=True)
                            elif os.path.exists(AI_BEST_META_FILE):
                                os.unlink(AI_BEST_META_FILE)
                        except OSError:
                            pass
                        try:
                            if old_tg_meta is not None:
                                _atomic_write(AI_TG_META_FILE, old_tg_meta, mode=0o644, root_own=True)
                        except OSError:
                            pass
                        try:
                            _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
                            sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
                        except Exception as rb_e:
                            sys.stderr.write(f"[ai_install_best] Ошибка отката config.json при сбое tg-meta: {rb_e}\n")
                        return False, f"Сбой записи метаданных TG (выполнен откат): {_redact_sub_secrets(meta_e)}"
                lim_note = " (⚠️ лимит)" if best_lim else ""
                tg_note = ""
                if tg_meta_payload is not None:
                    tg_names = [tg_meta_payload[t]["remark"] for t in TG_NODE_TAGS if t in tg_meta_payload]
                    tg_lim = " (⚠️ лимит)" if any(tg_meta_payload[t].get("limited") for t in TG_NODE_TAGS if t in tg_meta_payload) else ""
                    tg_note = f"{N}✈️ TG-пул: {', '.join(tg_names)}{tg_lim}"
                return True, f"Установлен и активирован: {meta['remark']}{lim_note}{tg_note}{N}{info_sw}"


def ai_install_best_candidate(idx):
    """Записывает выбранный узел #idx в слот best (и свежие tg1/tg2 при наличии), сохраняет метаданные и включает best."""
    ok_p, payload, err_p = ai_load_scan_payload()
    if not ok_p:
        return False, err_p
    cands = payload.get("candidates") or []
    if not cands:
        return False, "Список ИИ-кандидатов пуст. Нажмите «🔎 Найти ИИ»."
    try:
        idx_num = int(idx)
    except (TypeError, ValueError):
        return False, "Некорректный номер кандидата."
    chosen = next((c for c in cands if int(c.get("idx") or 0) == idx_num), None)
    if not chosen or not isinstance(chosen.get("outbound"), dict):
        return False, f"Кандидат #{idx_num} не найден."
    return _ai_install_best_candidate_entry(chosen, tg_cands=payload.get("tg_candidates") or [])


def _find_node_by_meta(parsed_by_key, meta):
    """Ищет актуальный сервер строго по сохранённому remark (сначала в исходной подписке)."""
    rem = str((meta or {}).get("remark") or "").strip()
    if not rem:
        return None
    rem_low = rem.lower()
    sub_key = str((meta or {}).get("sub_key") or "").strip()

    search_lists = []
    if sub_key and sub_key in parsed_by_key:
        search_lists.append(parsed_by_key[sub_key])
    for k, nodes in parsed_by_key.items():
        if k != sub_key:
            search_lists.append(nodes)

    for nodes in search_lists:
        for item in nodes:
            if (item.get("remark") or "").strip() == rem:
                return item
        for item in nodes:
            if (item.get("remark") or "").strip().lower() == rem_low:
                return item
    return None


def ai_sub_update():
    """Проверяет подписки Xray (основные и доп.), обновляет best и tg1/tg2 строго по remark из метаданных."""
    with _ai_sub_run_lock:
        env = {}
        try:
            with _ai_sub_file_lock():
                env = load_env_file(AI_SUB_ENV)
                sources = _ai_sub_sources(env)
                extras = _ai_sub_extra_entries(env)
                if not sources and not extras:
                    msg_txt = "Подписка не настроена. Задай URL: подписка https://... или подписка доп https://..."
                    _save_ai_sub_status(False, False, msg_txt)
                    return False, False, msg_txt
                all_jobs = _collect_all_sub_jobs(env)
        except Exception as exc:
            err_txt = _redact_sub_secrets(f"Ошибка подготовки обновления подписок: {exc}", env)
            with _ai_sub_file_lock():
                _save_ai_sub_status(False, False, err_txt)
            return False, False, err_txt

        try:
            return _ai_sub_update_inner(env, all_jobs)
        except Exception as exc:
            err_txt = _redact_sub_secrets(f"Внутренняя ошибка обновления подписок: {exc}", env)
            with _ai_sub_file_lock():
                _save_ai_sub_status(False, False, err_txt)
            return False, False, err_txt


def _ai_sub_update_inner(env, all_jobs):
    parsed_by_url = {}
    parsed_by_key = {}
    all_valid_nodes = []
    fetch_errors = []
    for job in all_jobs:
        u = job["url"]
        ok_f, valid_nodes, note = _fetch_sub_nodes(u, env)
        if not ok_f:
            clean_note = _redact_sub_secrets(note, env)[:140]
            fetch_errors.append(f"{_format_sub_job_label(job)}: {clean_note}")
            continue
        parsed_by_url[u] = valid_nodes
        all_valid_nodes.extend(valid_nodes)
        for sk in job["sub_keys"]:
            parsed_by_key[sk] = valid_nodes

    if not parsed_by_url:
        err = _redact_sub_secrets("; ".join(fetch_errors) or "Не удалось загрузить ни одну подписку", env)
        with _ai_sub_file_lock():
            _save_ai_sub_status(False, False, err)
        return False, False, err

    if not fetch_errors:
        fp_hash, fp_cnt = _compute_sub_fingerprint(all_valid_nodes)
        with _ai_sub_file_lock():
            _save_sub_fingerprint_if_changed(fp_hash, fp_cnt)

    res_tuple = None
    with ai_node_file_lock():
        try:
            with open(XRAY_CFG, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            res_tuple = (False, False, _redact_sub_secrets(f"Ошибка чтения {XRAY_CFG}: {e}", env))

        if res_tuple is None:
            outbounds = cfg.get("outbounds", [])
            cur_by_tag = {ob.get("tag"): ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")}
            selected = {}

            if "best" in cur_by_tag:
                best_item = _find_node_by_meta(parsed_by_key, ai_best_meta())
                if best_item:
                    selected["best"] = (best_item.get("remark") or "best", _sanitize_outbound(best_item["outbound"], tag="best"))

            if FAST_NODE_TAG in cur_by_tag:
                fast_item = _find_node_by_meta(parsed_by_key, ai_fast_meta())
                if fast_item:
                    selected[FAST_NODE_TAG] = (
                        fast_item.get("remark") or FAST_NODE_TAG,
                        _sanitize_outbound(fast_item["outbound"], tag=FAST_NODE_TAG),
                    )

            tg_meta_map = ai_tg_meta()
            for tg_tag in TG_NODE_TAGS:
                if tg_tag in cur_by_tag and tg_tag in tg_meta_map:
                    tg_item = _find_node_by_meta(parsed_by_key, tg_meta_map[tg_tag])
                    if tg_item:
                        selected[tg_tag] = (
                            tg_item.get("remark") or tg_tag,
                            _sanitize_outbound(tg_item["outbound"], tag=tg_tag),
                        )

            changed_tags = []
            new_outbounds = []
            seen_tags = set()
            for ob in outbounds:
                tag = ob.get("tag") if isinstance(ob, dict) else None
                if tag in selected:
                    seen_tags.add(tag)
                    _, new_ob = selected[tag]
                    if _outbound_cmp_key(ob) != _outbound_cmp_key(new_ob):
                        changed_tags.append(tag)
                    new_outbounds.append(new_ob)
                else:
                    new_outbounds.append(ob)
            for tag, (_, new_ob) in selected.items():
                if tag not in seen_tags:
                    changed_tags.append(tag)
                    new_outbounds.insert(0, new_ob)

            new_cfg = copy.deepcopy(cfg)
            new_cfg["outbounds"] = new_outbounds
            had_legacy_vnext = any(
                isinstance(ob, dict)
                and str(ob.get("protocol") or "").strip().lower() == "vless"
                and isinstance(ob.get("settings"), dict)
                and isinstance(ob["settings"].get("vnext"), list)
                for ob in outbounds
            )
            migrated_vnext = migrate_xray_vnext_to_flat(new_cfg) or had_legacy_vnext
            if not selected and not migrated_vnext:
                if fetch_errors:
                    res_tuple = (False, False, _redact_sub_secrets("; ".join(fetch_errors), env))
                else:
                    res_tuple = (True, False, f"Подписок проверено: {len(parsed_by_url)} (изменений нет).")
            else:
                healed_yt = _ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
                if not changed_tags and not healed_yt and not migrated_vnext:
                    if fetch_errors:
                        res_tuple = (
                            False,
                            False,
                            _redact_sub_secrets(
                                f"Частичная ошибка ({'; '.join(fetch_errors)}); загружено подписок: {len(parsed_by_url)}/{len(all_jobs)}",
                                env,
                            ),
                        )
                    else:
                        res_tuple = (True, False, f"Изменений нет (проверено {len(selected)} узлов).")
                else:
                    new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + N
                    ok_v, err_v = _validate_xray_cfg_text(new_text)
                    if not ok_v:
                        res_tuple = (False, False, _redact_sub_secrets(f"Ошибка проверки xray run -test: {err_v}", env))
                    else:
                        old_text = json.dumps(cfg, indent=2, ensure_ascii=False) + N
                        _atomic_write(XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
                        _atomic_write(XRAY_CFG, new_text, mode=0o600, root_own=True)

                        try:
                            res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=20)
                            time.sleep(1.5)
                            ok_run = (res.returncode == 0 and ai_service_active())
                            fail_msg = "Сбой запуска xray-ai с новой подпиской — выполнен откат"
                        except (sp.TimeoutExpired, OSError) as e:
                            ok_run = False
                            fail_msg = f"Таймаут/ошибка перезапуска xray-ai ({e}) — выполнен откат"
                        if not ok_run:
                            _atomic_write(XRAY_CFG, old_text, mode=0o600, root_own=True)
                            try:
                                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
                            except (sp.TimeoutExpired, OSError) as rb_e:
                                sys.stderr.write(f"[ai_sub_update] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
                            res_tuple = (False, False, fail_msg)
                        elif fetch_errors:
                            upd_lbl = ", ".join(changed_tags) if changed_tags else ("миграция VLESS -> flat" if migrated_vnext else "правила/routing")
                            res_tuple = (
                                False,
                                True,
                                _redact_sub_secrets(
                                    f"Обновлены: {upd_lbl}; ошибки: {'; '.join(fetch_errors)}",
                                    env,
                                ),
                            )
                        else:
                            upd_lbl = ", ".join(changed_tags) if changed_tags else ("миграция VLESS -> flat" if migrated_vnext else "правила/routing")
                            res_tuple = (
                                True,
                                True,
                                f"Обновлены узлы: {upd_lbl} (проверено {len(selected)} узлов)",
                            )

    with _ai_sub_file_lock():
        _save_ai_sub_status(*res_tuple)
    return res_tuple


_AI_FAIL_ALERT_COOLDOWN = 21600.0
_ai_state_lock = threading.Lock()
_ai_fail_alert_ts = 0.0


def _human_http_code(code):
    """Переводит HTTP/curl-код ответа в понятное человеку описание."""
    s = str(code or "").strip()
    if not s or s == "000":
        return "нет ответа / таймаут"
    if s == "403":
        return "доступ запрещён"
    if s == "401":
        return "ошибка авторизации"
    if s == "404":
        return "не найдено"
    if s == "429":
        return "слишком много запросов"
    if s in ("301", "302", "303", "307", "308"):
        return "перенаправление"
    if s.isdigit() and len(s) == 3 and s.startswith("5"):
        return "ошибка сервера"
    if s.isdigit() and len(s) == 3 and s.startswith("4"):
        return "ошибка запроса"
    return "сбой проверки"


def ai_watchdog_step(notify_fn, sleep_fn=time.sleep):
    """Один 12-часовой шаг сторожа ИИ: при 2/2 сбоях best автоматически подбирает и ставит новый живой узел из подписки."""
    global _ai_fail_alert_ts
    mode = ai_get_mode()
    if mode != "best":
        return "unknown_mode"

    def _is_usable_node(q):
        if q.get("google_ok"):
            return True
        if q.get("gem_ok") and not q.get("google_captcha") and (q.get("chatgpt_ok") or q.get("claude_ok")):
            return True
        return False

    q1 = probe_node_quality(proxy_url=AI_SOCKS, timeout=8, attempts=1, check_chatgpt=False, check_claude=False)
    if q1["google_ok"]:
        with _ai_state_lock:
            _ai_fail_alert_ts = 0.0
        return "xray_ok"
    if q1.get("gem_ok") and not q1.get("google_captcha"):
        q1_full = probe_node_quality(proxy_url=AI_SOCKS, timeout=8, attempts=1, check_chatgpt=True, check_claude=True)
        if _is_usable_node(q1_full):
            with _ai_state_lock:
                _ai_fail_alert_ts = 0.0
            return "xray_ok"

    sleep_fn(60)
    cur_mode = ai_get_mode()
    if cur_mode != mode:
        return "mode_changed"

    q2 = probe_node_quality(proxy_url=AI_SOCKS, timeout=8, attempts=1, check_chatgpt=False, check_claude=False)
    if q2["google_ok"]:
        with _ai_state_lock:
            _ai_fail_alert_ts = 0.0
        return "xray_recovered"
    if q2.get("gem_ok") and not q2.get("google_captcha"):
        q2_full = probe_node_quality(proxy_url=AI_SOCKS, timeout=8, attempts=1, check_chatgpt=True, check_claude=True)
        if _is_usable_node(q2_full):
            with _ai_state_lock:
                _ai_fail_alert_ts = 0.0
            return "xray_recovered"

    if q2["google_ru"]:
        reason = "RU-блок Google"
    elif q2["google_captcha"]:
        reason = "Капча/блок Google"
    else:
        nb_raw = q2.get("nb_code")
        gem_raw = q2.get("gem_code")
        sys.stderr.write(f"[ai_watchdog] probe fail: nb_code={nb_raw!r} gem_code={gem_raw!r}\n")
        reason = f"обрыв/сбой (NotebookLM: {_human_http_code(nb_raw)}, Gemini: {_human_http_code(gem_raw)})"

    old_lbl = ai_best_label()
    scan_kb = [[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]]

    def _alert_with_cooldown(text):
        global _ai_fail_alert_ts
        now_m = time.monotonic()
        should_send = False
        with _ai_state_lock:
            if not _ai_fail_alert_ts or (now_m - _ai_fail_alert_ts >= _AI_FAIL_ALERT_COOLDOWN):
                _ai_fail_alert_ts = now_m
                should_send = True
        if should_send:
            notify_fn(text, k=True, inline_kb=scan_kb)

    if not ai_sub_configured():
        _alert_with_cooldown(
            f"{chr(0x26a0)} Узел {old_lbl} дважды провалил проверку ({reason}).{N}"
            f"Подписки не настроены — авто-подбор невозможен, найди новый Xray-узел вручную."
        )
        return "no_sub"

    ok_s, info_s = ai_scan_nodes()
    if not ok_s and isinstance(info_s, dict) and info_s.get("busy"):
        return "scan_busy"

    top = (info_s.get("top") or []) if (ok_s and isinstance(info_s, dict)) else []
    top_full = (info_s.get("_top_full") or []) if (ok_s and isinstance(info_s, dict)) else []
    if top:
        cand = top[0]
        idx = int(cand.get("idx") or 1)
        cand_full = next((c for c in top_full if int(c.get("idx") or 0) == idx), None)
        if cand_full and isinstance(cand_full.get("outbound"), dict):
            ok_i, info_i = _ai_install_best_candidate_entry(cand_full, tg_cands=info_s.get("_tg_candidates_full") or [])
        else:
            ok_i, info_i = ai_install_best_candidate(idx)
        if ok_i:
            with _ai_state_lock:
                _ai_fail_alert_ts = 0.0
            new_rem = str(cand.get("remark") or "новый узел").strip()
            lim_s = " ⚠️ лимит" if cand.get("limited") else ""
            g_mark = "Google ✅" if cand.get("google_ok") else "NotebookLM ⚠️, Gemini ✅"
            gpt_mark = "✅" if cand.get("chatgpt_ok") else ("капча" if cand.get("chatgpt_status") == "cf" else "❌")
            cl_mark = "✅" if cand.get("claude_ok") else "❌"
            notify_fn(
                f"{chr(0x267b)}{chr(0xfe0f)} Автозамена ИИ-узла: {old_lbl} дважды провалил проверку ({reason}).{N}"
                f"Установлен: {new_rem}{lim_s} ({g_mark}, GPT {gpt_mark}, Claude {cl_mark}, ~{cand.get('ms', 0)} мс).",
                k=True,
                inline_kb=scan_kb,
            )
            return "auto_replaced"
        err_i = _redact_sub_secrets(str(info_i or "ошибка установки"))
        _alert_with_cooldown(
            f"{chr(0x26a0)} Узел {old_lbl} провалил проверку ({reason}).{N}"
            f"Найден кандидат {cand.get('remark', '?')}, но установка не удалась: {err_i}"
        )
        return "replace_failed"

    err_s = _redact_sub_secrets(str((info_s or {}).get("err") if isinstance(info_s, dict) else "живые узлы не найдены"))
    _alert_with_cooldown(
        f"{chr(0x26a0)} Узел {old_lbl} дважды провалил проверку ({reason}).{N}"
        f"Авто-подбор не нашёл живых ИИ-узлов ({err_s}). Текущий маршрут не изменён."
    )
    return "replace_failed"


def ai_tg_health_step(timeout=6, retry_delay=15, sleep_fn=None):
    """Проверяет tg1/tg2 через временный xray и при подтверждённом падении лечит только упавшие слоты."""
    if tg_get_mode() != "xray":
        return "skip", ""
    if not ai_sub_configured():
        return "skip", ""
    if not os.path.exists(XRAY_CFG):
        return "fail", f"Не найден {XRAY_CFG}"
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        return "fail", f"Ошибка чтения {XRAY_CFG}: {e}"

    by_tag = {
        ob.get("tag"): ob
        for ob in cfg.get("outbounds", [])
        if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
    }
    present_tags = [t for t in TG_NODE_TAGS if t in by_tag]
    missing_tags = [t for t in TG_NODE_TAGS if t not in by_tag]

    failed_tags = []
    if present_tags:
        try:
            san_obs1 = [_sanitize_outbound(by_tag[t]) for t in present_tags]
            res1 = _probe_tg_slots_temp(san_obs1, timeout=timeout)
        except (ValueError, RecursionError, OSError):
            res1 = {}
        failed_tags = [t for t in present_tags if not res1.get(t, {}).get("ok")]

    if not failed_tags and not missing_tags:
        return "ok", ""

    if retry_delay and retry_delay > 0:
        (sleep_fn or time.sleep)(retry_delay)
    if tg_get_mode() != "xray":
        return "skip", ""
    if not os.path.exists(XRAY_CFG):
        return "fail", f"Не найден {XRAY_CFG}"
    try:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        return "fail", f"Ошибка чтения {XRAY_CFG}: {e}"
    by_tag = {
        ob.get("tag"): ob
        for ob in cfg.get("outbounds", [])
        if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
    }
    missing_tags = [t for t in TG_NODE_TAGS if t not in by_tag]
    recheck_tags = [t for t in failed_tags if t in by_tag]

    still_failed = []
    if recheck_tags:
        try:
            san_obs2 = [_sanitize_outbound(by_tag[t]) for t in recheck_tags]
            res2 = _probe_tg_slots_temp(san_obs2, timeout=timeout)
        except (ValueError, RecursionError, OSError):
            res2 = {}
        still_failed = [t for t in recheck_tags if not res2.get(t, {}).get("ok")]

    if not still_failed and not missing_tags:
        return "ok", ""

    bad_tags = [t for t in TG_NODE_TAGS if t in still_failed or t in missing_tags]
    bad_lbl = ", ".join(bad_tags)
    if len(bad_tags) < len(TG_NODE_TAGS):
        alive_hosts = []
        for t in TG_NODE_TAGS:
            if t in by_tag and t not in bad_tags:
                h = _cand_host({"outbound": by_tag[t]})
                if h:
                    alive_hosts.append(h)
        ok_scan, summary, installed, _elapsed = ai_scan_tg_fast(target_tags=bad_tags, avoid_hosts=alive_hosts)
    else:
        ok_scan, summary, installed, _elapsed = ai_scan_tg_fast()
    if ok_scan:
        parts = [
            f"{it.get('tag', 'tg')}: {it.get('remark', 'Узел')}{' (лимит)' if it.get('limited') else ''} ~{int(it.get('tg_ms') or 0)} мс"
            for it in (installed or [])
        ]
        detail = ", ".join(parts) if parts else _redact_sub_secrets(str(summary or "TG-пул обновлён"))
        return "healed", f"после сбоя ({bad_lbl}) -> {detail}"

    if "уже выполняется" in str(summary):
        return "skip", ""
    clean_err = _redact_sub_secrets(str(summary or "Рабочие узлы для Telegram не найдены.")).strip()
    return "fail", f"Сбой {bad_lbl}: {clean_err}"


_t_ai_sub = 0.0
_ai_sub_err_ts = 0.0


def ai_sub_tick(msg):
    """Раз в 12 часов проверяет обновление подписки Xray: успех пишет только в лог, ошибку шлёт в чат с кнопкой повтора."""
    global _t_ai_sub, _ai_sub_err_ts
    if not ai_sub_configured():
        return
    now = time.monotonic()
    with _ai_state_lock:
        if _t_ai_sub and (now - _t_ai_sub < 43200):
            return
        if _ai_sub_err_ts and (now - _ai_sub_err_ts < 21600):
            return
    ok, changed, info = ai_sub_update()
    if ok:
        with _ai_state_lock:
            _t_ai_sub = now
            _ai_sub_err_ts = 0.0
        state_lbl = "обновлено" if changed else "без изменений"
        sys.stdout.write(f"[ai_sub_tick] OK ({state_lbl}): {_redact_sub_secrets(info)}\n")
        sys.stdout.flush()
    else:
        clean_info = _redact_sub_secrets(info)
        sys.stderr.write(f"[ai_sub_tick] Ошибка: {clean_info}\n")
        with _ai_state_lock:
            _ai_sub_err_ts = now
        msg(format_ai_sub_error_alert(clean_info), k=True, inline_kb=AI_SUB_RETRY_KB)
    # Автообновление слота fast только если подписки обновились успешно и fast отсутствует, лимитный или не отвечает 2/2
    if ok and os.path.exists(XRAY_CFG) and ai_fast_needs_refresh():
        ok_f, info_f = ai_scan_fast_node()
        if ok_f:
            ch = info_f.get("chosen") or {}
            sys.stdout.write(
                f"[ai_sub_tick] fast обновлён: {ch.get('remark', 'fast')} ({ch.get('mbps', 0)} Мбит/с, {ch.get('ms', 0)} мс)\n"
            )
            sys.stdout.flush()
        elif not (isinstance(info_f, dict) and info_f.get("busy")):
            err_f = info_f.get("err", str(info_f)) if isinstance(info_f, dict) else str(info_f)
            sys.stderr.write(f"[ai_sub_tick] fast скан не удался: {_redact_sub_secrets(err_f)}\n")


def _esc_html(value):
    """Экранирует строку для безопасной вставки в Telegram HTML."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _parse_ver_tuple(tag):
    """Парсит строку версии ('v1.0.10', '26.12.22-rc1') в кортеж целых чисел для сравнения."""
    s = str(tag or "").strip()
    if not s:
        return None
    if s[0] in ("v", "V"):
        s = s[1:]
    m = _BIN_UPDATE_VER_NUM_RE.match(s)
    if not m:
        return None
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return None


def _cmp_ver_tuples(a, b):
    """Сравнивает два кортежа версий с выравниванием длины нулями."""
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


def _get_local_agh_version(bin_path=None):
    """Возвращает установленную версию AdGuard Home ('vX.Y.Z') или None при ошибке."""
    exe = bin_path or AGH_BIN
    try:
        res = sp.run([exe, "--version"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=5, check=False)
    except (OSError, sp.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    combined = f"{res.stdout or ''}\n{res.stderr or ''}"
    m = re.search(r"\bv(\d+\.\d+\.\d+(?:[A-Za-z0-9._-]*)?)\b", combined) or _BIN_UPDATE_VER_RE.search(combined)
    if not m:
        return None
    ver = m.group(1).strip()
    return f"v{ver}" if _parse_ver_tuple(ver) is not None else None


def _get_local_xray_version(bin_path=None):
    """Возвращает установленную версию Xray-core ('vX.Y.Z') из первой строки вывода или None при ошибке."""
    exe = bin_path or XRAY_BIN
    try:
        res = sp.run([exe, "version"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=5, check=False)
    except (OSError, sp.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    text = (res.stdout or "").strip() or (res.stderr or "").strip()
    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    if not first_line:
        return None
    m = _BIN_UPDATE_VER_RE.search(first_line)
    if not m:
        return None
    ver = m.group(1).strip()
    return f"v{ver}" if _parse_ver_tuple(ver) is not None else None


def _validate_github_release_url(url, allowed_prefix):
    """Допускает только HTTPS-ссылки GitHub Releases для ожидаемого репозитория (с нормализацией пути)."""
    raw = str(url or "").strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        return ""
    if "\\" in raw:
        return ""
    try:
        parsed = urllib.parse.urlparse(raw)
        prefix_parsed = urllib.parse.urlparse(str(allowed_prefix or ""))
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() != "https":
        return ""
    if (parsed.hostname or "").lower() != "github.com":
        return ""
    if parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443):
        return ""
    raw_path = parsed.path or ""
    if not raw_path.startswith("/"):
        return ""
    decoded_path = urllib.parse.unquote(raw_path)
    if any(seg == ".." for seg in raw_path.split("/")) or any(seg == ".." for seg in decoded_path.split("/")) or "\\" in decoded_path:
        return ""
    norm_path = posixpath.normpath(raw_path)
    if raw_path.endswith("/") and not norm_path.endswith("/"):
        norm_path += "/"
    pref_path = posixpath.normpath(prefix_parsed.path or "/")
    if (prefix_parsed.path or "").endswith("/") and not pref_path.endswith("/"):
        pref_path += "/"
    if not norm_path.startswith(pref_path):
        return ""
    if not raw.startswith(allowed_prefix):
        return ""
    return raw


def _local_tcp_port_open(port, timeout=0.2):
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _bin_update_proxy_candidates():
    """Возвращает упорядоченный список попыток прокси: при Xray-All сначала Xray SOCKS5, затем прямой."""
    has_xall = False
    try:
        has_xall = bool(xray_all_get_mode())
    except Exception:
        has_xall = False
    proxies = []
    for port, proxy_url in ((FAST_SOCKS_PORT, AI_FAST_SOCKS), (10808, AI_SOCKS)):
        if has_xall or _local_tcp_port_open(port):
            if proxy_url not in proxies:
                proxies.append(proxy_url)
    if has_xall:
        return [*proxies, None]
    return [None, *proxies]


def _fetch_github_latest_release(api_url, allowed_url_prefix, timeout=10):
    """Запрашивает последний стабильный релиз через GitHub API с жёстким лимитом размера и fallback через Xray."""
    last_err = ""
    last_rate_limited = False
    for proxy_url in _bin_update_proxy_candidates():
        cmd = [
            "curl", "-4sS", "-D", "-",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-time", str(int(timeout)),
            "--max-filesize", str(_BIN_UPDATE_MAX_BYTES),
            "-H", "Accept: application/vnd.github+json",
            "-A", "sbc-vpn-gateway",
        ]
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        cmd.append(api_url)
        try:
            rc, stdout_txt, stderr_txt = _run_curl_sub_bounded(
                cmd, "", max_bytes=_BIN_UPDATE_MAX_BYTES + 16384, timeout=float(timeout) + 2.0
            )
        except Exception as e:
            last_err = _redact_sub_secrets(str(e)) or "ошибка запроса GitHub API"
            continue
        if rc != 0:
            last_err = _redact_sub_secrets((stderr_txt or "").strip()) or f"curl код {rc}"
            continue
        code, _loc, body = _split_http_headers_and_body(stdout_txt)
        if code in (403, 429):
            last_rate_limited = True
            last_err = f"Лимит запросов GitHub API (HTTP {code})"
            continue
        if code != 200:
            return {"ok": False, "rate_limited": False, "error": f"GitHub API вернул HTTP {code}"}
        if not body:
            return {"ok": False, "rate_limited": False, "error": "Пустой ответ GitHub API"}
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return {"ok": False, "rate_limited": False, "error": "Некорректный JSON от GitHub API"}
        if not isinstance(data, dict):
            return {"ok": False, "rate_limited": False, "error": "Неожиданный формат ответа GitHub API"}
        raw_tag = str(data.get("tag_name") or "").strip()
        if _parse_ver_tuple(raw_tag) is None:
            return {"ok": False, "rate_limited": False, "error": "Некорректный tag_name в ответе GitHub API"}
        latest_tag = raw_tag if raw_tag[0] in ("v", "V") else f"v{raw_tag}"
        rel_url = _validate_github_release_url(data.get("html_url"), allowed_url_prefix)
        pub_at = str(data.get("published_at") or "").strip()[:32]
        return {
            "ok": True,
            "rate_limited": False,
            "latest": latest_tag,
            "url": rel_url,
            "published_at": pub_at,
            "error": "",
        }
    return {"ok": False, "rate_limited": last_rate_limited, "error": last_err or "Не удалось подключиться к GitHub API"}


def _eval_bin_update_item(name, installed, remote):
    """Собирает итоговую запись статуса обновления для одного компонента."""
    latest = remote.get("latest") if remote.get("ok") else None
    err = "" if remote.get("ok") else str(remote.get("error") or "ошибка проверки")
    cur_t = _parse_ver_tuple(installed)
    lat_t = _parse_ver_tuple(latest)
    if cur_t is None or lat_t is None:
        status = "unknown"
    elif _cmp_ver_tuples(lat_t, cur_t) > 0:
        status = "update_available"
    else:
        status = "up_to_date"
    return {
        "name": name,
        "installed": installed,
        "latest": latest,
        "status": status,
        "url": str(remote.get("url") or "") if remote.get("ok") else "",
        "published_at": str(remote.get("published_at") or "") if remote.get("ok") else "",
        "error": err,
    }


def check_bin_updates(force=False):
    """Read-only проверка обновлений AdGuard Home и Xray-core через GitHub Releases API с TTL-кэшем и cooldown."""
    global _bin_update_cache, _bin_update_cache_ts, _bin_update_last_force_ts
    with _bin_update_lock:
        now_m = time.monotonic()
        if not force and _bin_update_cache is not None and (now_m - _bin_update_cache_ts) < _BIN_UPDATE_CACHE_TTL:
            res = copy.deepcopy(_bin_update_cache)
            res["cached"] = True
            res["cooldown"] = False
            return res
        if force and _bin_update_cache is not None and _bin_update_last_force_ts > 0.0 and (now_m - _bin_update_last_force_ts) < _BIN_UPDATE_FORCE_COOLDOWN:
            res = copy.deepcopy(_bin_update_cache)
            res["cached"] = True
            res["cooldown"] = True
            return res

        local_versions = {
            "adguard": _get_local_agh_version(),
            "xray": _get_local_xray_version(),
        }
        result = {
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }
        for key, label, api_url, url_prefix in _BIN_UPDATE_TARGETS:
            remote = _fetch_github_latest_release(api_url, url_prefix, timeout=10)
            result[key] = _eval_bin_update_item(label, local_versions.get(key), remote)

        _bin_update_cache = copy.deepcopy(result)
        _bin_update_cache_ts = time.monotonic()
        if force:
            _bin_update_last_force_ts = _bin_update_cache_ts
        return result


def format_bin_updates_html(res, alert_only=False):
    """Форматирует результат check_bin_updates() в безопасный Telegram HTML."""
    data = res if isinstance(res, dict) else {}
    header = "<b>🆕 Доступны обновления</b>" if alert_only else "<b>🔄 Обновления компонентов</b>"
    lines = [header]
    has_update = False
    if isinstance(data.get("project"), dict):
        proj_html = format_project_update_html(data["project"], alert_only=alert_only)
        if proj_html:
            lines.append(proj_html)
    for key, default_name in (("adguard", "AdGuard Home"), ("xray", "Xray-core")):
        item = data.get(key) if isinstance(data.get(key), dict) else {}
        status = item.get("status") or "unknown"
        if alert_only and status != "update_available":
            continue
        name = _esc_html(item.get("name") or default_name)
        installed = _esc_html(item.get("installed") or "не определена")
        latest = _esc_html(item.get("latest") or "не получена")
        if status == "update_available":
            has_update = True
            block = [f"🆕 <b>{name}</b>: <code>{installed}</code> → <code>{latest}</code>"]
            pub = str(item.get("published_at") or "").strip()[:10]
            url = str(item.get("url") or "").strip()
            meta = []
            if pub:
                meta.append(f"релиз {_esc_html(pub)}")
            if url:
                meta.append(f'<a href="{_esc_html(url)}">О релизе</a>')
            if meta:
                block.append(" · ".join(meta))
            lines.append("<blockquote>" + N.join(block) + "</blockquote>")
        elif status == "up_to_date":
            lines.append(f"<blockquote>✅ <b>{name}</b>: <code>{installed}</code> (актуальна)</blockquote>")
        else:
            err = str(item.get("error") or "").strip()
            err_line = f"{N}{_esc_html(err)}" if err else ""
            lines.append(f"<blockquote>⚠️ <b>{name}</b>: <code>{installed}</code> / <code>{latest}</code>{err_line}</blockquote>")

    if has_update:
        proj_cfg = bool((data.get("project") if isinstance(data.get("project"), dict) else {}).get("configured"))
        if proj_cfg:
            lines.append(
                "Обновление бинарников доступно через самообновление проекта "
                "(если изменился <code>versions.env</code>, выберите «Код + бинарники»)."
            )
        else:
            lines.append(
                "Обновление ставится вручную: обновите пины и SHA-256 в <code>versions.env</code>, "
                "затем выполните <code>sudo ./update.sh --upgrade-bins</code>."
            )
    if not alert_only:
        if data.get("cooldown"):
            lines.append("<i>⏳ Повторная проверка доступна раз в 60 с (показан кэш).</i>")
        elif data.get("cached"):
            lines.append("<i>💾 Показаны данные из кэша (TTL 15 мин).</i>")
        elif data.get("checked_at"):
            ts_str = time.strftime("%d.%m %H:%M", time.localtime(int(data["checked_at"])))
            lines.append(f"<i>Проверено: {_esc_html(ts_str)}</i>")
    return N.join(lines)


def _load_bin_update_notified():
    if os.path.exists(BIN_UPDATE_NOTIFIED_FILE):
        try:
            with open(BIN_UPDATE_NOTIFIED_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}
        except (OSError, ValueError):
            pass
    return dict(_bin_update_notified_mem)


def _save_bin_update_notified(state):
    global _bin_update_notified_mem
    clean = {str(k): str(v) for k, v in (state or {}).items() if isinstance(k, str) and isinstance(v, str)}
    _bin_update_notified_mem = dict(clean)
    try:
        _atomic_write(
            BIN_UPDATE_NOTIFIED_FILE,
            json.dumps(clean, ensure_ascii=False, sort_keys=True) + N,
            mode=0o600,
            root_own=True,
        )
    except OSError as e:
        sys.stderr.write(f"[bin_updates] Ошибка записи {BIN_UPDATE_NOTIFIED_FILE}: {e}\n")


def bin_updates_tick():
    """Фоновая проверка раз в 24 ч: возвращает HTML-алерт только для новых ещё не уведомлённых версий."""
    res = check_bin_updates(force=False)
    proj = check_project_update(force=False)
    notified = _load_bin_update_notified()
    new_keys = []
    alert_res = {
        "checked_at": res.get("checked_at"),
        "cached": False,
        "cooldown": False,
    }
    for key in ("adguard", "xray"):
        item = res.get(key) if isinstance(res.get(key), dict) else {}
        latest = str(item.get("latest") or "").strip()
        if item.get("status") == "update_available" and latest:
            if notified.get(key) != latest:
                new_keys.append((key, latest))
                alert_res[key] = dict(item)
            else:
                alert_res[key] = {"status": "up_to_date"}
        else:
            alert_res[key] = {"status": "up_to_date"}
    proj_id = ""
    if isinstance(proj, dict) and proj.get("configured") and proj.get("status") == "update_available":
        proj_repo = str(proj.get("repo") or "").strip()
        proj_mode = str(proj.get("mode") or "").strip()
        proj_ref = str(proj.get("ref") or "").strip()
        proj_val = str(proj.get("latest_sha") if proj_mode == "branch" else (proj.get("latest_version") or "")).strip()
        if proj_val:
            proj_id = f"{proj_repo}:{proj_mode}:{proj_ref}:{proj_val}"
            if notified.get("project") != proj_id:
                new_keys.append(("project", proj_id))
                alert_res["project"] = dict(proj)
    if not new_keys:
        return None
    for key, val in new_keys:
        notified[key] = val
    _save_bin_update_notified(notified)
    return format_bin_updates_html(alert_res, alert_only=True)


def _validate_project_repo(raw):
    """Строго проверяет формат owner/repo для GitHub."""
    s = str(raw or "").strip()
    if not s or ".." in s or not _PROJECT_REPO_RE.fullmatch(s):
        return ""
    owner, name = s.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        return ""
    return s


def _validate_project_ref(raw):
    """Строго проверяет имя ветки или тега Git (без .., ведущего/конечного /, пробелов)."""
    s = str(raw or "").strip()
    if (
        not s
        or s.startswith("/")
        or s.endswith("/")
        or "//" in s
        or ".." in s
        or "@{" in s
        or s.endswith(".lock")
        or not _PROJECT_REF_RE.fullmatch(s)
    ):
        return ""
    return s


def _validate_project_github_url(url, repo):
    """Допускает только HTTPS-ссылки GitHub внутри конкретного репозитория owner/repo."""
    valid_repo = _validate_project_repo(repo)
    if not valid_repo:
        return ""
    return _validate_github_release_url(url, f"https://github.com/{valid_repo}/")


def _redact_project_token(text, token=""):
    """Вырезает GitHub PAT из любых текстов ошибок и логов."""
    s = _redact_sub_secrets(str(text or ""))
    tok = str(token or "").strip()
    if tok and tok in s:
        s = s.replace(tok, "***")
    return s


def _build_github_curl_stdin(token):
    """Готовит stdin-конфиг curl (-K -) для безопасной передачи Bearer-токена без argv/ps."""
    tok = str(token or "").strip()
    if not tok:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tok):
        raise ValueError("Некорректные символы в VPNPI_GIT_TOKEN")
    esc = tok.replace("\\", "\\\\").replace('"', '\\"')
    return f'header = "Authorization: Bearer {esc}"\n'


def _load_project_update_env():
    """Читает переменные VPNPI_GIT_* из /etc/default/tg-bot (с fallback на /etc/tg-bot.env; tg-bot перекрывает даже пустым значением)."""
    env = {}
    for path in (PROJECT_UPDATE_ENV_ALT, TG_BOT_ENV):
        if not path or not os.path.isfile(path):
            continue
        try:
            loaded = load_env_file(path)
        except Exception:
            loaded = {}
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                env[k] = v
    return env


def _load_installed_env():
    """Читает текущую установленную версию/SHA проекта из /etc/vpnpi-installed.env."""
    if not os.path.isfile(INSTALLED_ENV_FILE):
        return {}
    try:
        data = load_env_file(INSTALLED_ENV_FILE)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _load_project_update_config():
    """Валидирует и возвращает конфигурацию проверки обновлений проекта."""
    env = _load_project_update_env()
    inst = _load_installed_env()
    raw_repo = str(env.get("VPNPI_GIT_REPO") or "").strip()
    raw_mode = str(env.get("VPNPI_GIT_MODE") or "releases").strip().lower()
    raw_ref = str(env.get("VPNPI_GIT_REF") or "main").strip()
    token = str(env.get("VPNPI_GIT_TOKEN") or "").strip()
    base = {
        "configured": False,
        "repo": "",
        "mode": raw_mode if raw_mode in ("releases", "branch") else "releases",
        "ref": "",
        "token": token,
        "error": "",
        "installed_version": str(inst.get("VPNPI_INSTALLED_VERSION") or "").strip() or None,
        "installed_sha": str(inst.get("VPNPI_INSTALLED_SHA") or "").strip() or None,
        "installed_ref": str(inst.get("VPNPI_INSTALLED_REF") or "").strip() or None,
        "updated_at": str(inst.get("VPNPI_UPDATED_AT") or "").strip(),
    }
    if not raw_repo:
        return base
    repo = _validate_project_repo(raw_repo)
    if not repo:
        base["error"] = "Некорректный VPNPI_GIT_REPO (ожидается owner/repo)"
        return base
    if raw_mode not in ("releases", "branch"):
        base["repo"] = repo
        base["error"] = "Некорректный VPNPI_GIT_MODE (ожидается releases или branch)"
        return base
    if raw_mode == "branch":
        ref = _validate_project_ref(raw_ref)
        if not ref:
            base["repo"] = repo
            base["error"] = "Некорректный VPNPI_GIT_REF"
            return base
    else:
        ref = _validate_project_ref(raw_ref) if raw_ref else "main"
    if token and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in token):
        base["repo"] = repo
        base["ref"] = ref
        base["token"] = ""
        base["error"] = "Некорректный VPNPI_GIT_TOKEN"
        return base
    base["configured"] = True
    base["repo"] = repo
    base["mode"] = raw_mode
    base["ref"] = ref
    return base


def _fetch_github_json(api_url, token="", timeout=10):
    """Запрашивает JSON у GitHub API (токен строго через stdin curl -K -, лимит 256 КБ)."""
    try:
        stdin_text = _build_github_curl_stdin(token)
    except ValueError as e:
        return {"ok": False, "status": 0, "error": str(e)}
    last_err = ""
    for proxy_url in _bin_update_proxy_candidates():
        cmd = [
            "curl", "-4sS", "-D", "-",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-time", str(int(timeout)),
            "--max-filesize", str(_BIN_UPDATE_MAX_BYTES),
            "-H", "Accept: application/vnd.github+json",
            "-A", "sbc-vpn-gateway",
        ]
        if stdin_text:
            cmd.extend(["-K", "-"])
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        cmd.append(api_url)
        try:
            rc, stdout_txt, stderr_txt = _run_curl_sub_bounded(
                cmd, stdin_text, max_bytes=_BIN_UPDATE_MAX_BYTES + 16384, timeout=float(timeout) + 2.0
            )
        except Exception as e:
            last_err = _redact_project_token(str(e), token) or "ошибка запроса GitHub API"
            continue
        if rc != 0:
            last_err = _redact_project_token((stderr_txt or "").strip(), token) or f"curl код {rc}"
            continue
        code, _loc, body = _split_http_headers_and_body(stdout_txt)
        if code == 401:
            return {"ok": False, "status": code, "error": "Ошибка авторизации GitHub API (HTTP 401)"}
        if code in (403, 429):
            last_err = f"Лимит или запрет запросов GitHub API (HTTP {code})"
            continue
        if code == 404:
            return {"ok": False, "status": code, "error": "Репозиторий, релиз или ветка не найдены (HTTP 404)"}
        if code != 200:
            return {"ok": False, "status": code, "error": f"GitHub API вернул HTTP {code}"}
        if not body:
            return {"ok": False, "status": code, "error": "Пустой ответ GitHub API"}
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return {"ok": False, "status": code, "error": "Некорректный JSON от GitHub API"}
        if not isinstance(data, dict):
            return {"ok": False, "status": code, "error": "Неожиданный формат ответа GitHub API"}
        return {"ok": True, "status": code, "data": data, "error": ""}
    return {"ok": False, "status": 0, "error": last_err or "Не удалось подключиться к GitHub API"}


def _shas_match(a, b):
    sa = str(a or "").strip().lower()
    sb = str(b or "").strip().lower()
    if len(sa) < 7 or len(sb) < 7:
        return False
    return sa.startswith(sb) or sb.startswith(sa)


def _norm_project_ver(raw):
    s = str(raw or "").strip()
    if not s:
        return None
    if _parse_ver_tuple(s) is None:
        return None
    return s if s[0] in ("v", "V") else f"v{s}"


def _project_token_fp(token):
    tok = str(token or "").strip()
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8] if tok else ""


def _project_cache_matches(cache, cfg):
    if not isinstance(cache, dict):
        return False
    if cache.get("repo") != cfg["repo"] or cache.get("mode") != cfg["mode"]:
        return False
    if cache.get("_token_fp", "") != _project_token_fp(cfg.get("token", "")):
        return False
    if cfg["mode"] == "branch" and cache.get("ref") != cfg["ref"]:
        return False
    return True


def _recompute_project_status(res, cfg):
    """Пересчитывает status относительно актуальных installed_version/installed_sha на диске."""
    mode = str(res.get("mode") or cfg.get("mode") or "releases")
    if res.get("error"):
        return "unknown"
    if mode == "releases":
        cur_t = _parse_ver_tuple(cfg.get("installed_version"))
        lat_t = _parse_ver_tuple(res.get("latest_version"))
        if cur_t is None or lat_t is None:
            return "unknown"
        return "update_available" if _cmp_ver_tuples(lat_t, cur_t) > 0 else "up_to_date"
    lat_sha = str(res.get("latest_sha") or "").strip()
    cur_sha = str(cfg.get("installed_sha") or "").strip()
    if not lat_sha or not cur_sha:
        return "unknown"
    return "up_to_date" if _shas_match(cur_sha, lat_sha) else "update_available"


def check_project_update(force=False):
    """Read-only проверка обновлений самого проекта из GitHub (releases или branch) с TTL-кэшем."""
    global _project_update_cache, _project_update_cache_ts, _project_update_last_force_ts
    cfg = _load_project_update_config()
    if not cfg["configured"]:
        return {
            "configured": False,
            "mode": cfg["mode"],
            "repo": cfg["repo"],
            "ref": cfg["ref"],
            "installed_version": cfg["installed_version"],
            "installed_sha": cfg["installed_sha"],
            "latest_version": None,
            "latest_sha": None,
            "status": "unknown" if cfg["error"] else "unconfigured",
            "url": "",
            "published_at": "",
            "error": cfg["error"],
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }

    with _project_update_lock:
        now_m = time.monotonic()
        cache_ttl = _PROJECT_ERROR_CACHE_TTL if (
            isinstance(_project_update_cache, dict) and (
                _project_update_cache.get("error") or _project_update_cache.get("status") == "unknown"
            )
        ) else _BIN_UPDATE_CACHE_TTL
        if (
            not force
            and _project_cache_matches(_project_update_cache, cfg)
            and (now_m - _project_update_cache_ts) < cache_ttl
        ):
            res = copy.deepcopy(_project_update_cache)
            res.pop("_token_fp", None)
            res["installed_version"] = cfg["installed_version"]
            res["installed_sha"] = cfg["installed_sha"]
            res["status"] = _recompute_project_status(res, cfg)
            res["cached"] = True
            res["cooldown"] = False
            return res
        if (
            force
            and _project_cache_matches(_project_update_cache, cfg)
            and _project_update_last_force_ts > 0.0
            and (now_m - _project_update_last_force_ts) < _BIN_UPDATE_FORCE_COOLDOWN
        ):
            res = copy.deepcopy(_project_update_cache)
            res.pop("_token_fp", None)
            res["installed_version"] = cfg["installed_version"]
            res["installed_sha"] = cfg["installed_sha"]
            res["status"] = _recompute_project_status(res, cfg)
            res["cached"] = True
            res["cooldown"] = True
            return res

        repo = cfg["repo"]
        mode = cfg["mode"]
        ref = cfg["ref"]
        out = {
            "configured": True,
            "mode": mode,
            "repo": repo,
            "ref": ref,
            "installed_version": cfg["installed_version"],
            "installed_sha": cfg["installed_sha"],
            "latest_version": None,
            "latest_sha": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": "",
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }
        if mode == "releases":
            api_url = f"https://api.github.com/repos/{repo}/releases/latest"
            resp = _fetch_github_json(api_url, token=cfg["token"], timeout=10)
            if not resp.get("ok"):
                out["error"] = resp.get("error") or "ошибка проверки релиза"
            else:
                data = resp["data"]
                raw_tag = str(data.get("tag_name") or "").strip()
                lat_ver = _norm_project_ver(raw_tag)
                valid_tag_ref = _validate_project_ref(raw_tag) if lat_ver else ""
                if not lat_ver or not valid_tag_ref:
                    out["error"] = "Некорректный tag_name в ответе GitHub API"
                    out["status"] = "unknown"
                else:
                    out["latest_version"] = lat_ver
                    out["ref"] = valid_tag_ref
                    out["url"] = _validate_project_github_url(data.get("html_url"), repo)
                    out["published_at"] = str(data.get("published_at") or "").strip()[:32]
                    out["status"] = _recompute_project_status(out, cfg)
        else:
            quoted_ref = urllib.parse.quote(ref, safe="/")
            api_url = f"https://api.github.com/repos/{repo}/commits/{quoted_ref}"
            resp = _fetch_github_json(api_url, token=cfg["token"], timeout=10)
            if not resp.get("ok"):
                out["error"] = resp.get("error") or "ошибка проверки ветки"
            else:
                data = resp["data"]
                raw_sha = str(data.get("sha") or "").strip()
                if not _PROJECT_SHA_RE.fullmatch(raw_sha):
                    out["error"] = "Некорректный SHA в ответе GitHub API"
                else:
                    out["latest_sha"] = raw_sha
                    out["url"] = _validate_project_github_url(data.get("html_url"), repo)
                    commit_obj = data.get("commit") if isinstance(data.get("commit"), dict) else {}
                    committer = commit_obj.get("committer") if isinstance(commit_obj.get("committer"), dict) else {}
                    author = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
                    out["published_at"] = str(committer.get("date") or author.get("date") or "").strip()[:32]
                    out["status"] = _recompute_project_status(out, cfg)

        cached_copy = copy.deepcopy(out)
        cached_copy["_token_fp"] = _project_token_fp(cfg["token"])
        _project_update_cache = cached_copy
        _project_update_cache_ts = time.monotonic()
        if force:
            _project_update_last_force_ts = _project_update_cache_ts
        return out


def format_project_update_html(proj, alert_only=False):
    """Форматирует статус обновления самого проекта в безопасный Telegram HTML."""
    p = proj if isinstance(proj, dict) else {}
    status = str(p.get("status") or "unknown")
    if alert_only and status != "update_available":
        return ""
    if not p.get("configured"):
        err = str(p.get("error") or "").strip()
        if err:
            return f"<blockquote>⚠️ <b>Проект (Git)</b>: {_esc_html(err)}</blockquote>"
        return "<blockquote>⚪ <b>Проект (Git)</b>: не настроен (<code>VPNPI_GIT_REPO</code> не задан)</blockquote>"
    mode = str(p.get("mode") or "releases")
    if mode == "branch":
        cur_sha = str(p.get("installed_sha") or "").strip()
        lat_sha = str(p.get("latest_sha") or "").strip()
        cur_lbl = _esc_html(cur_sha[:12] if cur_sha else "не определён")
        lat_lbl = _esc_html(lat_sha[:12] if lat_sha else "не получен")
        link_lbl = "Коммит"
    else:
        cur_lbl = _esc_html(p.get("installed_version") or "не определена")
        lat_lbl = _esc_html(p.get("latest_version") or "не получена")
        link_lbl = "О релизе"
    url = str(p.get("url") or "").strip()
    pub = str(p.get("published_at") or "").strip()[:10]
    if status == "update_available":
        block = [f"🆕 <b>Проект (Git)</b>: <code>{cur_lbl}</code> → <code>{lat_lbl}</code>"]
        meta = []
        if pub:
            meta.append(_esc_html(pub))
        if url:
            meta.append(f'<a href="{_esc_html(url)}">{link_lbl}</a>')
        if meta:
            block.append(" · ".join(meta))
        return "<blockquote>" + N.join(block) + "</blockquote>"
    if status == "up_to_date":
        return f"<blockquote>✅ <b>Проект (Git)</b>: <code>{cur_lbl}</code> (актуальна)</blockquote>"
    err = str(p.get("error") or "").strip()
    err_line = f"{N}{_esc_html(err)}" if err else ""
    return f"<blockquote>⚠️ <b>Проект (Git)</b>: <code>{cur_lbl}</code> / <code>{lat_lbl}</code>{err_line}</blockquote>"


def _project_upd_root():
    base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else tempfile.gettempdir()
    return os.path.realpath(base)


def _is_safe_project_stage_dir(path):
    """Проверяет, что каталог — изолированный vpnpi-upd-* внутри _project_upd_root(), не симлинк."""
    if not path or not isinstance(path, str):
        return False
    if os.path.islink(path) or not os.path.isdir(path):
        return False
    rp = os.path.realpath(path)
    root = _project_upd_root()
    if os.path.dirname(rp) != root:
        return False
    if not os.path.basename(rp).startswith("vpnpi-upd-"):
        return False
    return True


def _self_update_active():
    """Возвращает True, если юнит vpnpi-self-update активен или занят /run/vpnpi-update.lock."""
    try:
        res = sp.run(
            ["systemctl", "show", "-p", "ActiveState", "--value", _SELF_UPDATE_UNIT],
            stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=3,
        )
        state = (res.stdout or "").strip().lower()
        if res.returncode == 0 and state in ("active", "activating", "deactivating", "reloading"):
            return True
    except Exception:
        pass
    if fcntl is not None and os.access("/run", os.W_OK):
        lock_path = "/run/vpnpi-update.lock"
        fd = None
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return False


def _parse_last_http_code_from_headers(hdr_path):
    try:
        with open(hdr_path, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read(65536)
    except OSError:
        return 0
    code = 0
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("HTTP/"):
            parts = s.split()
            if len(parts) > 1 and parts[1].isdigit():
                code = int(parts[1])
    return code


def _download_github_tarball(api_url, dest_path, token="", timeout=60):
    """Скачивает GitHub tarball потоково (O_CREAT|O_EXCL 0600) с жёстким лимитом байт и токеном через stdin."""
    try:
        stdin_text = _build_github_curl_stdin(token)
    except ValueError as e:
        return False, str(e)
    stdin_bytes = stdin_text.encode("utf-8") if stdin_text else None
    last_err = ""
    hdr_dir = os.path.dirname(os.path.abspath(dest_path)) or _project_upd_root()
    for proxy_url in _bin_update_proxy_candidates():
        try:
            if os.path.lexists(dest_path):
                os.unlink(dest_path)
        except OSError:
            pass
        hdr_fd = None
        hdr_path = ""
        dst_fd = None
        proc = None
        timer = None
        err_chunks = []
        t_err = None
        timed_out = [False]
        oversized = [False]
        try:
            hdr_fd, hdr_path = tempfile.mkstemp(prefix=".hdr-", dir=hdr_dir)
            os.close(hdr_fd)
            hdr_fd = None
            if hasattr(os, "chmod"):
                os.chmod(hdr_path, 0o600)
            dst_fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            cmd = [
                "curl", "-4sSL",
                "--proto", "=https", "--proto-redir", "=https",
                "--max-time", str(int(timeout)),
                "--max-filesize", str(_PROJECT_TARBALL_MAX_BYTES),
                "-H", "Accept: application/vnd.github+json",
                "-A", "sbc-vpn-gateway",
                "-D", hdr_path,
            ]
            if stdin_text:
                cmd.extend(["-K", "-"])
            if proxy_url:
                cmd.extend(["--proxy", proxy_url])
            cmd.append(api_url)
            proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)

            def _drain_err():
                try:
                    got = 0
                    while True:
                        chunk = proc.stderr.read(1024)
                        if not chunk:
                            break
                        if got < 4096:
                            take = chunk[:4096 - got]
                            err_chunks.append(take)
                            got += len(take)
                except Exception:
                    pass

            t_err = threading.Thread(target=_drain_err, daemon=True)
            t_err.start()

            def _kill_dl():
                timed_out[0] = True
                try:
                    proc.kill()
                except Exception:
                    pass

            timer = threading.Timer(float(timeout) + 5.0, _kill_dl)
            timer.daemon = True
            timer.start()

            if proc.stdin is not None:
                try:
                    if stdin_bytes:
                        proc.stdin.write(stdin_bytes)
                    proc.stdin.close()
                except OSError:
                    pass

            total = 0
            with os.fdopen(dst_fd, "wb") as out_f:
                dst_fd = None
                if proc.stdout is not None:
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > _PROJECT_TARBALL_MAX_BYTES:
                            oversized[0] = True
                            try:
                                proc.kill()
                            except Exception:
                                pass
                            break
                        out_f.write(chunk)
            rc = proc.wait(timeout=5)
        except sp.TimeoutExpired:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            last_err = "таймаут загрузки архива GitHub"
            continue
        except OSError as e:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            last_err = _redact_project_token(str(e), token) or "ошибка загрузки архива GitHub"
            continue
        finally:
            if timer is not None:
                timer.cancel()
            if dst_fd is not None:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
            if proc is not None:
                for strm in (proc.stdin, proc.stdout):
                    if strm is not None:
                        try:
                            strm.close()
                        except Exception:
                            pass
            if t_err is not None:
                t_err.join(timeout=1.0)
            if proc is not None and proc.stderr is not None:
                try:
                    proc.stderr.close()
                except Exception:
                    pass
            http_code = _parse_last_http_code_from_headers(hdr_path) if hdr_path else 0
            if hdr_path:
                _remove_path_safe(hdr_path)

        if oversized[0]:
            _remove_path_safe(dest_path)
            return False, "Размер архива превышает лимит 15 МБ"
        if timed_out[0]:
            last_err = "таймаут загрузки архива GitHub"
            continue
        if http_code == 401:
            _remove_path_safe(dest_path)
            return False, "Ошибка авторизации GitHub API (HTTP 401)"
        if http_code in (403, 429):
            last_err = f"Лимит или запрет запросов GitHub API (HTTP {http_code})"
            continue
        if rc != 0:
            err_s = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
            last_err = _redact_project_token(err_s, token) or f"curl код {rc}"
            continue
        if http_code == 404:
            _remove_path_safe(dest_path)
            return False, "Архив релиза или ветки не найден (HTTP 404)"
        if http_code != 200:
            _remove_path_safe(dest_path)
            return False, f"GitHub API вернул HTTP {http_code}"
        try:
            sz = os.path.getsize(dest_path)
            if sz <= 0:
                _remove_path_safe(dest_path)
                return False, "Скачанный архив пуст"
            if sz > _PROJECT_TARBALL_MAX_BYTES:
                _remove_path_safe(dest_path)
                return False, "Размер архива превышает лимит 15 МБ"
            if hasattr(os, "chmod"):
                os.chmod(dest_path, 0o600)
        except OSError as e:
            _remove_path_safe(dest_path)
            return False, _redact_project_token(str(e), token)
        return True, ""
    _remove_path_safe(dest_path)
    return False, last_err or "Не удалось скачать архив из GitHub"


def _remove_path_safe(path):
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
        elif os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=False)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _ensure_within_dir(dest_abs, path):
    rp = os.path.realpath(path)
    if os.path.commonpath([dest_abs, rp]) != dest_abs:
        raise ValueError("Обнаружен выход пути за пределы каталога распаковки")


_PROJECT_GZIP_MAX_BYTES = 96 * 1024 * 1024
_SELF_UPDATE_LOG_TTL = 3600.0


class _BoundedReadStream:
    """Обёртка над потоком GzipFile с жёстким лимитом распакованных байт (защита от gzip-бомбы)."""

    def __init__(self, stream, max_bytes):
        self._stream = stream
        self._max_bytes = int(max_bytes)
        self._total = 0

    def read(self, size=-1):
        data = self._stream.read(size)
        if data:
            self._total += len(data)
            if self._total > self._max_bytes:
                raise ValueError("Распакованный поток gzip превышает допустимый лимит 96 МБ")
        return data


def _cleanup_stale_project_update_artifacts(now_ts=None):
    """Удаляет осиротевшие каталоги vpnpi-upd-* и логи vpnpi-self-update-log.* старше TTL."""
    if _self_update_active():
        return
    now_v = time.time() if now_ts is None else float(now_ts)
    try:
        root = _project_upd_root()
        for entry in os.listdir(root):
            if not entry.startswith("vpnpi-upd-"):
                continue
            cand = os.path.join(root, entry)
            if not _is_safe_project_stage_dir(cand):
                continue
            try:
                if (now_v - os.path.getmtime(cand)) > _PROJECT_PREP_TTL:
                    _remove_path_safe(cand)
            except OSError:
                pass
    except OSError:
        pass
    try:
        res_dir = os.path.dirname(PROJECT_RESULT_FILE) or "/run"
        if os.path.isdir(res_dir) and not os.path.islink(res_dir):
            for entry in os.listdir(res_dir):
                if not entry.startswith("vpnpi-self-update-log."):
                    continue
                cand = os.path.join(res_dir, entry)
                if os.path.islink(cand) or not os.path.isfile(cand):
                    continue
                try:
                    if (now_v - os.path.getmtime(cand)) > _SELF_UPDATE_LOG_TTL:
                        _remove_path_safe(cand)
                except OSError:
                    pass
    except OSError:
        pass


def _extract_single_tar_member(tf, member, dest_abs, state, nofollow):
    """Извлекает одну проверенную запись tarball внутри dest_abs с учётом лимитов."""
    try:
        state["count"] += 1
        if state["count"] > _PROJECT_EXTRACT_MAX_MEMBERS:
            raise ValueError("Слишком много файлов в архиве обновления")
        if member.issym() or member.islnk() or member.isdev() or member.ischr() or member.isblk() or member.isfifo():
            raise ValueError("Запрещённый тип файла (symlink/hardlink/device/fifo) в архиве")
        raw_name = member.name or ""
        if "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
            raise ValueError("Небезопасный путь в архиве обновления")
        parts = [p for p in raw_name.split("/") if p not in ("", ".")]
        if not parts:
            return
        if any(p == ".." for p in parts):
            raise ValueError("Обнаружен path traversal (..) в архиве обновления")
        if state["root_prefix"] is None:
            state["root_prefix"] = parts[0]
        elif parts[0] != state["root_prefix"]:
            raise ValueError("Архив содержит несколько корневых каталогов")
        rel_parts = parts[1:]
        if not rel_parts:
            if member.isdir():
                return
            raise ValueError("Неожиданный файл на верхнем уровне архива")

        target = os.path.join(dest_abs, *rel_parts)
        target_norm = os.path.normpath(target)
        if os.path.commonpath([dest_abs, target_norm]) != dest_abs:
            raise ValueError("Выход пути за пределы каталога распаковки")
        parent_dir = os.path.dirname(target_norm)
        if os.path.exists(parent_dir):
            _ensure_within_dir(dest_abs, parent_dir)

        if member.isdir():
            os.makedirs(target_norm, mode=0o755, exist_ok=True)
            _ensure_within_dir(dest_abs, target_norm)
        elif member.isreg():
            if member.size < 0 or (state["bytes"] + member.size) > _PROJECT_EXTRACT_MAX_BYTES:
                raise ValueError("Распакованный архив превышает допустимый размер")
            os.makedirs(parent_dir, mode=0o755, exist_ok=True)
            _ensure_within_dir(dest_abs, parent_dir)
            if os.path.islink(target_norm):
                raise ValueError("Запрещена перезапись через симлинк")
            src_f = tf.extractfile(member)
            if src_f is None:
                raise ValueError("Не удалось прочитать файл из архива")
            safe_mode = 0o755 if (member.mode & 0o111) else 0o644
            out_fd = os.open(target_norm, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, safe_mode)
            with src_f, os.fdopen(out_fd, "wb") as out_f:
                while True:
                    chunk = src_f.read(65536)
                    if not chunk:
                        break
                    state["bytes"] += len(chunk)
                    if state["bytes"] > _PROJECT_EXTRACT_MAX_BYTES:
                        raise ValueError("Распакованный архив превышает допустимый размер")
                    out_f.write(chunk)
            if hasattr(os, "chmod"):
                os.chmod(target_norm, safe_mode)
        else:
            raise ValueError("Неподдерживаемый тип записи в архиве обновления")
    finally:
        tf.members.clear()


def _safe_extract_github_tarball(tar_path, dest_dir):
    """Потоково и безопасно распаковывает GitHub tarball: без .., абсолютных путей, ссылок и device/fifo."""
    if not os.path.isfile(tar_path) or os.path.islink(tar_path):
        raise ValueError("Архив обновления не найден или является симлинком")
    _remove_path_safe(dest_dir)
    os.makedirs(dest_dir, mode=0o700, exist_ok=False)
    dest_abs = os.path.realpath(dest_dir)
    state = {"root_prefix": None, "bytes": 0, "count": 0}
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    with open(tar_path, "rb") as raw_f, gzip.GzipFile(fileobj=raw_f, mode="rb") as gz_f:
        bounded_gz = _BoundedReadStream(gz_f, _PROJECT_GZIP_MAX_BYTES)
        with tarfile.open(fileobj=bounded_gz, mode="r|") as tf:
            for member in tf:
                _extract_single_tar_member(tf, member, dest_abs, state, nofollow)

    update_sh = os.path.join(dest_abs, "update.sh")
    if not os.path.isfile(update_sh) or os.path.islink(update_sh):
        raise ValueError("В архиве обновления отсутствует update.sh")
    _ensure_within_dir(dest_abs, update_sh)
    if hasattr(os, "chmod"):
        os.chmod(update_sh, 0o755)
    return update_sh


def _compare_candidate_versions_env(cand_dir):
    """Сравнивает versions.env из подготовленного архива с установленными бинарниками."""
    vf = os.path.join(cand_dir, "versions.env")
    if not os.path.isfile(vf) or os.path.islink(vf):
        return False, ""
    try:
        kv = load_env_file(vf)
    except Exception:
        return False, ""
    diffs = []
    cand_agh = _norm_project_ver(kv.get("ADGUARD_VERSION"))
    cur_agh = _get_local_agh_version()
    if cand_agh and cur_agh and cand_agh != cur_agh:
        diffs.append(f"AdGuardHome: {cur_agh} -> {cand_agh}")
    elif cand_agh and not cur_agh:
        diffs.append(f"AdGuardHome: {cand_agh}")
    cand_xr = _norm_project_ver(kv.get("XRAY_VERSION"))
    cur_xr = _get_local_xray_version()
    if cand_xr and cur_xr and cand_xr != cur_xr:
        diffs.append(f"Xray-core: {cur_xr} -> {cand_xr}")
    elif cand_xr and not cur_xr:
        diffs.append(f"Xray-core: {cand_xr}")
    return bool(diffs), "; ".join(diffs)


def _read_candidate_version_file(cand_dir):
    vf = os.path.join(cand_dir, "VERSION")
    if not os.path.isfile(vf) or os.path.islink(vf):
        return ""
    try:
        with open(vf, encoding="utf-8", errors="ignore") as f:
            line = f.readline().strip()
        return _norm_project_ver(line) or ""
    except OSError:
        return ""


def _cancel_prepared_project_update_unlocked(stage_dir=None):
    """Удаляет метаданные и изолированный каталог подготовленного обновления (вызывать под _project_prep_lock)."""
    dirs_to_clean = set()
    if stage_dir and _is_safe_project_stage_dir(stage_dir):
        dirs_to_clean.add(os.path.realpath(stage_dir))
    if os.path.isfile(PROJECT_PREP_FILE) and not os.path.islink(PROJECT_PREP_FILE):
        try:
            with open(PROJECT_PREP_FILE, encoding="utf-8") as f:
                meta = json.load(f)
            if isinstance(meta, dict):
                cand_stage = str(meta.get("stage_dir") or "").strip()
                if cand_stage and _is_safe_project_stage_dir(cand_stage):
                    dirs_to_clean.add(os.path.realpath(cand_stage))
        except (OSError, ValueError):
            pass
    _remove_path_safe(PROJECT_PREP_FILE)
    for d in dirs_to_clean:
        _remove_path_safe(d)
    return True


def cancel_prepared_project_update():
    """Под _project_prep_lock удаляет подготовленный изолированный каталог и метаданные обновления."""
    if not _project_prep_lock.acquire(blocking=False):
        return False
    try:
        if _self_update_active():
            return False
        return _cancel_prepared_project_update_unlocked()
    finally:
        _project_prep_lock.release()


def prepare_project_update():
    """Скачивает релиз/коммит в изолированный каталог 0700, безопасно распаковывает и гоняет update.sh --dry-run."""
    if not _project_prep_lock.acquire(blocking=False):
        return {"ok": False, "error": "Подготовка или установка обновления уже выполняется."}
    stage_dir = ""
    try:
        if _self_update_active():
            return {"ok": False, "error": "Обновление уже выполняется (vpnpi-self-update / vpnpi-update.lock)."}
        cfg = _load_project_update_config()
        if not cfg["configured"]:
            return {"ok": False, "error": cfg["error"] or "Обновление проекта не настроено."}
        upd = check_project_update(force=False)
        if not upd.get("configured") or upd.get("error") or upd.get("status") != "update_available":
            return {"ok": False, "error": upd.get("error") or "Обновление не требуется или недоступно."}
        mode = cfg["mode"]
        if mode == "releases":
            target_ref = _validate_project_ref(upd.get("ref") or upd.get("latest_version") or "")
        else:
            raw_sha = str(upd.get("latest_sha") or "").strip()
            target_ref = raw_sha if _PROJECT_SHA_RE.fullmatch(raw_sha) else ""
        if not target_ref:
            return {"ok": False, "error": upd.get("error") or "Не удалось определить целевую версию или коммит."}

        _cancel_prepared_project_update_unlocked()
        _cleanup_stale_project_update_artifacts()
        base_dir = _project_upd_root()
        stage_dir = tempfile.mkdtemp(prefix="vpnpi-upd-", dir=base_dir)
        if hasattr(os, "chmod"):
            os.chmod(stage_dir, 0o700)
        tarball_path = os.path.join(stage_dir, "pkg.tar.gz")
        extract_dir = os.path.join(stage_dir, "src")

        repo = cfg["repo"]
        tar_url = f"https://api.github.com/repos/{repo}/tarball/{urllib.parse.quote(target_ref, safe='/')}"
        ok_dl, dl_err = _download_github_tarball(tar_url, tarball_path, token=cfg["token"], timeout=60)
        if not ok_dl:
            _cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": dl_err}

        try:
            update_sh = _safe_extract_github_tarball(tarball_path, extract_dir)
        except Exception as e:
            _cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"Ошибка распаковки: {_redact_project_token(e, cfg['token'])}"}
        _remove_path_safe(tarball_path)

        dry_env = {
            "PATH": os.environ.get("PATH") or "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": os.environ.get("HOME") or "/root",
            "LANG": os.environ.get("LANG") or "C.UTF-8",
        }
        try:
            proc = sp.run(
                [update_sh, "--dry-run"],
                cwd=extract_dir,
                stdout=sp.PIPE,
                stderr=sp.STDOUT,
                text=True,
                timeout=60,
                check=False,
                env=dry_env,
            )
            raw_out = _redact_project_token(proc.stdout or "", cfg["token"]).strip()
            rc = proc.returncode
        except sp.TimeoutExpired:
            _cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": "Таймаут выполнения update.sh --dry-run"}
        except OSError as e:
            _cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"Ошибка запуска update.sh --dry-run: {_redact_project_token(e, cfg['token'])}"}

        preview = raw_out[-_PROJECT_PREVIEW_MAX_CHARS:] if len(raw_out) > _PROJECT_PREVIEW_MAX_CHARS else raw_out
        if rc != 0:
            _cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"update.sh --dry-run завершился с кодом {rc}", "preview": preview}

        bins_changed, bins_summary = _compare_candidate_versions_env(extract_dir)
        cand_ver = upd.get("latest_version") or _read_candidate_version_file(extract_dir) or ""
        cand_sha = str(upd.get("latest_sha") or "").strip()
        meta = {
            "repo": repo,
            "mode": mode,
            "ref": target_ref,
            "version": cand_ver,
            "sha": cand_sha,
            "stage_dir": os.path.realpath(stage_dir),
            "dir": os.path.realpath(extract_dir),
            "tarball": os.path.realpath(tarball_path),
            "bins_changed": bool(bins_changed),
            "bins_summary": bins_summary,
            "prepared_at": int(time.time()),
        }
        _atomic_write(
            PROJECT_PREP_FILE,
            json.dumps(meta, ensure_ascii=False, sort_keys=True) + N,
            mode=0o600,
            root_own=True,
        )
        stage_dir = ""
        return {
            "ok": True,
            "preview": preview,
            "dry_run_rc": rc,
            "version": cand_ver,
            "sha": cand_sha,
            "ref": target_ref,
            "bins_changed": bool(bins_changed),
            "bins_summary": bins_summary,
            "prepared_at": meta["prepared_at"],
        }
    finally:
        if stage_dir:
            _remove_path_safe(stage_dir)
        _project_prep_lock.release()


def _sanitize_install_meta_val(raw, allow_sha=False):
    s = str(raw or "").strip()
    if not s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        return ""
    if allow_sha:
        return s if _PROJECT_SHA_RE.fullmatch(s) else ""
    return _validate_project_ref(s)


def _redact_self_update_tail(tail):
    proj_env = _load_project_update_env()
    sub_env, secrets = _load_log_redact_context(extra_secrets=(
        proj_env.get("VPNPI_GIT_TOKEN", ""),
        os.environ.get("VPNPI_GIT_TOKEN", ""),
        os.environ.get("TG_BOT_TOKEN", ""),
    ))
    return _redact_sub_secrets(str(tail or ""), env=sub_env, extra_secrets=secrets)


def _write_self_update_runner(runner_path, content):
    """Атомарно записывает runner-скрипт самообновления с правами 0700 (root:root, O_NOFOLLOW)."""
    if os.path.islink(runner_path):
        raise OSError("Runner path is a symlink")
    dname = os.path.dirname(runner_path) or "."
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = ""
    fd = None
    for _ in range(8):
        cand = os.path.join(dname, f".runner-{os.urandom(6).hex()}.tmp")
        try:
            fd = os.open(cand, flags, 0o700)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if fd is None:
        raise OSError("Failed to allocate unique temporary runner path")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            fd = None
            if hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), 0o700)
            if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.fchown(f.fileno(), 0, 0)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, runner_path)
        _fsync_dir(dname)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path:
            _remove_path_safe(tmp_path)
        raise


def apply_prepared_project_update(upgrade_bins=False, expected_prepared_at=None):
    """Запускает подготовленный update.sh отвязанно через systemd-run с сохранением итога в /run."""
    if not _project_prep_lock.acquire(blocking=False):
        return {"ok": False, "error": "Подготовка или установка обновления уже выполняется."}
    try:
        if _self_update_active():
            return {"ok": False, "error": "Самообновление уже выполняется (vpnpi-self-update / vpnpi-update.lock)."}
        if not os.path.isfile(PROJECT_PREP_FILE) or os.path.islink(PROJECT_PREP_FILE):
            return {"ok": False, "error": "Нет подготовленного обновления. Сначала нажмите «Подготовить обновление»."}
        try:
            with open(PROJECT_PREP_FILE, encoding="utf-8") as f:
                raw_meta = f.read()
            meta = json.loads(raw_meta)
        except (OSError, ValueError):
            _cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Метаданные подготовленного обновления повреждены."}
        if not isinstance(meta, dict):
            _cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Некорректный формат метаданных обновления."}

        prepared_at = int(meta.get("prepared_at") or 0)
        if prepared_at <= 0 or (time.time() - prepared_at) > _PROJECT_PREP_TTL:
            _cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Подготовленный пакет устарел (TTL 15 мин). Подготовьте обновление заново."}
        if expected_prepared_at is not None:
            try:
                exp_ts = int(expected_prepared_at)
            except (TypeError, ValueError):
                return {"ok": False, "error": "Некорректный идентификатор подготовленного обновления."}
            if exp_ts != prepared_at:
                return {"ok": False, "error": "Пакет обновления изменился или кнопка устарела — подготовьте заново."}

        stage_dir = str(meta.get("stage_dir") or "").strip()
        if not _is_safe_project_stage_dir(stage_dir):
            _cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Каталог подготовленного обновления отсутствует или некорректен."}
        stage_real = os.path.realpath(stage_dir)
        meta_dir = os.path.realpath(str(meta.get("dir") or ""))
        if not meta_dir or os.path.commonpath([stage_real, meta_dir]) != stage_real or not os.path.isdir(meta_dir):
            _cancel_prepared_project_update_unlocked(stage_dir=stage_real)
            return {"ok": False, "error": "Каталог исходников обновления отсутствует или некорректен."}
        update_sh = os.path.join(meta_dir, "update.sh")
        if not os.path.isfile(update_sh) or os.path.islink(update_sh):
            _cancel_prepared_project_update_unlocked(stage_dir=stage_real)
            return {"ok": False, "error": "В подготовленном каталоге отсутствует update.sh."}

        systemd_run = shutil.which("systemd-run")
        if not systemd_run:
            return {"ok": False, "error": "systemd-run недоступен на этой системе."}

        ver = _sanitize_install_meta_val(meta.get("version"))
        sha = _sanitize_install_meta_val(meta.get("sha"), allow_sha=True)
        ref = _sanitize_install_meta_val(meta.get("ref"))
        upd_flag = "1" if upgrade_bins else "0"
        runner_path = os.path.join(stage_real, "vpnpi-self-update-runner.sh")

        # Важно: не передавать скрипт инлайном в systemd-run (/bin/bash -c ...),
        # т.к. systemd сам раскрывает $VAR / ${VAR} в ExecStart до запуска bash.
        runner_script = (
            '#!/bin/bash\n'
            'set +e\n'
            'RUNNER_PATH="$1"; STAGE_DIR="$2"; UPD_DIR="$3"; RES_FILE="$4"; VER="$5"; SHA="$6"; UPB="$7"\n'
            'LOG_FILE=""\n'
            'trap \'rm -f -- "$RUNNER_PATH" ${LOG_FILE:+"$LOG_FILE"}; rm -rf -- "$STAGE_DIR"\' EXIT\n'
            'RES_DIR=$(dirname -- "$RES_FILE")\n'
            'LOG_FILE=$(mktemp "${RES_DIR}/vpnpi-self-update-log.XXXXXX")\n'
            'ARGS=(--yes)\n'
            'if [ "$UPB" = "1" ]; then ARGS=(--yes --upgrade-bins); fi\n'
            'if [ -n "$LOG_FILE" ]; then\n'
            '  (cd -- "$UPD_DIR" && ./update.sh "${ARGS[@]}") >"$LOG_FILE" 2>&1\n'
            'else\n'
            '  (cd -- "$UPD_DIR" && ./update.sh "${ARGS[@]}") >/dev/null 2>&1\n'
            'fi\n'
            'RC=$?\n'
            'python3 - "$RES_FILE" "$RC" "$VER" "$SHA" "$UPB" "$LOG_FILE" <<\'PY\'\n'
            'import json, os, re, sys, tempfile, time\n'
            'res_file, rc_s, ver, sha, upb, log_file = sys.argv[1:7]\n'
            'try:\n'
            '    if log_file:\n'
            '        with open(log_file, "rb") as f:\n'
            '            f.seek(0, os.SEEK_END)\n'
            '            size = f.tell()\n'
            '            f.seek(max(0, size - 8192))\n'
            '            tail = f.read().decode("utf-8", errors="replace")[-2400:]\n'
            '    else:\n'
            '        tail = ""\n'
            'except OSError:\n'
            '    tail = ""\n'
            'secrets = []\n'
            'for p in ("/etc/tg-bot.env", "/etc/default/tg-bot", "/etc/default/ai-sub", "/etc/default/pi-dash"):\n'
            '    if not os.path.isfile(p):\n'
            '        continue\n'
            '    try:\n'
            '        with open(p, "r", encoding="utf-8", errors="replace") as ef:\n'
            '            for ln in ef:\n'
            '                s = ln.strip()\n'
            '                if not s or s.startswith("#") or "=" not in s:\n'
            '                    continue\n'
            '                k, v = s.split("=", 1)\n'
            '                k = k.strip()\n'
            '                v = v.strip().strip("\\"\'")\n'
            '                if v and (k in ("VPNPI_GIT_TOKEN", "TG_BOT_TOKEN", "DASH_PIN") or k.startswith("AI_SUB_")):\n'
            '                    secrets.append(v)\n'
            '    except OSError:\n'
            '        pass\n'
            'for k in ("VPNPI_GIT_TOKEN", "TG_BOT_TOKEN", "DASH_PIN"):\n'
            '    v = os.environ.get(k, "").strip()\n'
            '    if v:\n'
            '        secrets.append(v)\n'
            'for sec in secrets:\n'
            '    if len(sec) >= 6:\n'
            '        tail = tail.replace(sec, "***")\n'
            '    elif len(sec) >= 4:\n'
            '        tail = re.sub(r"(?<![0-9A-Za-z])" + re.escape(sec) + r"(?![0-9A-Za-z])", "***", tail)\n'
            'tail = re.sub(r"/bot\\d+(?::|%3[aA])[A-Za-z0-9_-]{10,}", "/bot***", tail)\n'
            'tail = re.sub(r"(?i)((?:PrivateKey|PresharedKey)\\s*=\\s*)(\\S+)", r"\\1<secret>", tail)\n'
            'tail = re.sub(r"(?:https?|vless|trojan|ss|ssr|vmess|hysteria2|hy2)://[^\\s\'\\"<>]+", "<url>", tail, flags=re.I)\n'
            'tail = re.sub(r"\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b", "<uuid>", tail)\n'
            'rc = int(rc_s)\n'
            'payload = {\n'
            '    "ok": rc == 0,\n'
            '    "rc": rc,\n'
            '    "version": ver,\n'
            '    "sha": sha,\n'
            '    "upgrade_bins": upb == "1",\n'
            '    "output_tail": tail,\n'
            '    "finished_at": int(time.time()),\n'
            '}\n'
            'd = os.path.dirname(res_file) or "/run"\n'
            'fd, tmp = tempfile.mkstemp(prefix=".selfupd-", dir=d)\n'
            'try:\n'
            '    with os.fdopen(fd, "w", encoding="utf-8") as out:\n'
            '        out.write(json.dumps(payload, ensure_ascii=False) + "\\n")\n'
            '    os.chmod(tmp, 0o600)\n'
            '    os.replace(tmp, res_file)\n'
            'except Exception:\n'
            '    try:\n'
            '        os.unlink(tmp)\n'
            '    except OSError:\n'
            '        pass\n'
            '    raise\n'
            'PY\n'
            'rm -f -- "$RUNNER_PATH" "$LOG_FILE"\n'
            'rm -rf -- "$STAGE_DIR"\n'
        )
        cmd = [
            systemd_run,
            f"--unit={_SELF_UPDATE_UNIT}",
            "--collect",
            "--no-block",
            f"--setenv=VPNPI_INSTALL_SHA={sha}",
            f"--setenv=VPNPI_INSTALL_REF={ref}",
            f"--setenv=VPNPI_INSTALL_VERSION={ver}",
            "--",
            "/bin/bash",
            runner_path,
            runner_path,
            stage_real,
            meta_dir,
            PROJECT_RESULT_FILE,
            ver,
            sha,
            upd_flag,
        ]
        if any("$" in arg for arg in cmd):
            return {"ok": False, "error": "Недопустимый символ '$' в аргументах запуска systemd-run."}
        try:
            _write_self_update_runner(runner_path, runner_script)
        except OSError as e:
            _remove_path_safe(runner_path)
            return {"ok": False, "error": f"Не удалось записать runner-скрипт обновления: {e}"}
        # Атомарно забираем PROJECT_PREP_FILE до запуска systemd-run (и восстанавливаем при ошибке старта)
        _remove_path_safe(PROJECT_PREP_FILE)
        try:
            proc = sp.run(cmd, stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15, check=False)
        except (OSError, sp.TimeoutExpired) as e:
            _remove_path_safe(runner_path)
            try:
                _atomic_write(PROJECT_PREP_FILE, raw_meta, mode=0o600, root_own=True)
            except OSError:
                pass
            return {"ok": False, "error": f"Не удалось запустить systemd-run: {e}"}
        if proc.returncode != 0:
            _remove_path_safe(runner_path)
            try:
                _atomic_write(PROJECT_PREP_FILE, raw_meta, mode=0o600, root_own=True)
            except OSError:
                pass
            err_msg = (proc.stderr or proc.stdout or "").strip()[:300]
            if "already loaded" in err_msg.lower() or "exists" in err_msg.lower():
                return {"ok": False, "error": "Самообновление уже выполняется (юнит vpnpi-self-update активен)."}
            return {"ok": False, "error": f"Ошибка systemd-run (код {proc.returncode}): {err_msg}"}
        return {
            "ok": True,
            "unit": _SELF_UPDATE_UNIT,
            "version": ver,
            "sha": sha,
            "upgrade_bins": bool(upgrade_bins),
        }
    finally:
        _project_prep_lock.release()


def pop_self_update_result():
    """Атомарно забирает и удаляет итог самообновления, возвращая готовый HTML-отчёт или None."""
    _cleanup_stale_project_update_artifacts()
    if not os.path.isfile(PROJECT_RESULT_FILE) or os.path.islink(PROJECT_RESULT_FILE):
        return None
    claim_path = f"{PROJECT_RESULT_FILE}.{os.getpid()}.{threading.get_ident()}.claim"
    try:
        os.replace(PROJECT_RESULT_FILE, claim_path)
    except OSError:
        return None
    try:
        with open(claim_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    finally:
        try:
            os.unlink(claim_path)
        except OSError:
            pass
    if not isinstance(data, dict):
        return None
    ok = bool(data.get("ok"))
    rc = int(data.get("rc") if isinstance(data.get("rc"), int) else (0 if ok else 1))
    ver = str(data.get("version") or "").strip()
    sha = str(data.get("sha") or "").strip()
    upb = bool(data.get("upgrade_bins"))
    tail = _redact_self_update_tail(str(data.get("output_tail") or "").strip())
    if len(tail) > 1800:
        tail = tail[-1800:]

    target_parts = []
    if ver:
        target_parts.append(ver)
    if sha:
        target_parts.append(sha[:12])
    target_lbl = " / ".join(target_parts) if target_parts else "проект"
    mode_lbl = "код + бинарники" if upb else "код"

    if ok:
        lines = [
            "<b>✅ Проект обновлён</b>",
            f"<blockquote>Цель: <code>{_esc_html(target_lbl)}</code> ({_esc_html(mode_lbl)})</blockquote>",
        ]
    else:
        lines = [
            "<b>❌ Обновление не удалось — сработал автооткат</b>",
            f"<blockquote>Цель: <code>{_esc_html(target_lbl)}</code> ({_esc_html(mode_lbl)}) · код <code>{rc}</code></blockquote>",
        ]
    if tail:
        lines.append(f"<pre>{_esc_html(tail)}</pre>")
    return N.join(lines)


def clean_wg(raw):
    """Очищает конфиг WireGuard от DNS/IPv6/скриптов/нулей/дублей [Interface] и принудительно ставит Table=off, PostUp и MTU=1280."""
    raw_lines = (raw or "").replace("\x00", "").lstrip("\ufeff").splitlines()
    o = []
    seen_interface = False
    skip_dup_interface = False
    for raw_line in raw_lines:
        l = raw_line.lstrip("\ufeff")
        s = l.strip()
        sec_hdr = s.split("#", 1)[0].strip().lower()
        if sec_hdr == "[interface]":
            if seen_interface:
                skip_dup_interface = True
                continue
            seen_interface = True
            skip_dup_interface = False
            o.append(l)
            o += ["Table = off", "PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh", "MTU = 1280"]
            continue
        if sec_hdr.startswith("[") and sec_hdr.endswith("]"):
            skip_dup_interface = False
            o.append(l)
            continue
        if skip_dup_interface:
            continue
        k = s.split("=", 1)[0].strip().lower()
        if k in ("dns", "table", "postup", "preup", "postdown", "predown", "saveconfig", "fwmark", "mtu", "listenport"):
            continue
        if k in ("address", "allowedips") and "=" in s:
            val_part = s.split("=", 1)[1].split("#", 1)[0]
            v = ",".join(x.strip() for x in val_part.split(",") if x.strip() and ":" not in x)
            if not v:
                continue
            l = s.split("=", 1)[0].strip() + " = " + v
        o.append(l)
    return N.join(o) + N


_WG_MAX_BYTES = 65536


def _validate_wg(text):
    if not isinstance(text, str):
        return ["[Interface]", "PrivateKey", "Address", "[Peer]", "PublicKey", "Endpoint", "AllowedIPs"]
    if len(text.encode("utf-8", errors="ignore")) > _WG_MAX_BYTES:
        return ["size<=64KB"]
    has_iface = False
    has_peer = False
    has_priv = False
    has_addr = False
    has_pub = False
    has_ep = False
    has_allowed = False
    section = ""
    for raw_line in text.splitlines():
        s = raw_line.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            hdr = s[1:-1].strip().lower()
            section = hdr
            if hdr == "interface":
                has_iface = True
            elif hdr == "peer":
                has_peer = True
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip()
        if not val:
            continue
        if section == "interface":
            if kl == "privatekey":
                has_priv = True
            elif kl == "address":
                has_addr = True
        elif section == "peer":
            if kl == "publickey":
                has_pub = True
            elif kl == "endpoint":
                has_ep = True
            elif kl == "allowedips":
                has_allowed = True
    missing = []
    if not has_iface:
        missing.append("[Interface]")
    if not has_priv:
        missing.append("PrivateKey")
    if not has_addr:
        missing.append("Address")
    if not has_peer:
        missing.append("[Peer]")
    if not has_pub:
        missing.append("PublicKey")
    if not has_ep:
        missing.append("Endpoint")
    if not has_allowed:
        missing.append("AllowedIPs")
    return missing


def swap_wg(raw, m, g, edit=None, mid=None):
    """Проверяет и атомарно применяет новый wg0.conf с перезапуском и автооткатом при сбое."""
    if not isinstance(raw, str) or len(raw.encode("utf-8", errors="ignore")) > _WG_MAX_BYTES:
        out = "❌ Слишком большой .conf WireGuard (максимум 64 КБ)."
        (edit(mid, out) if (edit and mid) else m(out))
        return
    strict_err = _validate_wg_profile_strict(raw)
    if strict_err:
        out = f"❌ {strict_err}"
        (edit(mid, out) if (edit and mid) else m(out))
        return
    cleaned = clean_wg(raw)
    missing = _validate_wg(cleaned)
    if missing:
        out = f"❌ Некорректный .conf WireGuard (нет {', '.join(missing)})."
        (edit(mid, out) if (edit and mid) else m(out))
        return
    p = WG_CONF
    b = p + ".bak"
    with _wg_file_lock():
        old_cfg = ""
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                old_cfg = f.read()
            _atomic_write(b, old_cfg, mode=0o600, root_own=True)

        def _restart():
            try:
                res = sp.run(["systemctl", "restart", "wg-quick@wg0"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30)
                ok_r = (res.returncode == 0)
            except Exception:
                ok_r = False
            time.sleep(3)
            return ok_r

        def _rerun_routes():
            env_rb = _sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            try:
                sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=45, env=env_rb)
            except Exception:
                pass

        _atomic_write(p, cleaned, mode=0o600, root_own=True)
        ok_restart = _restart()
        if ok_restart and _wg_ok_unlocked():
            if os.path.exists(WG_PROFILE_NAME_FILE):
                try:
                    os.unlink(WG_PROFILE_NAME_FILE)
                    _fsync_dir(os.path.dirname(WG_PROFILE_NAME_FILE) or ".")
                except OSError:
                    pass
            out = chr(0x2705) + " Новый VPN запущен!" + N + N + g()
        else:
            if old_cfg:
                _atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart()
                _rerun_routes()
            else:
                try:
                    os.unlink(p)
                    _fsync_dir(os.path.dirname(p) or ".")
                except OSError:
                    pass
                _rerun_routes()
            out = chr(0x26a0) + " Сбой нового VPN — авто-откат!" + N + N + g()
    (edit(mid, out) if (edit and mid) else m(out))


def is_valid_unicast_mac(raw):
    """Проверяет, что MAC валиден и не является нулевым, broadcast или multicast."""
    if not raw:
        return False
    s = str(raw).strip().lower().replace("-", ":")
    if not _MAC_RE.match(s):
        return False
    if s in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    return (int(s[:2], 16) & 0x01) == 0


def norm_mac(raw):
    """Нормализует и проверяет unicast MAC-адрес (aa:bb:cc:dd:ee:ff в нижнем регистре)."""
    if not is_valid_unicast_mac(raw):
        return ""
    return str(raw).strip().lower().replace("-", ":")


def _read_bypass_macs_unlocked():
    if not os.path.exists(BYPASS_MACS_FILE):
        return set()
    macs = set()
    try:
        with open(BYPASS_MACS_FILE, encoding="utf-8") as f:
            for line in f:
                s = line.split("#", 1)[0].strip()
                mac = norm_mac(s)
                if mac:
                    macs.add(mac)
    except Exception as e:
        sys.stderr.write(f"[bypass_macs] Ошибка чтения {BYPASS_MACS_FILE}: {e}\n")
    return macs


def _write_bypass_macs_unlocked(macs):
    lines = [_BYPASS_HEADER, *sorted(macs)]
    _atomic_write(BYPASS_MACS_FILE, N.join(lines) + N, mode=0o644)


def get_bypass_macs():
    """Возвращает множество MAC-адресов из /etc/wireguard/bypass-macs.txt без эксклюзивного лока."""
    return _read_bypass_macs_unlocked()


def new_devices_muted():
    """Возвращает True, если push-уведомления о новых устройствах отключены флагом."""
    return os.path.exists(MUTE_NEW_DEVICES_FLAG)


def set_new_devices_muted(muted):
    """Включает или отключает push-уведомления о новых устройствах через файл-флаг."""
    muted = bool(muted)
    with _devices_file_lock():
        if muted:
            _atomic_write(MUTE_NEW_DEVICES_FLAG, "1\n", mode=0o644)
        elif os.path.exists(MUTE_NEW_DEVICES_FLAG):
            try:
                os.unlink(MUTE_NEW_DEVICES_FLAG)
                _fsync_dir(os.path.dirname(MUTE_NEW_DEVICES_FLAG) or ".")
            except FileNotFoundError:
                pass
    return muted


def _sync_bypass_mac_iptables(mac, add):
    try:
        for tbl, chain in (("mangle", "BYPASS_MAC"), ("nat", "BYPASS_MAC"), ("nat", "BYPASS_MAC_DNS"), ("filter", "BYPASS_MAC")):
            chk_chain = sp.run(["iptables", "-w", "5", "-t", tbl, "-L", chain, "-n"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
            if chk_chain.returncode != 0:
                env = _sanitized_subprocess_env({
                    "VPN_ROUTE_LOCK_HELD": "1",
                    "SKIP_RU_DOWNLOAD": "1",
                })
                res = sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30, env=env)
                if res.returncode != 0:
                    return False, _redact_sub_secrets(res.stderr.strip()) or f"Ошибка vpn-route.sh (код {res.returncode})"
                return True, ""
        for tbl in ("mangle", "nat", "filter"):
            rule = ["BYPASS_MAC", "-m", "mac", "--mac-source", mac, "-j", "ACCEPT"]
            if add:
                chk = sp.run(["iptables", "-w", "5", "-t", tbl, "-C", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
                if chk.returncode != 0:
                    res = sp.run(["iptables", "-w", "5", "-t", tbl, "-A", *rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                    if res.returncode != 0:
                        return False, res.stderr.strip() or f"Ошибка iptables ({tbl})"
            else:
                for _ in range(16):
                    del_res = sp.run(["iptables", "-w", "5", "-t", tbl, "-D", *rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                    if del_res.returncode == 0:
                        continue
                    err_s = (del_res.stderr or "").strip()
                    err_l = err_s.lower()
                    if del_res.returncode == 4 or "xtables" in err_l or "another app" in err_l or "locked" in err_l:
                        return False, err_s or f"Ошибка iptables -D ({tbl}, код {del_res.returncode})"
                    if del_res.returncode in (1, 2) and (not err_s or "does a matching rule exist" in err_l or "bad rule" in err_l or "no chain/target/match" in err_l):
                        break
                    if err_s:
                        return False, err_s
                    break
        gw_ip = _lan_gateway_ip()
        if add:
            for proto in ("udp", "tcp"):
                dns_rule = [
                    "BYPASS_MAC_DNS", "-p", proto, "--dport", "53",
                    "-m", "mac", "--mac-source", mac,
                    "-j", "DNAT", "--to-destination", f"{gw_ip}:53",
                ]
                chk = sp.run(["iptables", "-w", "5", "-t", "nat", "-C", *dns_rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
                if chk.returncode != 0:
                    res = sp.run(["iptables", "-w", "5", "-t", "nat", "-A", *dns_rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                    if res.returncode != 0:
                        return False, res.stderr.strip() or f"Ошибка iptables nat BYPASS_MAC_DNS ({proto})"
        else:
            # Удаляем все правила BYPASS_MAC_DNS для этого MAC независимо от --to-destination (чистим старый GW_IP)
            mac_low = mac.lower()
            ls_res = sp.run(["iptables", "-w", "5", "-t", "nat", "-S", "BYPASS_MAC_DNS"], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=10)
            if ls_res.returncode == 0:
                for raw_ln in (ls_res.stdout or "").splitlines():
                    ln = raw_ln.strip()
                    if not ln.startswith("-A BYPASS_MAC_DNS "):
                        continue
                    try:
                        tokens = shlex.split(ln[3:])
                    except ValueError:
                        continue
                    toks_low = [t.lower() for t in tokens]
                    if "--mac-source" in toks_low:
                        m_idx = toks_low.index("--mac-source")
                        if m_idx + 1 < len(toks_low) and toks_low[m_idx + 1] == mac_low:
                            d_res = sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *tokens], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                            if d_res.returncode != 0:
                                err_s = (d_res.stderr or "").strip()
                                err_l = err_s.lower()
                                if d_res.returncode == 4 or "xtables" in err_l or "another app" in err_l or "locked" in err_l or (
                                    err_s and "does a matching rule exist" not in err_l and "bad rule" not in err_l
                                ):
                                    return False, err_s or f"Ошибка iptables nat -D BYPASS_MAC_DNS (код {d_res.returncode})"
            else:
                ls_err = (ls_res.stderr or "").strip() if hasattr(ls_res, "stderr") and isinstance(ls_res.stderr, str) else ""
                if ls_res.returncode == 4 or "xtables" in ls_err.lower() or "locked" in ls_err.lower():
                    return False, ls_err or f"Ошибка iptables nat -S BYPASS_MAC_DNS (код {ls_res.returncode})"
                for proto in ("udp", "tcp"):
                    dns_rule = [
                        "BYPASS_MAC_DNS", "-p", proto, "--dport", "53",
                        "-m", "mac", "--mac-source", mac,
                        "-j", "DNAT", "--to-destination", f"{gw_ip}:53",
                    ]
                    for _ in range(16):
                        d_res = sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *dns_rule], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
                        if d_res.returncode == 0:
                            continue
                        err_s = (d_res.stderr or "").strip()
                        err_l = err_s.lower()
                        if d_res.returncode == 4 or "xtables" in err_l or "another app" in err_l or "locked" in err_l:
                            return False, err_s or f"Ошибка iptables nat -D BYPASS_MAC_DNS ({proto}, код {d_res.returncode})"
                        if err_s and "does a matching rule exist" not in err_l and "bad rule" not in err_l:
                            return False, err_s
                        break
        return True, ""
    except (sp.TimeoutExpired, OSError) as e:
        return False, str(e)


def toggle_bypass_mac(mac):
    """Переключает обход VPN/Xray для устройства по MAC без перезапуска служб."""
    mac = norm_mac(mac)
    if not mac:
        return False, None, "Некорректный MAC-адрес."
    with _bypass_file_lock():
        old_macs = _read_bypass_macs_unlocked()
        bypass_now = mac not in old_macs
        new_macs = set(old_macs)
        if bypass_now:
            new_macs.add(mac)
        else:
            new_macs.discard(mac)
        _write_bypass_macs_unlocked(new_macs)
        ok, err = _sync_bypass_mac_iptables(mac, bypass_now)
        if not ok:
            _write_bypass_macs_unlocked(old_macs)
            _sync_bypass_mac_iptables(mac, not bypass_now)
            return False, not bypass_now, err
    return True, bypass_now, "Напрямую (мимо VPN)" if bypass_now else "Через VPN"


def set_bypass_mac(mac, enable):
    """Явно включает или отключает обход VPN/Xray для устройства по MAC без перезапуска служб."""
    mac = norm_mac(mac)
    if not mac:
        return False, None, "Некорректный MAC-адрес."
    target = bool(enable)
    with _bypass_file_lock():
        old_macs = _read_bypass_macs_unlocked()
        new_macs = set(old_macs)
        if target:
            new_macs.add(mac)
        else:
            new_macs.discard(mac)
        if new_macs != old_macs:
            _write_bypass_macs_unlocked(new_macs)
        ok, err = _sync_bypass_mac_iptables(mac, target)
        if not ok:
            if new_macs != old_macs:
                _write_bypass_macs_unlocked(old_macs)
            _sync_bypass_mac_iptables(mac, mac in old_macs)
            return False, mac in old_macs, err
    return True, target, "Напрямую (мимо VPN)" if target else "Через VPN"


def get_dhcp_enabled(path=AGH_YAML):
    """Читает статус dhcp.enabled из AdGuardHome.yaml."""
    if not os.path.exists(path):
        return False
    in_dhcp = False
    child_indent = None
    try:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.split("#", 1)[0].rstrip()
                if not line.strip():
                    continue
                indent = len(line) - len(line.lstrip(" "))
                stripped = line.strip()
                if indent == 0:
                    if in_dhcp:
                        break
                    if stripped == "dhcp:":
                        in_dhcp = True
                    continue
                if not in_dhcp:
                    continue
                if child_indent is None:
                    child_indent = indent
                if indent == child_indent and stripped.startswith("enabled:"):
                    val = stripped.split(":", 1)[1].strip().lower()
                    return val in ("true", "yes", "1", "on")
    except Exception as e:
        sys.stderr.write(f"[get_dhcp_enabled] Ошибка чтения {path}: {e}\n")
    return False


def mac_from_hex12(raw):
    """Преобразует 12 hex-символов (aabbccddeeff) в нормализованный unicast MAC."""
    if not raw:
        return ""
    s = str(raw).strip().lower()
    if len(s) != 12 or not all(c in "0123456789abcdef" for c in s):
        return ""
    mac = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    return mac if is_valid_unicast_mac(mac) else ""


def is_random_mac(mac):
    """Проверяет бит локального администрирования (случайный MAC) в первом байте."""
    m = norm_mac(mac)
    if not m:
        return False
    return bool(int(m[:2], 16) & 0x02)


def describe_mac(mac):
    """Возвращает метку случайного MAC или производителя по встроенному OUI-словарю / кэшу."""
    m = norm_mac(mac)
    if not m:
        return ""
    if is_random_mac(m):
        return f"{chr(0x1f3b2)} Случайный MAC"
    local_v = OUI_VENDORS.get(m[:8], "")
    if local_v:
        return local_v
    with _vendor_cache_lock:
        entry = _vendor_cache.get(m[:8])
        if isinstance(entry, tuple) and len(entry) == 2:
            val, exp = entry
            if time.monotonic() < float(exp):
                return str(val or "")
            _vendor_cache.pop(m[:8], None)
            return ""
        return str(entry or "")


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


def _clean_vendor_name(raw: str) -> str:
    """Приводит OUI-название производителя к короткому читаемому бренду."""
    s = str(raw or "").strip()
    if not s or s[0] in "{[<":
        return ""
    low = s.lower()
    if low in ("not found", "unknown", "none", "null", "n/a") or ("errors" in low and "detail" in low):
        return ""
    for pat, brand in _VENDOR_ALIASES:
        if pat.search(s):
            return brand
    cleaned = re.sub(r"\([^)]*\)", " ", s)
    cleaned = re.sub(r"[,;&/]+", " ", cleaned)
    tokens = []
    fallback_tokens = []
    for tok in cleaned.split():
        t = tok.strip(" .:-_")
        if not t:
            continue
        t_low = t.lower()
        if t_low not in _VENDOR_LEGAL_WORDS:
            fallback_tokens.append(t)
        if t_low not in _VENDOR_STOP_WORDS:
            tokens.append(t)
    chosen = tokens or fallback_tokens
    if not chosen:
        return ""
    return " ".join(chosen[:2])[:32]


def _fetch_macvendor_api(oui, timeout=3.0):
    """Выполняет однократный HTTPS-запрос к api.macvendors.com по IPv4, передавая только 24-битный OUI."""
    m = norm_mac(oui)
    prefix = m[:8].upper() if m else re.sub(r"[^0-9A-Fa-f]", "", str(oui or "")).upper()[:6]
    if len(prefix) == 6:
        prefix = f"{prefix[0:2]}:{prefix[2:4]}:{prefix[4:6]}"
    if not prefix:
        return None
    conn = None
    try:
        conn = IPv4HTTPSConnection("api.macvendors.com", 443, timeout=timeout)
        conn.request("GET", f"/{urllib.parse.quote(prefix)}", headers={"User-Agent": _PROBE_UA})
        resp = conn.getresponse()
        body = resp.read(512).decode("utf-8", errors="ignore").strip()
        if resp.status == 200 and body:
            return body
        if resp.status == 404:
            return ""
        return None
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def lookup_vendor_name(mac: str) -> str:
    """Возвращает бренд производителя по локальному OUI_VENDORS или кэшируемому OUI-запросу к api.macvendors.com."""
    m = norm_mac(mac)
    if not m or is_random_mac(m):
        return ""
    prefix = m[:8]
    local_v = OUI_VENDORS.get(prefix)
    if local_v:
        return _clean_vendor_name(local_v) or local_v
    now = time.monotonic()
    with _vendor_cache_lock:
        entry = _vendor_cache.get(prefix)
        if entry is not None:
            if isinstance(entry, tuple) and len(entry) == 2:
                val, exp = entry
                if now < exp:
                    return val
                _vendor_cache.pop(prefix, None)
            else:
                return entry
    raw = _fetch_macvendor_api(prefix.upper(), timeout=3.0)
    if raw is None:
        return ""
    cleaned = _clean_vendor_name(raw) if raw else ""
    with _vendor_cache_lock:
        if len(_vendor_cache) >= _VENDOR_CACHE_MAX and prefix not in _vendor_cache:
            expired = [k for k, v in _vendor_cache.items() if isinstance(v, tuple) and len(v) == 2 and now >= v[1]]
            for k in expired:
                _vendor_cache.pop(k, None)
            if len(_vendor_cache) >= _VENDOR_CACHE_MAX:
                oldest_k = min(_vendor_cache, key=lambda k: _vendor_cache[k][1] if isinstance(_vendor_cache[k], tuple) and len(_vendor_cache[k]) == 2 else 0.0)
                _vendor_cache.pop(oldest_k, None)
        _vendor_cache[prefix] = (cleaned, now + _VENDOR_CACHE_TTL_SEC)
    return cleaned


def _is_ip_like_name(val):
    s = str(val or "").strip()
    if not s:
        return False
    return is_ipv4(s) or bool(_IP_LIKE_NAME_RE.match(s))


def _is_meaningful_hostname(hn):
    s = str(hn or "").strip()
    if len(s) < 2:
        return False
    if s.lower() in ("*", "?", "-", "localhost", "localhost.localdomain", "unknown", "(none)", "none"):
        return False
    if "*" in s or _is_ip_like_name(s):
        return False
    return True


def auto_name_device(mac, ip, hostname, devices):
    """Подбирает имя для устройства с реальным MAC (без перезаписи ручных и не-IP имён)."""
    m = norm_mac(mac)
    if not m or is_random_mac(m):
        return ""
    rec = devices.get(m) if isinstance(devices, dict) else None
    if isinstance(rec, dict):
        if rec.get("manual") or rec.get("ignored"):
            return ""
        cur_name = str(rec.get("name") or "").strip()
        if cur_name and not _is_ip_like_name(cur_name):
            return ""

    hn = str(hostname or (rec.get("hostname") if isinstance(rec, dict) else "") or "").strip()
    if _is_meaningful_hostname(hn):
        cand = hn[:64]
    else:
        cand = lookup_vendor_name(m)
    if not cand:
        return ""

    taken = set()
    if isinstance(devices, dict):
        for k, v in devices.items():
            if norm_mac(k) == m or not isinstance(v, dict):
                continue
            other_name = str(v.get("name") or "").strip()
            if other_name:
                taken.add(other_name.lower())
    if cand.lower() in taken:
        ip_s = str(ip or (rec.get("ip") if isinstance(rec, dict) else "") or "").strip()
        if is_ipv4(ip_s):
            last_octet = ip_s.rsplit(".", 1)[-1]
            cand = f"{cand[:56]} (.{last_octet})"
    return cand[:64]


def _is_lease_expired(item, now_utc=None):
    """Возвращает True, если динамическая DHCP-аренда имеет валидный expires в прошлом."""
    if item.get("static"):
        return False
    raw_exp = item.get("expires")
    if not raw_exp or not isinstance(raw_exp, str):
        return False
    s = raw_exp.strip()
    if not s:
        return False
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        exp_dt = datetime.fromisoformat(s)
    except ValueError:
        return False
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    if now_utc is None:
        now_utc = datetime.fromtimestamp(time.time(), timezone.utc)
    return exp_dt < now_utc


def _read_agh_leases(include_gateway=False):
    """Читает активные/статические DHCP-аренды AdGuard Home, индексируя по MAC."""
    leases = {}
    if not os.path.exists(AGH_LEASES):
        return leases
    gw = "" if include_gateway else _lan_gateway_ip()
    try:
        with open(AGH_LEASES, encoding="utf-8") as f:
            raw_leases = json.load(f)
        entries = raw_leases if isinstance(raw_leases, list) else (
            raw_leases.get("leases") or raw_leases.get("dhcp_leases") or []
            if isinstance(raw_leases, dict) else []
        )
        now_utc = datetime.fromtimestamp(time.time(), timezone.utc)
        for item in entries:
            if not isinstance(item, dict):
                continue
            if _is_lease_expired(item, now_utc=now_utc):
                continue
            mac = norm_mac(item.get("mac") or item.get("hwaddr") or "")
            ip = str(item.get("ip") or "").strip()
            hostname = _sanitize_ctrl(item.get("hostname") or item.get("name") or "", max_len=64)
            if not mac or (gw and ip == gw) or (ip and not is_ipv4(ip)):
                continue
            leases[mac] = {"mac": mac, "ip": ip, "hostname": hostname, "static": bool(item.get("static"))}
    except Exception as e:
        sys.stderr.write(f"[leases] Ошибка чтения {AGH_LEASES}: {e}\n")
    return leases


def read_ip_neigh(include_gateway=False, states=("REACHABLE", "DELAY", "STALE", "PROBE", "PERMANENT"), lan_if=None, gw_ip=None):
    """Читает ARP-таблицу LAN-интерфейса и возвращает записи с валидными IPv4 и MAC."""
    res = []
    if lan_if is None and not include_gateway and gw_ip is None:
        lan_if, gw = _lan_default_route()
    else:
        if lan_if is None:
            lan_if = _lan_if_name()
        gw = "" if include_gateway else (gw_ip if gw_ip is not None else _lan_gateway_ip(lan_if))
    neigh_out = _run_out(["ip", "neigh", "show", "dev", lan_if], timeout=5)
    for line in neigh_out.splitlines():
        parts = line.split()
        if not parts or "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        ip = parts[0]
        if (gw and ip == gw) or not is_ipv4(ip) or "lladdr" not in parts:
            continue
        idx = parts.index("lladdr")
        if idx + 1 >= len(parts):
            continue
        mac = norm_mac(parts[idx + 1])
        if not mac:
            continue
        matched_state = next((st for st in states if st in parts), None)
        if states and not matched_state:
            continue
        online = any(st in parts for st in ("REACHABLE", "DELAY", "PROBE", "PERMANENT"))
        res.append({"mac": mac, "ip": ip, "state": matched_state or "", "online": online})
    return res


def _safe_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _norm_device_record(raw_rec, now_ts=None):
    now_ts = int(now_ts or time.time())
    rec = raw_rec if isinstance(raw_rec, dict) else {}
    out = {
        "name": _sanitize_ctrl(rec.get("name") or "", max_len=64),
        "ip": str(rec.get("ip") or "").strip(),
        "hostname": _sanitize_ctrl(rec.get("hostname") or "", max_len=64),
        "known": bool(rec.get("known", False)),
        "ignored": bool(rec.get("ignored", False)),
        "first_seen": _safe_int(rec.get("first_seen"), now_ts) or now_ts,
        "last_seen": _safe_int(rec.get("last_seen"), now_ts) or now_ts,
    }
    if rec.get("manual"):
        out["manual"] = True
    if rec.get("last_alert"):
        la = _safe_int(rec.get("last_alert"), 0)
        if la:
            out["last_alert"] = la
    return out


def _needs_devices_migration(raw_dict):
    for k, v in raw_dict.items():
        if not norm_mac(k) or not isinstance(v, dict):
            return True
    return False


def _migrate_legacy_devices(raw_dict):
    """Мигрирует /etc/devices.json со старых ключей IPv4 на MAC через leases.json и ip neigh."""
    now_ts = int(time.time())
    leases = _read_agh_leases(include_gateway=True)
    neighs = read_ip_neigh(include_gateway=True)
    ip_map = {}
    for n in neighs:
        hn = leases.get(n["mac"], {}).get("hostname", "")
        ip_map[n["ip"]] = {"mac": n["mac"], "ip": n["ip"], "hostname": hn}
    for mac, l in leases.items():
        if l["ip"]:
            ip_map.setdefault(l["ip"], {"mac": mac, "ip": l["ip"], "hostname": l["hostname"]})

    migrated = {}
    for k, v in raw_dict.items():
        mac = norm_mac(k)
        if mac and isinstance(v, dict):
            migrated[mac] = _norm_device_record(v, now_ts=now_ts)
    for k, v in raw_dict.items():
        if norm_mac(k):
            continue
        if is_ipv4(k) and isinstance(v, str):
            info = ip_map.get(k.strip())
            if not info:
                continue
            mac = info["mac"]
            if mac in migrated:
                continue
            migrated[mac] = _norm_device_record({
                "name": v.strip()[:64],
                "ip": info["ip"],
                "hostname": info["hostname"],
                "known": True,
                "ignored": False,
                "first_seen": now_ts,
                "last_seen": now_ts,
            }, now_ts=now_ts)
    _atomic_write(DEVICES_JSON, json.dumps(migrated, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
    return migrated


def _backup_corrupt_devices_file():
    corrupt_path = DEVICES_JSON + ".corrupt"
    try:
        shutil.copy2(DEVICES_JSON, corrupt_path)
    except OSError:
        try:
            os.replace(DEVICES_JSON, corrupt_path)
        except OSError as e:
            sys.stderr.write(f"[devices] Не удалось сохранить копию битого файла {DEVICES_JSON}: {e}\n")


def _load_devices_unlocked():
    if not os.path.exists(DEVICES_JSON):
        return {}
    try:
        with open(DEVICES_JSON, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[devices] Битый JSON в {DEVICES_JSON}: {e} — сохраняю копию .corrupt\n")
        _backup_corrupt_devices_file()
        return {}
    except OSError as e:
        sys.stderr.write(f"[devices] Ошибка чтения {DEVICES_JSON}: {e}\n")
        return {}
    if not isinstance(data, dict):
        sys.stderr.write(f"[devices] {DEVICES_JSON} не является JSON-объектом — сохраняю копию .corrupt\n")
        _backup_corrupt_devices_file()
        return {}
    if _needs_devices_migration(data):
        return _migrate_legacy_devices(data)
    now_ts = int(time.time())
    return {norm_mac(k): _norm_device_record(v, now_ts=now_ts) for k, v in data.items() if norm_mac(k)}


def load_devices():
    """Загружает /etc/devices.json (при необходимости автоматически мигрирует формат по MAC)."""
    with _devices_file_lock():
        return _load_devices_unlocked()


def save_devices_updates(updates):
    """Атомарно обновляет словарь устройств /etc/devices.json под flock."""
    if not updates:
        return load_devices()
    now_ts = int(time.time())
    with _devices_file_lock():
        dv = _load_devices_unlocked()
        changed = False
        for raw_mac, patch in updates.items():
            mac = norm_mac(raw_mac)
            if not mac or not isinstance(patch, dict):
                continue
            cur = dict(dv.get(mac) or _norm_device_record({}, now_ts=now_ts))
            for field in ("name", "ip", "hostname", "known", "ignored", "manual", "first_seen", "last_seen", "last_alert"):
                if field in patch and patch[field] is not None:
                    cur[field] = patch[field]
            normed = _norm_device_record(cur, now_ts=now_ts)
            if dv.get(mac) != normed:
                dv[mac] = normed
                changed = True
        if changed:
            _atomic_write(DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
        return dv


def save_device_record(mac, **fields):
    """Обновляет одну запись в /etc/devices.json и возвращает её."""
    m = norm_mac(mac)
    if not m:
        return None
    dv = save_devices_updates({m: fields})
    return dv.get(m)


def remove_bypass_mac(mac):
    """Удаляет MAC из bypass-macs.txt и цепочек BYPASS_MAC, если он там присутствует."""
    m = norm_mac(mac)
    if not m:
        return False, False, "Некорректный MAC-адрес."
    with _bypass_file_lock():
        old_macs = _read_bypass_macs_unlocked()
        if m not in old_macs:
            return True, False, ""
        new_macs = set(old_macs)
        new_macs.discard(m)
        _write_bypass_macs_unlocked(new_macs)
        ok, err = _sync_bypass_mac_iptables(m, False)
        if not ok:
            _write_bypass_macs_unlocked(old_macs)
            _sync_bypass_mac_iptables(m, True)
            return False, True, err
    return True, True, ""


def delete_device_record(ip_or_mac):
    """Удаляет устройство из /etc/devices.json и при необходимости снимает с обхода VPN."""
    target = str(ip_or_mac or "").strip()
    mac = resolve_device_mac(target)
    if not mac:
        return False, None, f"Устройство {target} не найдено в базе/ARP/DHCP."
    with _devices_file_lock():
        dv = _load_devices_unlocked()
        rec = dv.pop(mac, None)
        if rec is not None:
            _atomic_write(DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
    ok_byp, was_bypass, err_byp = remove_bypass_mac(mac)
    if rec is None and not was_bypass:
        return False, None, f"Устройство {target} ({mac}) не найдено в /etc/devices.json."
    if not ok_byp:
        return True, {"mac": mac, "rec": rec or {}, "bypass_removed": False, "bypass_err": err_byp}, (
            f"Удалено из базы, но не удалось снять обход VPN ({err_byp})."
        )
    return True, {"mac": mac, "rec": rec or {}, "bypass_removed": was_bypass, "bypass_err": ""}, ""


def prune_stale_devices(max_age_days=7):
    """Удаляет из /etc/devices.json мёртвые устройства с last_seen старше max_age_days дней (под flock)."""
    max_age_sec = max(0.0, float(max_age_days)) * 86400.0
    now_ts = int(time.time())
    removed = []
    with _devices_file_lock():
        dv = _load_devices_unlocked()
        if not dv:
            return []
        gw = _lan_gateway_ip()
        protected = set(get_bypass_macs())
        for mac in _read_agh_leases(include_gateway=True):
            protected.add(mac)
        for n in read_ip_neigh(include_gateway=True):
            if n.get("online") or n.get("ip") == gw:
                protected.add(n["mac"])
        for mac in sorted(list(dv.keys())):
            rec = dv[mac]
            if mac in protected or rec.get("ip") == gw:
                continue
            last_seen = int(rec.get("last_seen") or 0)
            if last_seen and (now_ts - last_seen > max_age_sec):
                dv.pop(mac, None)
                removed.append(mac)
        if removed:
            _atomic_write(DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + N, mode=0o644, root_own=True)
    return removed


def resolve_device_mac(ip_or_mac):
    """Определяет MAC по переданному MAC или IPv4 через ip neigh, leases.json и devices.json."""
    target = str(ip_or_mac or "").strip()
    m = norm_mac(target) or mac_from_hex12(target)
    if m:
        return m
    if not is_ipv4(target):
        return ""
    for n in read_ip_neigh(include_gateway=True):
        if n["ip"] == target:
            return n["mac"]
    for mac, l in _read_agh_leases(include_gateway=True).items():
        if l["ip"] == target:
            return mac
    for mac, rec in load_devices().items():
        if rec.get("ip") == target:
            return mac
    return ""


def get_device_display_name(devices, mac="", ip="", hostname="", default=""):
    """Возвращает имя устройства по MAC с fallback на IP и DHCP hostname."""
    m = norm_mac(mac)
    rec = devices.get(m) if (m and isinstance(devices, dict)) else None
    if isinstance(rec, dict):
        name = str(rec.get("name") or "").strip()
        if name:
            return name
    if ip and isinstance(devices, dict):
        for item in devices.values():
            if isinstance(item, dict) and item.get("ip") == ip:
                name = str(item.get("name") or "").strip()
                if name:
                    return name
    hn = str(hostname or (rec.get("hostname") if isinstance(rec, dict) else "") or "").strip()
    return hn or default


def ru_zone_health(now_ts=None):
    """Читает возраст /etc/wireguard/ru.zone и статус последнего обновления из /run/ru-zone.status."""
    now = float(time.time() if now_ts is None else now_ts)
    exists = os.path.exists(RU_ZONE_FILE)
    file_age_days = None
    file_mtime = 0.0
    file_size = 0
    if exists:
        try:
            st = os.stat(RU_ZONE_FILE)
            file_mtime = float(st.st_mtime)
            file_size = int(st.st_size)
            file_age_days = max(0.0, (now - file_mtime) / 86400.0)
        except OSError:
            exists = False
    status = ""
    status_ts = 0
    status_mtime = 0.0
    status_exists = False
    count = 0
    if os.path.exists(RU_ZONE_STATUS_FILE):
        try:
            status_mtime = float(os.stat(RU_ZONE_STATUS_FILE).st_mtime)
            with open(RU_ZONE_STATUS_FILE, encoding="utf-8", errors="replace") as f:
                raw = f.read()
            kv = {}
            for tok in raw.replace(N, " ").split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k.strip().lower()] = v.strip().strip("\"'")
            status = kv.get("status", "")
            try:
                status_ts = int(kv.get("ts") or 0)
            except ValueError:
                status_ts = 0
            try:
                count = int(kv.get("count") or 0)
            except ValueError:
                count = 0
            status_exists = True
        except (OSError, UnicodeDecodeError):
            status_exists = False
    if count <= 0 and exists and file_size > 0:
        try:
            with open(RU_ZONE_FILE, encoding="utf-8", errors="replace") as f:
                count = sum(1 for ln in f if ln.strip() and not ln.lstrip().startswith("#"))
        except (OSError, UnicodeDecodeError):
            pass
    if not status_exists and exists and file_size > 0:
        status = "cached"
    check_ts = float(status_ts) if status_ts > 0 else status_mtime
    check_age_days = max(0.0, (now - check_ts) / 86400.0) if (status_exists and check_ts > 0) else None
    unchanged_fresh = (
        status == "unchanged"
        and status_exists
        and check_ts > 0
        and check_ts >= file_mtime
        and check_age_days is not None
        and check_age_days <= RU_ZONE_MAX_AGE_DAYS
    )
    stale = (
        (not exists)
        or (file_size <= 0)
        or (file_age_days is None)
        or (file_age_days > RU_ZONE_MAX_AGE_DAYS and not unchanged_fresh)
    )
    if status_exists and status in ("unchanged", "updated") and check_age_days is not None and not stale:
        age_days = check_age_days
    else:
        age_days = file_age_days
    is_empty = exists and file_size <= 0
    ok = exists and not is_empty and not stale and status != "error"
    return {
        "exists": exists,
        "empty": is_empty,
        "age_days": age_days,
        "file_age_days": file_age_days,
        "stale": stale,
        "status": status,
        "status_ts": status_ts,
        "count": count,
        "ok": ok,
    }


def format_ru_zone_age(health):
    """Форматирует краткую строку возраста базы ru.zone и предупреждений для статуса бота."""
    if not isinstance(health, dict) or not health.get("exists"):
        return "⚠️ файл отсутствует"
    age = health.get("age_days")
    if age is None:
        age_s = "н/д"
    elif age < 1.0:
        hrs = int(age * 24.0)
        age_s = "сегодня" if hrs < 1 else f"{hrs} ч"
    else:
        age_s = f"{int(age)} дн."
    if health.get("empty"):
        warns = ["файл пуст"]
        if health.get("status") == "error":
            warns.append("ошибка обновления")
        return f"⚠️ {age_s} ({', '.join(warns)})"
    warns = []
    if health.get("stale"):
        warns.append(f">{RU_ZONE_MAX_AGE_DAYS} дн.!")
    if health.get("status") == "error":
        warns.append("ошибка обновления")
    if warns:
        return f"⚠️ {age_s} ({', '.join(warns)})"
    return age_s


def ctl_request(payload, timeout=40.0, sock_path=None):
    """Отправляет JSON-команду в локальный Unix-сокет tg-bot (/run/vpnpi-ctl.sock).

    Возвращает кортеж (status_code, body_dict). При недоступности сокета пробрасывает OSError.
    """
    if not hasattr(socket, "AF_UNIX"):
        raise FileNotFoundError("AF_UNIX не поддерживается на данной платформе")
    target = sock_path or CTL_SOCK_PATH
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(raw) > CTL_MAX_LINE_BYTES:
        raise ValueError(f"Превышен лимит сообщения IPC ({CTL_MAX_LINE_BYTES} байт)")
    deadline = time.monotonic() + max(1.0, float(timeout))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Таймаут подключения к /run/vpnpi-ctl.sock")
        sock.settimeout(rem)
        sock.connect(target)
        sock.sendall(raw)
        buf = bytearray()
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Таймаут ожидания ответа от /run/vpnpi-ctl.sock")
            left_bytes = (CTL_MAX_LINE_BYTES + 1) - len(buf)
            if left_bytes <= 0:
                raise ValueError(f"Ответ IPC превышает лимит {CTL_MAX_LINE_BYTES} байт")
            sock.settimeout(rem)
            chunk = sock.recv(min(1024, left_bytes))
            if not chunk:
                break
            nl_idx = chunk.find(b"\n")
            if nl_idx != -1:
                if len(buf) + nl_idx > CTL_MAX_LINE_BYTES:
                    raise ValueError(f"Ответ IPC превышает лимит {CTL_MAX_LINE_BYTES} байт")
                buf.extend(chunk[:nl_idx])
                break
            buf.extend(chunk)
            if len(buf) > CTL_MAX_LINE_BYTES:
                raise ValueError(f"Ответ IPC превышает лимит {CTL_MAX_LINE_BYTES} байт")
        if not buf:
            raise OSError("Пустой ответ от /run/vpnpi-ctl.sock")
        resp = json.loads(buf.decode("utf-8"))
        if not isinstance(resp, dict):
            return 500, {"ok": False, "info": "Некорректный формат ответа IPC"}
        raw_status = resp.get("status", 500)
        if not isinstance(raw_status, int) or isinstance(raw_status, bool) or not (100 <= raw_status <= 599):
            return 500, {"ok": False, "info": "Некорректный статус ответа IPC"}
        status = raw_status
        body = resp.get("body")
        return status, (body if isinstance(body, dict) else {"ok": status < 400, "info": str(body or "")})
    finally:
        try:
            sock.close()
        except Exception:
            pass


def get_lan_devices():
    """Собирает список LAN-устройств из AdGuard leases.json и ip neigh show dev eth0."""
    bypass_macs = get_bypass_macs()
    saved_devices = load_devices()
    devices = {}

    for mac, lease in _read_agh_leases(include_gateway=False).items():
        devices[mac] = {
            "mac": mac,
            "ip": lease["ip"],
            "hostname": lease["hostname"],
            "bypass": mac in bypass_macs,
            "online": False,
        }

    for n in read_ip_neigh(include_gateway=False):
        mac = n["mac"]
        entry = devices.setdefault(mac, {
            "mac": mac,
            "ip": n["ip"],
            "hostname": "",
            "bypass": mac in bypass_macs,
            "online": n["online"],
        })
        entry["ip"] = n["ip"]
        entry["online"] = n["online"]

    for mac in bypass_macs:
        devices.setdefault(mac, {
            "mac": mac,
            "ip": "",
            "hostname": "",
            "bypass": True,
            "online": False,
        })

    result = []
    for dev in devices.values():
        dev["name"] = get_device_display_name(
            saved_devices,
            mac=dev["mac"],
            ip=dev["ip"],
            hostname=dev["hostname"],
            default=dev["ip"] or dev["mac"],
        )
        result.append(dev)

    result.sort(key=lambda d: (
        0 if d["ip"] else 1,
        int(ipaddress.IPv4Address(d["ip"])) if d["ip"] else 0,
        d["mac"],
    ))
    return result


def isp_direct_ok(timeout=3.0):
    """Проверяет прямой доступ в РФ мимо wg0 (TCP/443 до российских IP из ru_ips, достаточно 1 ответа)."""
    budget = max(0.3, float(timeout))
    deadline = time.monotonic() + budget
    lan_if = ""
    if sys.platform.startswith("linux") and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            lan_if = _lan_if_name()
        except Exception:
            lan_if = ""
    for host, port in _ISP_CHECK_TARGETS:
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            break
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(min(1.5, rem))
            if lan_if and hasattr(socket, "SO_BINDTODEVICE") and sys.platform.startswith("linux"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, lan_if.encode("ascii") + b"\x00")
                except OSError as e:
                    sys.stderr.write(f"[isp_direct_ok] SO_BINDTODEVICE({lan_if}) failed: {e}\n")
                    continue
            sock.connect((host, port))
            return True
        except OSError:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return False


def _is_valid_wg_profile_name(name):
    """Строгая валидация имени профиля WireGuard (без /, .., ведущей точки и пробелов)."""
    if not isinstance(name, str):
        return False
    if not _WG_PROFILE_NAME_RE.fullmatch(name):
        return False
    if ".." in name or name.startswith("."):
        return False
    return True


def _validate_wg_profile_strict(raw):
    """Строго проверяет профиль WG: обязательные секции/ключи и запрет IPv6 (::/0, : в Address/AllowedIPs)."""
    if not isinstance(raw, str) or not raw.strip():
        return "Профиль пуст."
    if "\x00" in raw:
        return "Профиль содержит недопустимые нулевые байты."
    lines = raw.lstrip("\ufeff").splitlines()
    for line in lines:
        s = line.split("#", 1)[0].strip()
        if not s or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl in ("address", "allowedips"):
            if "::/0" in val or any(":" in item for item in val.split(",") if item.strip()):
                return f"IPv6 запрещён в профиле WG (поле {k.strip()})."
        elif kl == "endpoint":
            ep_host, _ep_port = _split_wg_endpoint(val)
            if ":" in ep_host or val.startswith("["):
                return "IPv6 запрещён в Endpoint профиля WG."
    missing = _validate_wg(raw)
    if missing:
        return f"Некорректный профиль WireGuard (нет {', '.join(missing)})."
    return ""


def wg_list_profiles():
    """Возвращает словарь {'active': str, 'profiles': list[str]} с именами профилей WireGuard."""
    active = ""
    if os.path.isfile(WG_PROFILE_NAME_FILE) and not os.path.islink(WG_PROFILE_NAME_FILE):
        try:
            with open(WG_PROFILE_NAME_FILE, encoding="utf-8") as f:
                cand = f.read().strip()
            if _is_valid_wg_profile_name(cand):
                active = cand
        except OSError:
            active = ""
    names = []
    if os.path.isdir(WG_PROFILES_DIR) and not os.path.islink(WG_PROFILES_DIR):
        try:
            for fn in os.listdir(WG_PROFILES_DIR):
                if not fn.endswith(".conf"):
                    continue
                stem = fn[:-5]
                if not _is_valid_wg_profile_name(stem):
                    continue
                fp = os.path.join(WG_PROFILES_DIR, fn)
                if os.path.islink(fp) or not os.path.isfile(fp):
                    continue
                names.append(stem)
        except OSError:
            pass
    names.sort()
    return {"active": active, "profiles": names}


def get_disk_usage(path="/"):
    """Возвращает статистику использования диска для path или None при ошибке."""
    try:
        du = shutil.disk_usage(path)
        total = int(du.total)
        used = int(du.used)
        free = int(du.free)
        if total <= 0:
            return None
        gb = 1024 ** 3
        return {
            "total_gb": round(total / gb, 1),
            "used_gb": round(used / gb, 1),
            "free_gb": round(free / gb, 1),
            "free_pct": round(free * 100.0 / total, 1),
            "used_pct": round(used * 100.0 / total, 1),
        }
    except Exception:
        return None


def wg_save_profile(name, raw):
    """Валидирует и атомарно сохраняет профиль WireGuard в WG_PROFILES_DIR без перезаписи wg0.conf."""
    if not _is_valid_wg_profile_name(name):
        return False, "Некорректное имя профиля (допустимы латиница, цифры, ._- до 40 символов, без .. и ведущей точки)."
    err_val = _validate_wg_profile_strict(raw)
    if err_val:
        return False, err_val
    normalized = clean_wg(raw)
    missing_after = _validate_wg(normalized)
    if missing_after:
        return False, f"Ошибка нормализации профиля (нет {', '.join(missing_after)})."
    with _wg_file_lock():
        if os.path.islink(WG_PROFILES_DIR):
            return False, "Каталог профилей не может быть символической ссылкой."
        try:
            os.makedirs(WG_PROFILES_DIR, mode=0o700, exist_ok=True)
            if hasattr(os, "chmod"):
                os.chmod(WG_PROFILES_DIR, 0o700)
            if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.chown(WG_PROFILES_DIR, 0, 0)
        except OSError as e:
            return False, f"Не удалось подготовить каталог профилей: {e}"
        profiles_real = os.path.realpath(WG_PROFILES_DIR)
        profile_path = os.path.join(WG_PROFILES_DIR, f"{name}.conf")
        if os.path.islink(profile_path):
            return False, "Профиль не может быть символической ссылкой."
        if os.path.dirname(os.path.realpath(profile_path)) != profiles_real:
            return False, "Недопустимый путь к профилю."
        existed = os.path.isfile(profile_path)
        try:
            _atomic_write(profile_path, normalized, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка сохранения профиля {name}: {e}"
    verb = "обновлён" if existed else "сохранён"
    return True, f"Профиль WireGuard «{name}» {verb}."


def wg_switch_profile(name):
    """Переключает активный профиль WG с валидацией, нормализацией копии и автооткатом при сбое."""
    if not _is_valid_wg_profile_name(name):
        return False, "Некорректное имя профиля WireGuard."
    with _wg_file_lock():
        if os.path.islink(WG_PROFILES_DIR):
            return False, "Каталог профилей не может быть символической ссылкой."
        profiles_real = os.path.realpath(WG_PROFILES_DIR)
        profile_path = os.path.join(WG_PROFILES_DIR, f"{name}.conf")
        if os.path.islink(profile_path):
            return False, "Профиль не может быть символической ссылкой."
        if os.path.dirname(os.path.realpath(profile_path)) != profiles_real:
            return False, "Недопустимый путь к профилю."
        if not os.path.isfile(profile_path):
            return False, f"Профиль {name} не найден."
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            p_fd = os.open(profile_path, open_flags)
            with os.fdopen(p_fd, "r", encoding="utf-8") as f:
                raw = f.read(_WG_MAX_BYTES + 1)
        except OSError as e:
            return False, f"Ошибка чтения профиля {name}: {_redact_sub_secrets(e)}"
        if len(raw.encode("utf-8", errors="ignore")) > _WG_MAX_BYTES:
            return False, "Профиль слишком большой (максимум 64 КБ)."
        err_val = _validate_wg_profile_strict(raw)
        if err_val:
            return False, err_val
        normalized = clean_wg(raw)
        missing_after = _validate_wg(normalized)
        if missing_after:
            return False, f"Ошибка нормализации профиля (нет {', '.join(missing_after)})."

        wg_dir = os.path.dirname(WG_CONF) or "."
        bak_path = None
        has_old = os.path.isfile(WG_CONF)
        old_bytes = None
        applied = False

        def _rollback(reason):
            if bak_path and os.path.isfile(bak_path):
                try:
                    with open(bak_path, "r", encoding="utf-8") as rf:
                        _atomic_write(WG_CONF, rf.read(), mode=0o600, root_own=True)
                except Exception as rb_err:
                    sys.stderr.write(f"[wg_switch_profile] Ошибка восстановления wg0.conf: {rb_err}\n")
            elif old_bytes is not None:
                try:
                    _atomic_write(WG_CONF, old_bytes, mode=0o600, root_own=True)
                except Exception as rb_err:
                    sys.stderr.write(f"[wg_switch_profile] Ошибка восстановления wg0.conf: {rb_err}\n")
            else:
                try:
                    os.unlink(WG_CONF)
                except OSError:
                    pass
            try:
                sp.run(["systemctl", "restart", "wg-quick@wg0"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30)
            except Exception:
                pass
            env_rb = _sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            try:
                sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=45, env=env_rb)
            except Exception:
                pass
            return False, _redact_sub_secrets(reason)

        try:
            if has_old:
                with open(WG_CONF, "r", encoding="utf-8") as f:
                    old_bytes = f.read()
                fd, bak_path = tempfile.mkstemp(prefix=".wg-prof-bak-", dir=wg_dir)
                try:
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, 0o600)
                    if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                        os.fchown(fd, 0, 0)
                    with os.fdopen(fd, "w", encoding="utf-8") as bf:
                        fd = None
                        bf.write(old_bytes)
                        bf.flush()
                        os.fsync(bf.fileno())
                finally:
                    if fd is not None:
                        os.close(fd)

            _atomic_write(WG_CONF, normalized, mode=0o600, root_own=True)
            applied = True

            try:
                res = sp.run(
                    ["systemctl", "restart", "wg-quick@wg0"],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30,
                )
                if res.returncode != 0:
                    err = _redact_sub_secrets((res.stderr or "").strip()[:200]) or f"код {res.returncode}"
                    return _rollback(f"Не удалось перезапустить wg-quick@wg0 ({err}) — выполнен откат.")
            except (sp.TimeoutExpired, OSError) as e:
                return _rollback(f"Ошибка перезапуска wg-quick@wg0 ({_redact_sub_secrets(e)}) — выполнен откат.")

            # PostUp в wg-quick@wg0 уже накатил маршруты; сбрасываем только транзитный conntrack
            # через vpn-route.sh --flush-only (без голого conntrack -F, чтобы не порвать SSH/Tailscale/HTTPS).
            try:
                fl_res = sp.run(
                    ["/etc/wireguard/vpn-route.sh", "--flush-only"],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=20,
                    env=_sanitized_subprocess_env(),
                )
                if fl_res.returncode != 0:
                    err = _redact_sub_secrets((fl_res.stderr or "").strip()[:200]) or f"код {fl_res.returncode}"
                    return _rollback(f"Ошибка vpn-route.sh --flush-only ({err}) — выполнен откат.")
            except (sp.TimeoutExpired, OSError) as e:
                return _rollback(f"Ошибка запуска vpn-route.sh --flush-only ({_redact_sub_secrets(e)}) — выполнен откат.")

            if not _wg_ok_unlocked():
                return _rollback(f"Новый профиль {name} не поднял туннель wg0 — выполнен откат.")

            try:
                _atomic_write(WG_PROFILE_NAME_FILE, name + N, mode=0o600, root_own=True)
            except Exception as e:
                return _rollback(f"Ошибка записи wg-profile.name ({_redact_sub_secrets(e)}) — выполнен откат.")
            return True, f"Профиль WireGuard переключён на {name}."
        except Exception as e:
            if applied:
                return _rollback(f"Ошибка переключения профиля WireGuard ({_redact_sub_secrets(e)}) — выполнен откат.")
            return False, f"Ошибка переключения профиля WireGuard: {_redact_sub_secrets(e)}"
        finally:
            if bak_path and os.path.exists(bak_path):
                try:
                    os.unlink(bak_path)
                except OSError:
                    pass


def p2p_block_enabled():
    """Возвращает True, если включён рубильник блокировки P2P-портов на wg0."""
    return os.path.exists(P2P_BLOCK_FLAG)


def p2p_block_set(enabled):
    """Включает или выключает блокировку P2P на wg0 и применяет vpn-route.sh под локом."""
    enable = bool(enabled)
    with vpn_route_file_lock():
        prev = os.path.exists(P2P_BLOCK_FLAG)
        try:
            if enable:
                _atomic_write(P2P_BLOCK_FLAG, "1" + N, mode=0o600, root_own=True)
            elif prev:
                os.unlink(P2P_BLOCK_FLAG)
                _fsync_dir(os.path.dirname(P2P_BLOCK_FLAG) or ".")
        except OSError as e:
            return False, f"Ошибка обновления p2p-block.flag: {e}"
        env = _sanitized_subprocess_env({
            "SKIP_RU_DOWNLOAD": "1",
            "VPN_ROUTE_LOCK_HELD": "1",
        })
        try:
            res = sp.run(
                ["/etc/wireguard/vpn-route.sh"],
                stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=45, env=env,
            )
            ok = (res.returncode == 0)
            err = (res.stderr or "").strip()[:200] or f"код {res.returncode}"
        except (sp.TimeoutExpired, OSError) as e:
            ok = False
            err = str(e)[:200]
        if not ok:
            try:
                if prev:
                    _atomic_write(P2P_BLOCK_FLAG, "1" + N, mode=0o600, root_own=True)
                elif os.path.exists(P2P_BLOCK_FLAG):
                    os.unlink(P2P_BLOCK_FLAG)
                    _fsync_dir(os.path.dirname(P2P_BLOCK_FLAG) or ".")
            except OSError:
                pass
            return False, f"Не удалось применить правило P2P: {_redact_sub_secrets(err)}"
    return True, ("Блок P2P на wg0 включён." if enable else "Блок P2P на wg0 выключен.")


def _iter_nla(buf, start, end):
    pos = start
    while pos + 4 <= end:
        nla_len, nla_type = struct.unpack_from("=HH", buf, pos)
        if nla_len < 4 or pos + nla_len > end:
            break
        yield (nla_type & _NLA_TYPE_MASK), pos + 4, pos + nla_len
        pos += (nla_len + 3) & ~3


def _parse_conntrack_netlink_msgs(data):
    """Разбирает бинарный буфер netlink ctnetlink в список кортежей (src_ip, proto, dport)."""
    flows = []
    pos = 0
    total_len = len(data)
    done = False
    while pos + 16 <= total_len:
        nl_len, nl_type, _nl_flags, _nl_seq, _nl_pid = struct.unpack_from("=IHHII", data, pos)
        if nl_len < 16 or pos + nl_len > total_len:
            break
        if nl_type == _NLMSG_DONE:
            done = True
            break
        if nl_type == _NLMSG_ERROR:
            done = True
            break
        subsys = (nl_type >> 8) & 0xFF
        msg_type = nl_type & 0xFF
        if subsys == _NFNL_SUBSYS_CTNETLINK and msg_type in (_IPCTNL_MSG_CT_NEW, _IPCTNL_MSG_CT_GET):
            attr_start = pos + 16 + 4  # nlmsghdr (16) + nfgenmsg (4)
            attr_end = pos + nl_len
            if attr_start < attr_end and data[pos + 16] == socket.AF_INET:
                src_ip = ""
                proto = 0
                dport = 0
                for t_top, s_top, e_top in _iter_nla(data, attr_start, attr_end):
                    if t_top != _CTA_TUPLE_ORIG:
                        continue
                    for t_tup, s_tup, e_tup in _iter_nla(data, s_top, e_top):
                        if t_tup == _CTA_TUPLE_IP:
                            for t_ip, s_ip, e_ip in _iter_nla(data, s_tup, e_tup):
                                if t_ip == _CTA_IP_V4_SRC and (e_ip - s_ip) == 4:
                                    src_ip = socket.inet_ntop(socket.AF_INET, data[s_ip:e_ip])
                                    break
                        elif t_tup == _CTA_TUPLE_PROTO:
                            for t_pr, s_pr, e_pr in _iter_nla(data, s_tup, e_tup):
                                if t_pr == _CTA_PROTO_NUM and (e_pr - s_pr) >= 1:
                                    proto = data[s_pr]
                                elif t_pr == _CTA_PROTO_DST_PORT and (e_pr - s_pr) >= 2:
                                    dport = struct.unpack_from("!H", data, s_pr)[0]
                    break
                if src_ip:
                    flows.append((src_ip, proto, dport))
        pos += (nl_len + 3) & ~3
    return flows, done


_CONNTRACK_MAX_FLOWS = 8192
_CONNTRACK_MAX_BYTES = 2 * 1024 * 1024


def _dump_conntrack_flows(timeout=2.0):
    """Снимает срез IPv4 conntrack через pure-Python NETLINK_NETFILTER (лимит записей/байт, пересчёт deadline)."""
    af_netlink = getattr(socket, "AF_NETLINK", None)
    if af_netlink is None:
        return []
    sock = None
    flows = []
    total_bytes = 0
    try:
        sock = socket.socket(af_netlink, socket.SOCK_DGRAM, _NETLINK_NETFILTER)
        sock.settimeout(timeout)
        sock.bind((0, 0))
        req_type = (_NFNL_SUBSYS_CTNETLINK << 8) | _IPCTNL_MSG_CT_GET
        hdr = struct.pack("=IHHII", 20, req_type, _NLM_F_REQUEST | _NLM_F_DUMP, 1, 0)
        nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
        sock.send(hdr + nfgen)
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline and len(flows) < _CONNTRACK_MAX_FLOWS and total_bytes < _CONNTRACK_MAX_BYTES:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            sock.settimeout(max(0.05, rem))
            try:
                data = sock.recv(65536)
            except OSError as e:
                if e.errno == errno.ENOBUFS:
                    sys.stderr.write("[conntrack] ENOBUFS — возвращаю частичный срез\n")
                    break
                if isinstance(e, (TimeoutError, socket.timeout)):
                    break
                sys.stderr.write(f"[conntrack] Ошибка recv netlink: {e}\n")
                break
            if not data:
                break
            total_bytes += len(data)
            chunk_flows, done = _parse_conntrack_netlink_msgs(data)
            if len(flows) + len(chunk_flows) > _CONNTRACK_MAX_FLOWS:
                flows.extend(chunk_flows[:_CONNTRACK_MAX_FLOWS - len(flows)])
                break
            flows.extend(chunk_flows)
            if done:
                break
        return flows
    except OSError as e:
        if e.errno != errno.ENOBUFS:
            sys.stderr.write(f"[conntrack] Ошибка netlink: {e}\n")
        return flows
    except Exception as e:
        sys.stderr.write(f"[conntrack] Неожиданная ошибка netlink: {e}\n")
        return flows
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _lan_subnet_and_self_ips():
    """Возвращает (IPv4Network LAN, set[str] собственных/шлюзовых IP для фильтрации)."""
    lan_if, gw_ip = _lan_default_route()
    exclude = {gw_ip} if gw_ip else set()
    net = get_lan_network()
    out = _run_out(["ip", "-4", "-o", "addr", "show", "dev", lan_if], timeout=2)
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            idx = parts.index("inet")
            if idx + 1 < len(parts):
                try:
                    iface = ipaddress.IPv4Interface(parts[idx + 1])
                    exclude.add(str(iface.ip))
                except ValueError:
                    pass
    env_lan_ip = str(load_install_env().get("LAN_IP") or "").strip()
    if env_lan_ip and is_ipv4(env_lan_ip):
        exclude.add(env_lan_ip)
    return net, exclude


def _is_p2p_port(port):
    return (6881 <= port <= 6889) or (port in _P2P_PORTS)


def get_net_top(limit=10):
    """Возвращает топ-N самых активных LAN-устройств по conntrack-потокам через pure-Python netlink."""
    flows = _dump_conntrack_flows()
    if not flows:
        return []
    lan_net, exclude_ips = _lan_subnet_and_self_ips()
    raw_stats = {}
    for src_ip, proto, dport in flows:
        if src_ip in exclude_ips:
            continue
        rec = raw_stats.get(src_ip)
        if rec is None:
            rec = {"ip": src_ip, "total": 0, "tcp": 0, "udp": 0, "nonstd": 0, "p2p": 0}
            raw_stats[src_ip] = rec
        rec["total"] += 1
        if proto == 6:
            rec["tcp"] += 1
        elif proto == 17:
            rec["udp"] += 1
        if dport > 0 and dport not in _NONSTD_EXEMPT_PORTS:
            rec["nonstd"] += 1
        if _is_p2p_port(dport):
            rec["p2p"] += 1
    stats = {}
    for src_ip, rec in raw_stats.items():
        try:
            addr = ipaddress.IPv4Address(src_ip)
        except ValueError:
            continue
        if addr in lan_net:
            stats[src_ip] = rec
    if not stats:
        return []

    saved = load_devices()
    leases = _read_agh_leases(include_gateway=False)
    neighs = read_ip_neigh(include_gateway=False)
    bypass_macs = get_bypass_macs()
    ip_to_mac = {}
    for n in neighs:
        if n.get("ip") and n.get("mac"):
            ip_to_mac[n["ip"]] = n["mac"]
    for mac, ls in leases.items():
        if ls.get("ip") and ls["ip"] not in ip_to_mac:
            ip_to_mac[ls["ip"]] = mac
    for mac, dv in saved.items():
        if isinstance(dv, dict) and dv.get("ip") and dv["ip"] not in ip_to_mac:
            ip_to_mac[dv["ip"]] = mac

    out = []
    for src_ip, rec in stats.items():
        mac = ip_to_mac.get(src_ip, "")
        hostname = leases.get(mac, {}).get("hostname", "") if mac else ""
        name = get_device_display_name(saved, mac=mac, ip=src_ip, hostname=hostname, default=src_ip)
        out.append({
            **rec,
            "mac": mac,
            "name": name,
            "bypass": bool(mac and mac in bypass_macs),
        })
    out.sort(key=lambda r: (-r["total"], -r["p2p"], -r["nonstd"], r["ip"]))
    lim = max(1, min(50, int(limit or 10)))
    return out[:lim]
