import base64
import hashlib
import hmac
import html
import http.server
import io
import ipaddress
import json
import math
import os
import re
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess as sp
import sys
import threading
import time
import urllib.parse
from collections import deque

import bot_ext

st = {
    "cpu": 0.0,
    "rx": 0.0,
    "tx": 0.0,
    "vrx": 0.0,
    "vtx": 0.0,
    "pgw": None,
    "pext": None,
    "pext_src": "none",
}
_last_pext_src = "none"
_st_lock = threading.Lock()
_cache_lock = threading.Lock()
_cache_refresh_lock = threading.Lock()
_cache_bg_lock = threading.Lock()
_cache_bg_running = False
_restart_wg_lock = threading.Lock()
_routes_lock = threading.Lock()
_xray_all_lock = threading.Lock()
_wg_profile_lock = threading.Lock()
_p2p_block_lock = threading.Lock()
_dns_lock = threading.Lock()
_bypass_lock = threading.Lock()
_ag_pause_lock = threading.Lock()
_probe_lock = threading.Lock()
_demo_probe_lock = threading.Lock()
_demo_probe_last_ts = -999.0
_DEMO_PROBE_COOLDOWN_SEC = 10.0
_logs_lock = threading.Lock()
_svc_restart_lock = threading.Lock()
_self_restart_last_ts = 0.0
_SELF_RESTART_COOLDOWN_SEC = 15.0
_sys_reboot_lock = threading.Lock()
_sys_reboot_last_ts = 0.0
_REBOOT_COOLDOWN_SEC = 30.0
_updates_lock = threading.Lock()
_updates_cache_lock = threading.Lock()
_updates_cache = None
_updates_cache_ts = 0.0
_updates_last_attempt_ts = 0.0
_UPDATES_CHECK_TIMEOUT_SEC = 25.0
_UPDATES_COOLDOWN_SEC = 60.0
_UPDATES_CACHE_TTL = float(getattr(bot_ext, "_BIN_UPDATE_CACHE_TTL", 900.0))
_DELAYED_ACTION_SEC = 1.5
_DASH_RESTART_SERVICES = ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot", "pi-dash")
_DASH_RESTART_SERVICES_SET = frozenset(_DASH_RESTART_SERVICES)
_UPDATE_URL_PREFIXES = {
    key: prefix for key, _lbl, _api, prefix in bot_ext._BIN_UPDATE_TARGETS
}
_logs_cache_lock = threading.Lock()
_logs_cache = {}
_LOGS_CACHE_TTL = 2.5
_net_top_lock = threading.Lock()
_net_top_cache_lock = threading.Lock()
_net_top_cache = {"ts": -999.0, "items": []}
_NET_TOP_CACHE_TTL = 2.0
_MUT_MAX_CONCURRENCY = 3
_mut_sem = threading.BoundedSemaphore(_MUT_MAX_CONCURRENCY)
_mut_exclusive_lock = threading.Lock()
_shutdown_scheduled = False
_read_sem = threading.BoundedSemaphore(2)
_err_log_lock = threading.Lock()
_err_log_last = {}
_pin_lock = threading.Lock()
_dash_pin_lock = threading.Lock()
_PIN_MAX_FAILS = 5
_PIN_BLOCK_SEC = 300.0
_PIN_FORBIDDEN_CHARS = frozenset("'\"$`\\")
_INVALID_DASH_PINS = frozenset(("", "your_pin_here"))
DASH_ENV_FILE = "/etc/default/pi-dash"
DASH_TLS_CERT = os.environ.get("DASH_TLS_CERT", "/etc/ssl/vpnpi/cert.pem")
DASH_TLS_KEY = os.environ.get("DASH_TLS_KEY", "/etc/ssl/vpnpi/key.pem")
DASH_TLS_PORT = 443
DASH_HTTP_DEMO = os.environ.get("DASH_HTTP_DEMO", "0").strip() == "1"
DASH_REQUIRE_AUTH_GET = os.environ.get("DASH_REQUIRE_AUTH_GET", "1").strip() == "1"
_tls_active = False
_AG_PAUSE_DNAT_RE = re.compile(r"(?:--to-destination\s+|to:)8\.8\.8\.8:53(?:\s|$)")
AG_PAUSE_FILE = bot_ext.AG_PAUSE_FILE
_ALLOWED_AG_PAUSE_MINUTES = frozenset((0, 15, 30, 60))
_ALLOWED_LOG_UNITS = frozenset(("all", *bot_ext.SERVICES_LIST, *bot_ext.JOURNAL_SYSLOG_TAGS))
_ALLOWED_LOG_LEVELS = frozenset(("warn", "info"))
_pin_fail_lock = threading.Lock()
_pin_fails = {}

_HIST_STEP_SEC = 30
_HIST_LONG_STEP_SEC = 300
_HIST_WINDOW_TICKS = 15
_HIST_MAXLEN = 120
_HIST_LONG_BUCKET_SIZE = 10
_HIST_LONG_MAXLEN = 288
_HIST_RANGES = {
    "15m": ("raw", 30, _HIST_STEP_SEC),
    "1h": ("raw", 120, _HIST_STEP_SEC),
    "6h": ("long", 72, _HIST_LONG_STEP_SEC),
    "24h": ("long", 288, _HIST_LONG_STEP_SEC),
}
_PING_INTERVAL_SEC = 30.0
_COLD_BOOT_UPTIME_SEC = 90.0
_CACHE_BOOT_DELAY_SEC = 6.0
_PING_BOOT_DELAY_SEC = 15.0
_ICMP_FAIL_THRESHOLD = 2
_ICMP_SKIP_SEC = 600.0
_icmp_fail_streak = 0
_icmp_skip_until = 0.0
_icmp_state_lock = threading.Lock()
_HDR_DEADLINE_SEC = 5.0
_HDR_MAX_LINES = 64
_HDR_MAX_BYTES = 8192
_BODY_DEADLINE_SEC = 5.0
_CSP_HEADER = ""
_MAX_VALID_MBPS = 1000.0
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_PING_TIME_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.I)

_SERVICES = (
    ("wg-quick@wg0", "WireGuard (wg0)"),
    ("AdGuardHome", "AdGuard"),
    ("xray-ai", "Xray"),
    ("tg-bot", "Telegram-бот"),
    ("pi-dash", "Веб-панель"),
    ("tailscaled", "Tailscale"),
)


class HistoryCollector:
    """Двухуровневый кольцевой буфер: raw (120×30с = 1ч) и long (288×5мин = 24ч)."""

    def __init__(
        self,
        window_ticks=_HIST_WINDOW_TICKS,
        maxlen=_HIST_MAXLEN,
        long_bucket_size=_HIST_LONG_BUCKET_SIZE,
        long_maxlen=_HIST_LONG_MAXLEN,
    ):
        self.window_ticks = max(1, int(window_ticks))
        self.long_bucket_size = max(1, int(long_bucket_size))
        self._lock = threading.Lock()
        self._points = deque(maxlen=maxlen)
        self._long_points = deque(maxlen=long_maxlen)
        self._long_buf = []
        self._cpus = []
        self._temps = []
        self._rams = []
        self._rxs = []
        self._txs = []
        self._vrxs = []
        self._vtxs = []
        self._first_done = False

    @staticmethod
    def _clean_speed(val):
        if val is None or isinstance(val, bool):
            return None
        try:
            f = float(val)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(f):
            return None
        if f < 0.0 or f > _MAX_VALID_MBPS:
            return 0.0
        return round(f, 2)

    @staticmethod
    def _clean_ping(val):
        if val is None or isinstance(val, bool):
            return None
        try:
            f = float(val)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(f) or f < 0.0:
            return None
        return round(f, 1)

    @staticmethod
    def _avg_opt(arr):
        return round(sum(arr) / len(arr), 2) if arr else None

    @staticmethod
    def _finite_vals(bucket, key):
        out = []
        for row in bucket:
            v = row.get(key)
            if v is None or isinstance(v, bool):
                continue
            try:
                f = float(v)
            except (TypeError, ValueError):
                continue
            if math.isfinite(f):
                out.append(f)
        return out

    @classmethod
    def _aggregate_long(cls, bucket):
        cpus = cls._finite_vals(bucket, "cpu")
        temps = cls._finite_vals(bucket, "temp")
        rams = cls._finite_vals(bucket, "ram")
        rxs = cls._finite_vals(bucket, "rx")
        txs = cls._finite_vals(bucket, "tx")
        vrxs = cls._finite_vals(bucket, "vrx")
        vtxs = cls._finite_vals(bucket, "vtx")
        pgws = cls._finite_vals(bucket, "pgw")
        pexts = cls._finite_vals(bucket, "pext")
        return {
            "ts": int(bucket[-1]["ts"]),
            "cpu": round(sum(cpus) / len(cpus), 1) if cpus else 0.0,
            "temp": round(max(temps), 1) if temps else None,
            "ram": round(max(rams), 1) if rams else None,
            "rx": round(sum(rxs) / len(rxs), 2) if rxs else None,
            "tx": round(sum(txs) / len(txs), 2) if txs else None,
            "vrx": round(sum(vrxs) / len(vrxs), 2) if vrxs else None,
            "vtx": round(sum(vtxs) / len(vtxs), 2) if vtxs else None,
            "pgw": round(sum(pgws) / len(pgws), 1) if pgws else None,
            "pext": round(max(pexts), 1) if pexts else None,
        }

    def _record_point_unlocked(self, pt):
        self._points.append(pt)
        self._long_buf.append(pt)
        if len(self._long_buf) >= self.long_bucket_size:
            self._long_points.append(self._aggregate_long(self._long_buf))
            self._long_buf.clear()

    def _clear_bufs(self):
        self._cpus.clear()
        self._temps.clear()
        self._rams.clear()
        self._rxs.clear()
        self._txs.clear()
        self._vrxs.clear()
        self._vtxs.clear()

    def push(self, cpu, temp, ram=None, ts=None, rx=None, tx=None, vrx=None, vtx=None, pgw=None, pext=None):
        now_ts = int(time.time() if ts is None else ts)
        try:
            cpu_f = float(cpu)
            cpu_val = round(min(100.0, max(0.0, cpu_f)), 1) if math.isfinite(cpu_f) else 0.0
        except (TypeError, ValueError):
            cpu_val = 0.0
        temp_val = None
        if temp is not None and not isinstance(temp, bool):
            try:
                temp_f = float(temp)
                if math.isfinite(temp_f):
                    temp_val = round(temp_f, 1)
            except (TypeError, ValueError):
                pass
        ram_val = None
        if ram is not None and not isinstance(ram, bool):
            try:
                ram_f = float(ram)
                if math.isfinite(ram_f):
                    ram_val = round(min(100.0, max(0.0, ram_f)), 1)
            except (TypeError, ValueError):
                pass
        rx_val = self._clean_speed(rx)
        tx_val = self._clean_speed(tx)
        vrx_val = self._clean_speed(vrx)
        vtx_val = self._clean_speed(vtx)
        pgw_val = self._clean_ping(pgw)
        pext_val = self._clean_ping(pext)
        with self._lock:
            self._cpus.append(cpu_val)
            if temp_val is not None:
                self._temps.append(temp_val)
            if ram_val is not None:
                self._rams.append(ram_val)
            if rx_val is not None:
                self._rxs.append(rx_val)
            if tx_val is not None:
                self._txs.append(tx_val)
            if vrx_val is not None:
                self._vrxs.append(vrx_val)
            if vtx_val is not None:
                self._vtxs.append(vtx_val)
            if not self._first_done:
                self._first_done = True
                pt = {
                    "ts": now_ts,
                    "cpu": cpu_val,
                    "temp": temp_val,
                    "ram": ram_val,
                    "rx": rx_val,
                    "tx": tx_val,
                    "vrx": vrx_val,
                    "vtx": vtx_val,
                    "pgw": pgw_val,
                    "pext": pext_val,
                }
                self._record_point_unlocked(pt)
                self._clear_bufs()
                return pt
            if len(self._cpus) >= self.window_ticks:
                pt = {
                    "ts": now_ts,
                    "cpu": round(sum(self._cpus) / len(self._cpus), 1),
                    "temp": round(max(self._temps), 1) if self._temps else None,
                    "ram": round(max(self._rams), 1) if self._rams else None,
                    "rx": self._avg_opt(self._rxs),
                    "tx": self._avg_opt(self._txs),
                    "vrx": self._avg_opt(self._vrxs),
                    "vtx": self._avg_opt(self._vtxs),
                    "pgw": pgw_val,
                    "pext": pext_val,
                }
                self._record_point_unlocked(pt)
                self._clear_bufs()
                return pt
            return None

    def snapshot(self):
        with self._lock:
            return list(self._points)

    def query(self, rng=None):
        """Возвращает (norm_range, step_sec, points) для 15m/1h/6h/24h."""
        norm = str(rng or "").strip().lower()
        if norm not in _HIST_RANGES:
            norm = "1h"
        tier, limit, step_sec = _HIST_RANGES[norm]
        with self._lock:
            if tier == "raw":
                return norm, step_sec, list(self._points)[-limit:]
            if len(self._long_points) >= 2:
                return norm, step_sec, list(self._long_points)[-limit:]
            # Пока нет минимум 2 завершённых 5-мин бакетов — отдаём накопленные raw-точки (без провала на 5-й минуте)
            return norm, _HIST_STEP_SEC, list(self._points)


_history = HistoryCollector()


def get_temp(default=0.0):
    """Читает температуру CPU через универсальный детектор bot_ext.read_cpu_temp_c()."""
    val = bot_ext.read_cpu_temp_c()
    return default if val is None else val


def parse_ping_ms(out):
    """Извлекает RTT в миллисекундах из вывода ping или возвращает None."""
    if not out:
        return None
    m = _PING_TIME_RE.search(out)
    if not m:
        return None
    try:
        val = float(m.group(1))
    except ValueError:
        return None
    return round(val, 1) if val >= 0.0 else None


def _ping_once(target, timeout_w=1, iface=None, proc_timeout=2):
    cmd = ["ping", "-n", "-c", "1", "-W", str(timeout_w)]
    if iface:
        cmd.extend(["-I", iface])
    cmd.append(str(target))
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=proc_timeout)
        if res.returncode != 0:
            return None
        return parse_ping_ms(res.stdout)
    except Exception:
        return None


_probe_ssl_ctx_lock = threading.Lock()
_probe_ssl_ctx = None


def _get_probe_ssl_ctx():
    """Возвращает лениво созданный SSLContext для честного замера TLS RTT (без перезагрузки CA на каждый тик)."""
    global _probe_ssl_ctx
    ctx = _probe_ssl_ctx
    if ctx is not None:
        return ctx
    with _probe_ssl_ctx_lock:
        if _probe_ssl_ctx is None:
            _probe_ssl_ctx = ssl.create_default_context()
        return _probe_ssl_ctx


_HTTP_STATUS_OK_RE = re.compile(rb"^HTTP/1\.[01]\s+[23]\d\d(?:\s|$)")


def _recv_status_line(sock, deadline, max_bytes=128):
    """Читает первую строку HTTP-ответа (до '\\n', не более max_bytes байт) без rstrip-ограничений."""
    buf = bytearray()
    while len(buf) < max_bytes and b"\n" not in buf:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("HTTP status timeout")
        sock.settimeout(max(0.05, rem))
        chunk = sock.recv(min(64, max_bytes - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf).split(b"\n", 1)[0].rstrip(b"\r")


_UI_STRIP_EMOJI_RE = re.compile("[\u26a0\U0001f6a8\U0001f6e1]\ufe0f?\\s*")
_direct_probe_ssl_ctx = None
_direct_probe_ssl_lock = threading.Lock()


def _strip_ui_emoji(text):
    """Убирает Telegram-эмодзи предупреждений и щита из строк для веб-интерфейса."""
    return _UI_STRIP_EMOJI_RE.sub("", str(text or "")).strip()


def _get_direct_probe_ssl_ctx():
    global _direct_probe_ssl_ctx
    with _direct_probe_ssl_lock:
        if _direct_probe_ssl_ctx is None:
            _direct_probe_ssl_ctx = ssl.create_default_context()
        return _direct_probe_ssl_ctx


def _http_head_rtt_ms(host="1.1.1.1", port=80, timeout=2.0, iface=None, use_tls=False):
    """Замеряет честный сквозной RTT (HTTP HEAD / после TCP connect) через заданный интерфейс без утечки в eth0."""
    deadline = time.monotonic() + max(0.2, float(timeout))
    sock = None
    conn = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        if iface:
            if not hasattr(socket, "SO_BINDTODEVICE"):
                return None
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, str(iface).encode("ascii"))
        sock.connect((host, int(port)))
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        sock.settimeout(max(0.05, rem))
        if use_tls:
            conn = _get_direct_probe_ssl_ctx().wrap_socket(sock, server_hostname=str(host))
            sock = None
        else:
            conn = sock
            sock = None
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        # TCP SYN-ACK может отдавать ближайший узел/прокси (2-7 мс) — мерим именно ответ HTTP HEAD.
        t_probe = time.monotonic()
        conn.settimeout(max(0.05, rem))
        conn.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
        status_line = _recv_status_line(conn, deadline, max_bytes=128)
        if not _HTTP_STATUS_OK_RE.match(status_line):
            return None
        return round((time.monotonic() - t_probe) * 1000.0, 1)
    except Exception:
        return None
    finally:
        for s_obj in (conn, sock):
            if s_obj is not None:
                try:
                    s_obj.close()
                except Exception:
                    pass


def _recv_exact(sock, size, deadline):
    buf = bytearray()
    while len(buf) < size:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("SOCKS5 timeout")
        sock.settimeout(max(0.05, rem))
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise OSError("SOCKS5 closed")
        buf.extend(chunk)
    return bytes(buf)


def _socks5_tcp_rtt_ms(target_ip, target_port=80, proxy_host="127.0.0.1", proxy_port=10808, timeout=2.0, raise_on_refused=False):
    """Замеряет реальный RTT через локальный SOCKS5-прокси Xray чистыми сокетами (SOCKS5 + лёгкий HTTP HEAD)."""
    deadline = time.monotonic() + max(0.2, float(timeout))
    sock = None
    try:
        ip_str = str(target_ip)
        ip_bytes = socket.inet_aton(ip_str)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            sock.connect((proxy_host, int(proxy_port)))
        except ConnectionRefusedError:
            if raise_on_refused:
                raise
            return None
        sock.sendall(b"\x05\x01\x00")
        if _recv_exact(sock, 2, deadline) != b"\x05\x00":
            return None
        req = b"\x05\x01\x00\x01" + ip_bytes + struct.pack("!H", int(target_port))
        sock.sendall(req)
        hdr = _recv_exact(sock, 4, deadline)
        if hdr[0] != 0x05 or hdr[1] != 0x00:
            return None
        atyp = hdr[3]
        if atyp == 0x01:
            _recv_exact(sock, 6, deadline)
        elif atyp == 0x04:
            _recv_exact(sock, 18, deadline)
        elif atyp == 0x03:
            ln = _recv_exact(sock, 1, deadline)[0]
            _recv_exact(sock, ln + 2, deadline)
        # Xray socks-in отвечает 0x05 0x00 локально до удалённого dial — шлём лёгкий HEAD для честного RTT
        t_probe = time.monotonic()
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {ip_str}\r\nConnection: close\r\n\r\n".encode("ascii"))
        status_line = _recv_status_line(sock, deadline, max_bytes=128)
        if not _HTTP_STATUS_OK_RE.match(status_line):
            return None
        return round((time.monotonic() - t_probe) * 1000.0, 1)
    except ConnectionRefusedError:
        if raise_on_refused:
            raise
        return None
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _wg_iface_present():
    return os.path.isdir("/sys/class/net/wg0")


def _log_err_throttled(key, exc, interval=60.0):
    """Логирует ошибку в stderr не чаще раза в interval секунд для заданного key."""
    now = time.monotonic()
    with _err_log_lock:
        last = _err_log_last.get(key)
        if last is not None and (now - last) < interval:
            return False
        _err_log_last[key] = now
    sys.stderr.write(f"[dash] {key}: {type(exc).__name__}: {exc}\n")
    return True


def _nat_has_ag_pause_rule(nat_out):
    """Проверяет точное наличие правила DNAT на 8.8.8.8:53 в выводе iptables -t nat -S PREROUTING."""
    if not nat_out:
        return False
    for line in nat_out.splitlines():
        if "DNAT" in line and _AG_PAUSE_DNAT_RE.search(line):
            return True
    return False


def _should_start_http_server(tls_active=None, http_demo=None):
    """Определяет, нужно ли запускать plaintext HTTP :8888."""
    ta = _tls_active if tls_active is None else bool(tls_active)
    hd = DASH_HTTP_DEMO if http_demo is None else bool(http_demo)
    return (not ta) or hd


def _safe_device_model():
    """Определяет модель устройства для <title> без утечки socket.gethostname()."""
    try:
        env_model = str(bot_ext.load_install_env().get("DEVICE_MODEL") or "").strip()
    except Exception:
        env_model = ""
    if env_model:
        val = bot_ext._sanitize_ctrl(env_model, max_len=80)
        if val:
            return val
    dt_path = "/proc/device-tree/model"
    if os.path.isfile(dt_path):
        try:
            with open(dt_path, "rb") as f:
                raw = f.read(256).replace(b"\x00", b"").decode("utf-8", errors="ignore")
            val = bot_ext._sanitize_ctrl(raw, max_len=80)
            if val:
                return val
        except OSError:
            pass
    dmi_path = "/sys/devices/virtual/dmi/id/product_name"
    if os.path.isfile(dmi_path):
        try:
            with open(dmi_path, encoding="utf-8", errors="ignore") as f:
                val = bot_ext._sanitize_ctrl(f.read(256), max_len=80)
            junk = getattr(bot_ext, "_DMI_JUNK_NAMES", ())
            if val and val.lower() not in junk:
                return val
        except OSError:
            pass
    return ""


def _sanitize_api_for_demo(payload):
    """Готовит живой read-only снимок /api для гостевой HTTP-витрины: без MAC-адресов и списка wg_profiles."""
    out = dict(payload)
    out["http_demo"] = True
    raw_devs = out.get("devices") if isinstance(out.get("devices"), list) else []
    safe_devs = []
    total = 0
    online = 0
    bypass = 0
    for d in raw_devs:
        if isinstance(d, dict):
            total += 1
            is_on = bool(d.get("online"))
            is_byp = bool(d.get("bypass"))
            if is_on:
                online += 1
            if is_byp:
                bypass += 1
            safe_devs.append({
                "name": str(d.get("name") or "Устройство"),
                "ip": str(d.get("ip") or ""),
                "mac": "",
                "online": is_on,
                "bypass": is_byp,
                "is_gw": bool(d.get("is_gw")),
            })
    out["devices"] = safe_devs
    out["dl"] = list(out.get("dl") or []) if isinstance(out.get("dl"), list) else []
    out["devices_summary"] = {"online": online, "total": total, "bypass": bypass}
    out["wg_profile"] = ""
    out["wg_profiles"] = []
    if isinstance(out.get("ai"), dict):
        out["ai"] = dict(out["ai"])
    if isinstance(out.get("tg"), dict):
        out["tg"] = {
            **out["tg"],
            "nodes": list(out["tg"].get("nodes") or []) if isinstance(out["tg"].get("nodes"), list) else [],
        }
    if isinstance(out.get("fast"), dict):
        out["fast"] = dict(out["fast"])
    return out


def probe_pings():
    """Лёгкий замер RTT до LAN-шлюза и внешнего хоста (для фонового 30-с цикла)."""
    global _icmp_fail_streak, _icmp_skip_until, _last_pext_src
    try:
        gw = bot_ext._lan_gateway_ip()
    except Exception as e:
        _log_err_throttled("probe_pings.gw", e)
        gw = "192.168.0.1"
    pgw = _ping_once(gw, timeout_w=1, proc_timeout=2) if gw else None

    try:
        xall = bool(bot_ext.xray_all_get_mode())
    except Exception as e:
        _log_err_throttled("probe_pings.xray_all", e)
        xall = False

    if xall:
        _last_pext_src = "xray"
        fast_port = int(getattr(bot_ext, "FAST_SOCKS_PORT", 10810))
        try:
            pext = _socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=fast_port, timeout=2.0, raise_on_refused=True)
            if pext is None:
                pext = _socks5_tcp_rtt_ms("8.8.8.8", 80, proxy_port=fast_port, timeout=2.0, raise_on_refused=True)
        except ConnectionRefusedError:
            pext = _socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=10808, timeout=2.0)
            if pext is None:
                pext = _socks5_tcp_rtt_ms("8.8.8.8", 80, proxy_port=10808, timeout=2.0)
    elif _wg_iface_present():
        _last_pext_src = "wg0"
        now_m = time.monotonic()
        with _icmp_state_lock:
            skip_icmp = now_m < _icmp_skip_until
        pext = None
        if not skip_icmp:
            pext = _ping_once("1.1.1.1", timeout_w=2, iface="wg0", proc_timeout=3)
            if pext is None:
                pext = _ping_once("8.8.8.8", timeout_w=2, iface="wg0", proc_timeout=3)
            with _icmp_state_lock:
                if pext is not None:
                    _icmp_fail_streak = 0
                    _icmp_skip_until = 0.0
                else:
                    _icmp_fail_streak += 1
                    if _icmp_fail_streak >= _ICMP_FAIL_THRESHOLD:
                        _icmp_skip_until = time.monotonic() + _ICMP_SKIP_SEC
                        _icmp_fail_streak = 0
        if pext is None:
            pext = _http_head_rtt_ms("1.1.1.1", 80, timeout=2.0, iface="wg0")
        if pext is None:
            pext = _http_head_rtt_ms("1.0.0.1", 80, timeout=2.0, iface="wg0")
    else:
        _last_pext_src = "direct"
        pext = _http_head_rtt_ms("1.1.1.1", 80, timeout=2.0)
        if pext is None:
            pext = _http_head_rtt_ms("8.8.8.8", 443, timeout=2.0, use_tls=True)
    return pgw, pext


def _read_uptime_sec():
    """Читает uptime ядра в секундах из /proc/uptime (или None при ошибке)."""
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            raw = f.read(64).strip().split()
        if not raw:
            return None
        val = float(raw[0])
        return val if math.isfinite(val) and val >= 0.0 else None
    except Exception:
        return None


def _cold_boot_delay(normal_delay, boot_delay, uptime_threshold=_COLD_BOOT_UPTIME_SEC):
    """Возвращает увеличенную стартовую паузу на холодном старте (uptime < threshold)."""
    up = _read_uptime_sec()
    if up is not None and up < float(uptime_threshold):
        return float(boot_delay)
    return float(normal_delay)


def ping_loop(initial_delay=0.0):
    """Отдельный поток замера пингов с фиксированным шагом 30 с — не блокирует mon() и HTTP."""
    if initial_delay and float(initial_delay) > 0:
        time.sleep(float(initial_delay))
    while True:
        next_tick = time.monotonic() + _PING_INTERVAL_SEC
        try:
            pgw, pext = probe_pings()
            with _st_lock:
                st["pgw"] = pgw
                st["pext"] = pext
                st["pext_src"] = _last_pext_src
        except Exception:
            pass
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)


def compute_net_rates(n1, n2, dt_sec, lan_if="eth0", max_mbps=_MAX_VALID_MBPS):
    """Считает скорости Мбит/с по дельтам /proc/net/dev с защитой от сброса счётчиков и скачков."""
    dt_safe = max(0.1, float(dt_sec))
    out = {}
    for iface, rkey, tkey in ((lan_if or "eth0", "rx", "tx"), ("wg0", "vrx", "vtx")):
        if iface not in n1 or iface not in n2:
            out[rkey] = 0.0
            out[tkey] = 0.0
            continue
        rx1, tx1 = n1[iface]
        rx2, tx2 = n2[iface]
        if rx2 < rx1:
            rx_mbps = 0.0
        else:
            rx_mbps = (rx2 - rx1) * 8.0 / (dt_safe * 1e6)
            if rx_mbps > max_mbps:
                rx_mbps = 0.0
        if tx2 < tx1:
            tx_mbps = 0.0
        else:
            tx_mbps = (tx2 - tx1) * 8.0 / (dt_safe * 1e6)
            if tx_mbps > max_mbps:
                tx_mbps = 0.0
        out[rkey] = round(rx_mbps, 2)
        out[tkey] = round(tx_mbps, 2)
    return out


def mon():
    """Фоновый цикл сбора мгновенной нагрузки CPU, сетевого трафика и 30-с истории."""
    def rd():
        try:
            with open("/proc/stat") as f:
                c = [int(x) for x in f.readline().split()[1:]]
            with open("/proc/net/dev") as f:
                next(f, None)
                next(f, None)
                n = {p[0].strip(":"): (int(p[1]), int(p[9])) for l in f for p in [l.split()] if len(p) >= 10}
            return c, n
        except Exception:
            return [], {}

    try:
        lan_if = bot_ext._lan_if_name() or "eth0"
    except Exception:
        lan_if = "eth0"
    ticks = 0
    c1, n1 = rd()
    t1 = time.monotonic()
    first_tick = True
    while 1:
        time.sleep(0.5 if first_tick else 2.0)
        first_tick = False
        try:
            ticks += 1
            if ticks % 30 == 0:
                try:
                    lan_if = bot_ext._lan_if_name() or lan_if
                except Exception:
                    pass
            t2 = time.monotonic()
            c2, n2 = rd()
            dt_sec = max(0.1, t2 - t1)
            if c1 and c2:
                dt = sum(c2) - sum(c1)
                di = max(0, (c2[3] + c2[4]) - (c1[3] + c1[4]))
                cpu_val = round(min(100.0, max(0.0, (1 - di / dt) * 100)), 1) if dt > 0 else 0.0
                rates = compute_net_rates(n1, n2, dt_sec, lan_if=lan_if)
                vals = {"cpu": cpu_val, **rates}
                with _st_lock:
                    st.update(vals)
                    pgw = st["pgw"]
                    pext = st["pext"]
                _history.push(
                    cpu_val,
                    get_temp(default=None),
                    get_ram_pct(default=None),
                    rx=rates["rx"],
                    tx=rates["tx"],
                    vrx=rates["vrx"],
                    vtx=rates["vtx"],
                    pgw=pgw,
                    pext=pext,
                )
            c1, n1, t1 = c2, n2, t2
        except Exception as e:
            sys.stderr.write(f"[dash] Ошибка цикла mon(): {e}\n")


def get_uptime():
    """Читает /proc/uptime и форматирует время работы системы."""
    return bot_ext.read_uptime()


def _read_mem_metrics():
    """Читает /proc/meminfo и вычисляет показатели памяти в MiB и процент занятой RAM."""
    return bot_ext.read_mem_metrics()


def _format_mem_table(mt, mf, ma, bc, mu, stot, sused, sfree):
    return (
        f"              total        used        free      buff/cache   available\n"
        f"Mem:       {mt:>8}    {mu:>8}    {mf:>8}    {bc:>10}    {ma:>10} MB\n"
        f"Swap:      {stot:>8}    {sused:>8}    {sfree:>8} MB"
    )


def get_ram_pct(default=None):
    """Возвращает текущий процент занятой RAM по формуле get_mem() или default."""
    try:
        mt, _, _, _, _, _, _, _, mp = _read_mem_metrics()
        return mp if mt else default
    except Exception:
        return default


def get_mem():
    """Возвращает сводку RAM/ZRAM в текстовом формате и числовые метрики в MiB и процентах."""
    try:
        mt, mf, ma, bc, mu, stot, sused, sfree, mp = _read_mem_metrics()
        return _format_mem_table(mt, mf, ma, bc, mu, stot, sused, sfree), str(mu), str(mt), mp
    except Exception:
        return "--", "0", "0", 0.0


def get_conntrack():
    """Читает текущее количество записей nf_conntrack."""
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
            return f.read().strip()
    except Exception:
        return "0"


_WG_SIZE_UNITS = {
    "b": 1.0,
    "kib": 1024.0,
    "mib": 1024.0 ** 2,
    "gib": 1024.0 ** 3,
    "tib": 1024.0 ** 4,
    "pib": 1024.0 ** 5,
    "kb": 1000.0,
    "mb": 1000.0 ** 2,
    "gb": 1000.0 ** 3,
    "tb": 1000.0 ** 4,
}
_WG_AGE_RE = re.compile(r"(\d+)\s*(day|hour|minute|second)s?", re.I)
_WG_AGE_UNITS = {"day": 86400, "hour": 3600, "minute": 60, "second": 1}
_WG_SIZE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)$")


def _parse_wg_bytes(val):
    m = _WG_SIZE_RE.match((val or "").strip())
    if not m:
        return None
    mult = _WG_SIZE_UNITS.get(m.group(2).lower())
    if mult is None:
        return None
    try:
        return float(m.group(1)) * mult
    except ValueError:
        return None


def _fmt_wg_bytes(total):
    if total <= 0:
        return "0 B"
    val = float(total)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if val < 1024.0 or unit == "PiB":
            if unit == "B":
                return f"{int(round(val))} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{int(round(total))} B"


def _parse_wg_handshake_age(val):
    low = (val or "").strip().lower()
    if not low or low in ("(none)", "none"):
        return None
    if low == "now":
        return 0
    total = 0
    matched = False
    for num_s, unit_s in _WG_AGE_RE.findall(low):
        total += int(num_s) * _WG_AGE_UNITS[unit_s.lower()]
        matched = True
    return total if matched else None


def parse_wg_summary(wg_out):
    """Извлекает из `wg show` статус активности, самый свежий handshake и суммарный трафик (без ключей и IP)."""
    summary = {"active": False, "handshake": "нет", "rx_total": "0 B", "tx_total": "0 B"}
    if not wg_out:
        return summary
    lines = wg_out.splitlines()
    if not any(line.strip().lower().startswith("interface:") for line in lines):
        return summary
    summary["active"] = True
    best_hs_age = None
    best_hs_raw = ""
    fallback_hs_raw = ""
    transfers = []
    for raw in lines:
        line = raw.strip()
        low = line.lower()
        if low.startswith("latest handshake:"):
            val = line.split(":", 1)[1].strip()
            if val and val.lower() not in ("(none)", "none"):
                age = _parse_wg_handshake_age(val)
                if age is not None:
                    if best_hs_age is None or age < best_hs_age:
                        best_hs_age = age
                        best_hs_raw = val
                elif not fallback_hs_raw:
                    fallback_hs_raw = val
        elif low.startswith("transfer:"):
            m = re.match(r"transfer:\s*(.+?)\s+received,\s*(.+?)\s+sent\s*$", line, re.I)
            if m:
                transfers.append((m.group(1).strip(), m.group(2).strip()))
    if best_hs_raw:
        summary["handshake"] = best_hs_raw
    elif fallback_hs_raw:
        summary["handshake"] = fallback_hs_raw
    if len(transfers) == 1:
        summary["rx_total"], summary["tx_total"] = transfers[0]
    elif len(transfers) > 1:
        rx_sum = 0.0
        tx_sum = 0.0
        for rx_s, tx_s in transfers:
            rb = _parse_wg_bytes(rx_s)
            tb = _parse_wg_bytes(tx_s)
            if rb is not None:
                rx_sum += rb
            if tb is not None:
                tx_sum += tb
        summary["rx_total"] = _fmt_wg_bytes(rx_sum)
        summary["tx_total"] = _fmt_wg_bytes(tx_sum)
    return summary


def _read_ag_pause_until(path=None):
    """Читает unix timestamp окончания паузы AdGuard из /run/ag-pause.ts (0 если паузы нет или истекла)."""
    target = AG_PAUSE_FILE if path is None else path
    try:
        with open(target, encoding="utf-8") as f:
            raw = f.read(64).strip()
        if not raw:
            return 0
        until = int(float(raw))
    except Exception:
        return 0
    if until <= int(time.time()):
        return 0
    return until


def _probe_dns_udp(host="127.0.0.1", port=53, timeout=2.0):
    t0 = time.monotonic()
    sock = None
    try:
        txid = os.urandom(2)
        query = (
            txid
            + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + b"\x07example\x03com\x00"
            + b"\x00\x01\x00\x01"
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query, (host, int(port)))
        resp, _ = sock.recvfrom(512)
        ms = round((time.monotonic() - t0) * 1000.0, 1)
        if len(resp) >= 12 and resp[:2] == txid and (resp[2] & 0x80):
            rcode = resp[3] & 0x0F
            if rcode in (0, 3):
                return True, ms, "OK" if rcode == 0 else "NXDOMAIN"
            return False, ms, f"RCODE {rcode}"
        return False, ms, "некорректный ответ"
    except TimeoutError:
        return False, None, "таймаут"
    except Exception:
        return False, None, "недоступен"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _probe_http_connect_rtt_ms(target_host="api.telegram.org", target_port=443, proxy_host="127.0.0.1", proxy_port=10809, timeout=2.5, ssl_context=None):
    """Замеряет сквозной RTT через локальный HTTP CONNECT прокси Xray по завершённому TLS handshake."""
    t0 = time.monotonic()
    sock = None
    tls_sock = None
    try:
        deadline = t0 + max(0.2, float(timeout))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            sock.connect((proxy_host, int(proxy_port)))
        except ConnectionRefusedError:
            return False, None, "порт закрыт"
        req = f"CONNECT {target_host}:{int(target_port)} HTTP/1.1\r\nHost: {target_host}:{int(target_port)}\r\n\r\n"
        sock.sendall(req.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf and len(buf) < 4096:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, None, "таймаут"
            sock.settimeout(max(0.05, rem))
            chunk = sock.recv(256)
            if not chunk:
                return False, None, "соединение закрыто"
            buf.extend(chunk)
        if b"\r\n\r\n" not in buf:
            return False, None, "ошибка прокси"
        line = buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace").strip()
        parts = line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            return False, None, line[:40] or "ошибка прокси"
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, None, "таймаут"
        # Xray tg-http-in отвечает 200 Connection established локально (~1-2 мс) до удалённого dial —
        # честный RTT считаем по TLS handshake до удалённого сервера.
        ctx = _get_probe_ssl_ctx() if ssl_context is None else ssl_context
        t_probe = time.monotonic()
        sock.settimeout(max(0.05, rem))
        tls_sock = ctx.wrap_socket(sock, server_hostname=str(target_host))
        sock = None
        ms = round((time.monotonic() - t_probe) * 1000.0, 1)
        return True, ms, "TLS OK"
    except TimeoutError:
        return False, None, "таймаут"
    except ssl.SSLError:
        return False, None, "ошибка TLS"
    except Exception:
        return False, None, "ошибка соединения"
    finally:
        for s_close in (tls_sock, sock):
            if s_close is not None:
                try:
                    s_close.close()
                except Exception:
                    pass


def _probe_socks_slot(proxy_port, timeout=2.5):
    try:
        rtt = _socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=proxy_port, timeout=timeout, raise_on_refused=True)
    except ConnectionRefusedError:
        return False, None, "порт закрыт"
    if rtt is not None:
        return True, rtt, "HTTP OK"
    return False, None, "таймаут / сбой"


def _fmt_wg_handshake_ru(raw):
    """Переводит возраст handshake из `wg show` на русский (аналог fmtWgHandshake в UI)."""
    s = str(raw or "").strip()
    low = s.lower()
    if not s or low in ("нет", "(none)", "none"):
        return "нет данных"
    if low == "now":
        return "только что"
    out = re.sub(r"\s+ago$", "", s, flags=re.I)
    for pat, repl in (
        (r"(\d+)\s+years?", r"\1г"),
        (r"(\d+)\s+months?", r"\1мес"),
        (r"(\d+)\s+weeks?", r"\1нед"),
        (r"(\d+)\s+days?", r"\1д"),
        (r"(\d+)\s+hours?", r"\1ч"),
        (r"(\d+)\s+minutes?", r"\1м"),
        (r"(\d+)\s+seconds?", r"\1с"),
    ):
        out = re.sub(pat, repl, out, flags=re.I)
    out = re.sub(r",\s*", " ", out).strip()
    return out if out.endswith("назад") else f"{out} назад"


def _probe_wg0_circuit():
    deadline = time.monotonic() + 2.5
    wg_out = bot_ext._run_out(["wg", "show", "wg0"], timeout=1)
    info = parse_wg_summary(wg_out)
    if not info.get("active"):
        return False, None, "интерфейс не активен"
    hs = info.get("handshake") or "нет"
    if hs == "нет":
        return False, None, "нет данных о ключе"
    age = _parse_wg_handshake_age(hs)
    hs_ru = _fmt_wg_handshake_ru(hs)
    rem = deadline - time.monotonic()
    rtt = _http_head_rtt_ms("1.1.1.1", 80, timeout=min(2.0, rem), iface="wg0") if rem > 0.05 else None
    if rtt is None:
        rem = deadline - time.monotonic()
        if rem > 0.05:
            rtt = _http_head_rtt_ms("1.0.0.1", 80, timeout=min(2.0, rem), iface="wg0")
    if rtt is not None:
        return True, rtt, f"обновление ключа {hs_ru}"
    if age is not None and age <= 180:
        return True, None, f"обновление ключа {hs_ru} (HTTP н/д)"
    return False, None, f"устаревший ключ ({hs_ru})"


def _humanize_probe_detail(cid, detail):
    """Переводит технические строки диагностики маршрутов в понятный русский текст."""
    s = str(detail or "").strip()
    if not s:
        return ""
    if cid == "route_world":
        if "wg0 + blackhole" in s:
            return "VPN + защита от утечек"
        if "REDIRECT :12345" in s or "REDIRECT" in s and "12345" in s:
            return "Всё через Xray"
        if s == "нет защиты от утечек (blackhole)":
            return "нет защиты от утечек"
    elif cid == "route_ipv6":
        if s.startswith("fwd=0 + REJECT"):
            return "IPv6 закрыт"
        if "VPN_FORWARD6" in s:
            return "утечка IPv6"
    elif cid == "route_ai":
        m_ai = re.match(r"^ai_ips=(\d+)\b", s)
        if m_ai:
            return f"ИИ-доменов: {m_ai.group(1)}"
        if "ai_ips пуст" in s:
            return "ИИ-доменов: 0 (ждёт DNS)"
        if "ipset ai_ips отсутствует" in s:
            return "список ИИ не создан"
        if "REDIRECT ai_ips" in s:
            return "правило ИИ не активно"
    return s


def run_smoke_probe(release_lock=None, lock_state=None):
    """Параллельная быстрая проверка 5 контуров и 4 инвариантов маршрутизации (без секретов, <= 3 с).

    Если передан release_lock, он удерживается до фактического завершения всех запущенных потоков
    (при превышении 3.0 с ожидание выносится в фоновый reaper-поток). Необязательный dict lock_state
    получает ключ "handed_off": True сразу при передаче владения/освобождении лока.
    """
    try:
        xall_active = bool(bot_ext.xray_all_get_mode())
    except Exception:
        xall_active = False
    fast_port = int(getattr(bot_ext, "FAST_SOCKS_PORT", 10810))
    specs = (
        ("dns", "DNS (AdGuard)", lambda: _probe_dns_udp("127.0.0.1", 53, timeout=2.0)),
        ("wg0", "WireGuard (wg0)", _probe_wg0_circuit),
        ("best", "ИИ-шлюз (best)", lambda: _probe_socks_slot(10808, timeout=2.5)),
        ("fast", "Слот fast", lambda: _probe_socks_slot(fast_port, timeout=2.5)),
        ("tg", "Telegram", lambda: _probe_http_connect_rtt_ms("api.telegram.org", 443, proxy_port=10809, timeout=2.5)),
    )
    out = {}
    out_lock = threading.Lock()
    route_box = {"items": []}
    threads = []

    def _run_one(cid, fn):
        try:
            ok, ms, detail = fn()
        except Exception:
            ok, ms, detail = False, None, "ошибка"
        with out_lock:
            out[cid] = (bool(ok), ms, str(detail or ""))

    def _run_routes():
        try:
            items = list(bot_ext.probe_routes(timeout=0.4))
        except Exception:
            items = []
        with out_lock:
            route_box["items"] = items

    for cid, _lbl, fn in specs:
        t = threading.Thread(target=_run_one, args=(cid, fn), daemon=True)
        t.start()
        threads.append(t)
    t_rt = threading.Thread(target=_run_routes, daemon=True)
    t_rt.start()
    threads.append(t_rt)

    deadline = time.monotonic() + 3.0
    for t in threads:
        rem = deadline - time.monotonic()
        if rem > 0:
            t.join(timeout=rem)

    alive = [t for t in threads if t.is_alive()]
    if release_lock is not None:
        if alive:
            def _reap():
                try:
                    for t_a in alive:
                        t_a.join()
                finally:
                    release_lock.release()
            if isinstance(lock_state, dict):
                lock_state["handed_off"] = True
            try:
                threading.Thread(target=_reap, name="probe-reaper", daemon=True).start()
            except Exception as e:
                _log_err_throttled("run_smoke_probe.reaper", e)
                release_lock.release()
        else:
            if isinstance(lock_state, dict):
                lock_state["handed_off"] = True
            release_lock.release()

    results = []
    for cid, lbl, _fn in specs:
        with out_lock:
            ok, ms, detail = out.get(cid, (False, None, "таймаут"))
        if cid == "wg0" and not ok and xall_active:
            results.append({
                "id": cid,
                "label": lbl,
                "ok": True,
                "status": "warn",
                "code": "WARN",
                "ms": ms,
                "detail": "выключен (идёт Xray)",
            })
        else:
            results.append({
                "id": cid,
                "label": lbl,
                "ok": bool(ok),
                "ms": ms,
                "detail": detail,
            })
    rt_timed_out = t_rt.is_alive()
    with out_lock:
        route_items = list(route_box["items"])
    appended_routes = 0
    if not rt_timed_out:
        for r in route_items:
            if isinstance(r, dict) and r.get("id"):
                rid = str(r["id"])
                row = {
                    "id": rid,
                    "label": str(r.get("label") or r.get("name") or rid),
                    "ok": bool(r.get("ok")),
                    "ms": r.get("ms"),
                    "detail": _humanize_probe_detail(rid, r.get("detail") or ""),
                }
                if r.get("status"):
                    row["status"] = str(r["status"])
                if r.get("code"):
                    row["code"] = str(r["code"])
                results.append(row)
                appended_routes += 1
    if rt_timed_out or appended_routes == 0:
        results.append({
            "id": "route_timeout",
            "label": "Инварианты маршрутов",
            "ok": False,
            "ms": None,
            "detail": "таймаут",
        })
    return {
        "ok": True,
        "ts": int(time.time()),
        "all_ok": all(r["ok"] for r in results),
        "results": results,
    }


def _collect_fast_meta():
    """Безопасно читает метаданные слота fast (без URL/IP/UUID)."""
    try:
        if not bot_ext.ai_fast_exists():
            return None
        meta = bot_ext.ai_fast_meta() or {}
        mbps_val = None
        raw_mbps = meta.get("mbps")
        if raw_mbps is not None and not isinstance(raw_mbps, bool):
            try:
                f_mbps = float(raw_mbps)
                if math.isfinite(f_mbps) and f_mbps > 0.0:
                    mbps_val = round(f_mbps, 2)
            except (TypeError, ValueError):
                mbps_val = None
        return {
            "exists": True,
            "remark": str(meta.get("remark") or "fast").strip(),
            "country": str(meta.get("country") or "").strip(),
            "limited": bool(meta.get("limited")),
            "no_yt_ads": bool(meta.get("no_yt_ads")),
            "ms": int(meta["ms"]) if meta.get("ms") else None,
            "mbps": mbps_val,
        }
    except Exception as e:
        _log_err_throttled("collect_fast_meta", e)
        return None


def _collect_ai_tg_status():
    """Читает статус ИИ, слота fast, Telegram и режима xray-all через read-only функции bot_ext."""
    try:
        ai_mode = bot_ext.ai_get_mode()
    except Exception as e:
        _log_err_throttled("ai_tg.ai_mode", e)
        ai_mode = "unknown"
    try:
        best_meta = bot_ext.ai_best_meta()
    except Exception as e:
        _log_err_throttled("ai_tg.best_meta", e)
        best_meta = {}
    ai_node = str(best_meta.get("remark") or "").strip() if isinstance(best_meta, dict) else ""
    ai_limited = bool(best_meta.get("limited")) if isinstance(best_meta, dict) else False

    try:
        tg_mode = bot_ext.tg_get_mode()
    except Exception as e:
        _log_err_throttled("ai_tg.tg_mode", e)
        tg_mode = "xray"
    try:
        tg_meta = bot_ext.ai_tg_meta()
    except Exception as e:
        _log_err_throttled("ai_tg.tg_meta", e)
        tg_meta = {}
    tg_nodes = []
    tg_limited = False
    if tg_mode == "xray" and isinstance(tg_meta, dict):
        for tg_tag in bot_ext.TG_NODE_TAGS:
            entry = tg_meta.get(tg_tag)
            if isinstance(entry, dict) and entry.get("remark"):
                tg_nodes.append(str(entry["remark"]).strip())
                if entry.get("limited"):
                    tg_limited = True
    try:
        xall = bool(bot_ext.xray_all_get_mode())
    except Exception as e:
        _log_err_throttled("ai_tg.xray_all", e)
        xall = False
    try:
        xall_auto = bool(bot_ext.xray_all_is_auto()) if xall else False
    except Exception as e:
        _log_err_throttled("ai_tg.xray_all_auto", e)
        xall_auto = False
    return {
        "ai": {"mode": ai_mode, "node": ai_node, "limited": ai_limited},
        "tg": {"mode": tg_mode, "nodes": tg_nodes, "limited": tg_limited},
        "fast": _collect_fast_meta(),
        "xray_all": xall,
        "xray_all_auto": xall_auto,
    }


def _collect_services_status():
    """Проверяет 6 ключевых служб одним вызовом systemctl is-active."""
    svc_out = bot_ext._run_out(["systemctl", "is-active", *(u for u, _ in _SERVICES)], timeout=5)
    lines = svc_out.splitlines() if svc_out else []
    services = {}
    for idx, (unit, _) in enumerate(_SERVICES):
        state = lines[idx].strip() if idx < len(lines) else ""
        services[unit] = (state == "active")
    return services, bool(svc_out)


def _collect_devices():
    """Собирает структурированный список устройств (name/ip/mac/online/bypass/is_gw) и legacy dl."""
    dv = bot_ext.load_devices()
    try:
        bypass_macs = set(bot_ext.get_bypass_macs() or ())
    except Exception as e:
        _log_err_throttled("collect_devices.bypass_macs", e)
        bypass_macs = set()
    try:
        lan_if, gw_ip = bot_ext._lan_default_route()
        gw_ip = str(gw_ip or "").strip()
    except Exception as e:
        _log_err_throttled("collect_devices.lan_route", e)
        lan_if, gw_ip = "eth0", ""
    try:
        leases = bot_ext._read_agh_leases(include_gateway=False) or {}
    except Exception as e:
        _log_err_throttled("collect_devices.leases", e)
        leases = {}
    devices = []
    dl = []
    seen_macs = set()
    for n in bot_ext.read_ip_neigh(
        include_gateway=True,
        states=("REACHABLE", "STALE", "DELAY"),
        lan_if=lan_if,
        gw_ip=gw_ip,
    ):
        mac = bot_ext.norm_mac(n.get("mac") or "")
        ip = str(n.get("ip") or "").strip()
        lease_host = (leases.get(mac) or {}).get("hostname", "") if mac else ""
        name = bot_ext.get_device_display_name(dv, mac=mac, ip=ip, hostname=lease_host, default="Устройство")
        online = (n.get("state") == "REACHABLE")
        icon = chr(0x1f7e2) if online else chr(0x26aa)
        dl.append(f"{icon} {name} ({ip})")
        if mac:
            seen_macs.add(mac)
        devices.append({
            "name": name,
            "ip": ip,
            "mac": mac,
            "online": online,
            "bypass": bool(mac and mac in bypass_macs),
            "is_gw": bool(gw_ip and ip == gw_ip),
        })
    # Устройства с активной DHCP-арендой, у которых ARP-запись временно отсутствует/протухла
    for mac, lease in leases.items():
        norm = bot_ext.norm_mac(mac)
        if not norm or norm in seen_macs:
            continue
        ip = str(lease.get("ip") or "").strip()
        hostname = str(lease.get("hostname") or "").strip()
        name = bot_ext.get_device_display_name(dv, mac=norm, ip=ip, hostname=hostname, default="Устройство")
        seen_macs.add(norm)
        if ip:
            dl.append(f"{chr(0x26aa)} {name} ({ip})")
        devices.append({
            "name": name,
            "ip": ip,
            "mac": norm,
            "online": False,
            "bypass": bool(norm in bypass_macs),
            "is_gw": bool(gw_ip and ip == gw_ip),
        })
    # Устройства из bypass-macs.txt, временно отсутствующие в neigh и leases, оставляем видимыми для снятия обхода
    for mac in sorted(bypass_macs):
        if mac in seen_macs:
            continue
        rec = dv.get(mac) if isinstance(dv, dict) else None
        ip = str(rec.get("ip") or rec.get("last_ip") or "").strip() if isinstance(rec, dict) else ""
        name = bot_ext.get_device_display_name(dv, mac=mac, ip=ip, default="Устройство")
        devices.append({
            "name": name,
            "ip": ip,
            "mac": mac,
            "online": False,
            "bypass": True,
            "is_gw": bool(gw_ip and ip == gw_ip),
        })
    dl.sort(key=lambda s: (s[0] != chr(0x1f7e2), s))
    devices.sort(key=lambda d: (not d["online"], not d["bypass"], d["name"].lower(), d["ip"]))
    return devices, dl


# Кэш для относительно медленных shell-команд (обновляется раз в 12 секунд)
_cache = {
    "ts": -999.0,
    "wg_info": {"active": False, "handshake": "нет", "rx_total": "0 B", "tx_total": "0 B"},
    "ai": {"mode": "unknown", "node": "", "limited": False},
    "tg": {"mode": "xray", "nodes": [], "limited": False},
    "fast": None,
    "xray_all": False,
    "xray_all_auto": False,
    "wg_profile": "",
    "wg_profiles": [],
    "p2p_block": False,
    "services": {u: False for u, _ in _SERVICES},
    "ru": "0",
    "ru_health": None,
    "disk": None,
    "pw": "ОК",
    "ag": "Активен",
    "dl": [],
    "devices": [],
}


def _clone_cache_snap(src):
    return {
        **src,
        "wg_info": dict(src["wg_info"]),
        "ai": dict(src["ai"]),
        "tg": {**src["tg"], "nodes": list(src["tg"]["nodes"])},
        "fast": dict(src["fast"]) if isinstance(src["fast"], dict) else None,
        "wg_profiles": list(src.get("wg_profiles") or []),
        "services": dict(src["services"]),
        "ru_health": dict(src["ru_health"]) if isinstance(src.get("ru_health"), dict) else None,
        "disk": dict(src["disk"]) if isinstance(src.get("disk"), dict) else None,
        "dl": list(src["dl"]),
        "devices": [dict(d) for d in src.get("devices", [])],
    }


_cache_gen = 0


def _invalidate_cache():
    """Сбрасывает метку времени кэша и увеличивает поколение, чтобы старый refresh не перезаписал свежую мутацию."""
    global _cache_gen
    with _cache_lock:
        _cache_gen += 1
        _cache["ts"] = -999.0


def refresh_cache():
    """Обновляет кэш тяжёлых системных команд (wg, ipset, systemctl, arp) с TTL 12 с."""
    now = time.monotonic()
    with _cache_lock:
        if now - _cache["ts"] < 12.0:
            return _clone_cache_snap(_cache)

    with _cache_refresh_lock:
        now = time.monotonic()
        with _cache_lock:
            if now - _cache["ts"] < 12.0:
                return _clone_cache_snap(_cache)
            start_gen = _cache_gen
            snap = _clone_cache_snap(_cache)

        wg_val = bot_ext._run_out(["wg", "show", "wg0"], timeout=5)
        snap["wg_info"] = parse_wg_summary(wg_val)
        try:
            wp = bot_ext.wg_list_profiles()
            snap["wg_profile"] = str(wp.get("active") or "")
            snap["wg_profiles"] = list(wp.get("profiles") or [])
        except Exception as e:
            _log_err_throttled("refresh_cache.wg_profiles", e)
        try:
            snap["p2p_block"] = bool(bot_ext.p2p_block_enabled())
        except Exception as e:
            _log_err_throttled("refresh_cache.p2p_block", e)

        ai_tg = _collect_ai_tg_status()
        snap["ai"] = ai_tg["ai"]
        snap["tg"] = ai_tg["tg"]
        snap["fast"] = ai_tg["fast"]
        snap["xray_all"] = bool(ai_tg.get("xray_all"))
        snap["xray_all_auto"] = bool(ai_tg.get("xray_all_auto"))

        for _set_name in ("ru_zone", "ru_ips"):
            ipset_out = bot_ext._run_out(["ipset", "-t", "list", _set_name], timeout=5)
            _val = ""
            for line in ipset_out.splitlines():
                if line.startswith("Number of entries:"):
                    _val = line.split(":", 1)[1].strip()
                    break
            if _val and _val != "0":
                snap["ru"] = _val
                break
            if _val == "0" and _set_name == "ru_ips":
                snap["ru"] = "0"
        snap["ru_health"] = _collect_ru_health()
        snap["disk"] = _collect_disk_info("/")

        if shutil.which("vcgencmd"):
            try:
                thr = sp.run(["vcgencmd", "get_throttled"], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=3).stdout
                m_thr = re.search(r"0x([0-9a-fA-F]+)", thr)
                if m_thr:
                    snap["pw"] = "ОК" if int(m_thr.group(1), 16) == 0 else "ПРОСАДКА"
                else:
                    snap["pw"] = "Н/Д"
            except Exception:
                snap["pw"] = "Н/Д"
        else:
            snap["pw"] = "Н/Д"

        services, has_svc_out = _collect_services_status()
        if has_svc_out:
            snap["services"] = services

        nat_out = bot_ext._run_out(["iptables", "-w", "5", "-t", "nat", "-S", "PREROUTING"], timeout=7)
        ag_active = services.get("AdGuardHome", False) if has_svc_out else None
        if ag_active is False:
            snap["ag"] = "Остановлен"
        elif not nat_out:
            snap["ag"] = "Неизвестно"
        elif _nat_has_ag_pause_rule(nat_out):
            snap["ag"] = "Пауза"
        elif ag_active is True:
            snap["ag"] = "Активен"
        else:
            snap["ag"] = "Неизвестно"

        try:
            devices, dl = _collect_devices()
            snap["devices"] = devices
            snap["dl"] = dl
        except Exception as e:
            _log_err_throttled("refresh_cache.devices", e)

        with _cache_lock:
            if start_gen == _cache_gen:
                _cache.update(snap)
                _cache["ts"] = time.monotonic()
            return _clone_cache_snap(_cache)


def _trigger_cache_refresh_bg():
    """Запускает фоновое обновление кэша (если оно ещё не выполняется), не блокируя HTTP-потоки."""
    global _cache_bg_running
    with _cache_bg_lock:
        if _cache_bg_running:
            return False
        _cache_bg_running = True

    def _worker():
        global _cache_bg_running
        try:
            refresh_cache()
        except Exception as e:
            sys.stderr.write(f"[dash] Ошибка фонового обновления кэша: {e}\n")
        finally:
            with _cache_bg_lock:
                _cache_bg_running = False

    try:
        threading.Thread(target=_worker, name="dash-cache", daemon=True).start()
    except Exception:
        with _cache_bg_lock:
            _cache_bg_running = False
        raise
    return True


def _collect_ru_health():
    """Собирает компактный JSON-совместимый статус свежести ru.zone."""
    try:
        h = bot_ext.ru_zone_health()
        if not isinstance(h, dict):
            return None
        return {
            "ok": bool(h.get("ok")),
            "status": str(h.get("status") or ""),
            "age_days": h.get("age_days"),
            "age_txt": _strip_ui_emoji(bot_ext.format_ru_zone_age(h)),
            "count": int(h.get("count") or 0),
        }
    except Exception:
        return None


def _collect_disk_info(path="/"):
    """Возвращает статистику диска для path (total_gb, used_gb, free_gb, free_pct, used_pct)."""
    try:
        du = shutil.disk_usage(path)
        total = int(du.total)
        used = int(du.used)
        free = int(du.free)
        if total <= 0:
            return None
        gb = 1024 ** 3
        free_pct = round(free * 100.0 / total, 1)
        used_pct = round(used * 100.0 / total, 1)
        return {
            "total_gb": round(total / gb, 1),
            "used_gb": round(used / gb, 1),
            "free_gb": round(free / gb, 1),
            "free_pct": free_pct,
            "used_pct": used_pct,
        }
    except Exception:
        return None


def dat():
    """Мгновенно собирает JSON-снимок телеметрии дашборда из RAM и при устаревании запускает фоновое обновление кэша."""
    now = time.monotonic()
    with _cache_lock:
        c = _clone_cache_snap(_cache)
        stale = (now - _cache["ts"] >= 12.0)
    if stale:
        _trigger_cache_refresh_bg()
    t = get_temp(default=None)
    up = get_uptime()
    try:
        mt_i, mf_i, ma_i, bc_i, mu_i, st_i, su_i, sf_i, mp = _read_mem_metrics()
        mem_str = _format_mem_table(mt_i, mf_i, ma_i, bc_i, mu_i, st_i, su_i, sf_i)
        mu, mt = str(mu_i), str(mt_i)
    except Exception:
        mem_str, mu, mt, mp = "--", "0", "0", 0.0
        ma_i, su_i, st_i = 0, 0, 0
    sp_pct = round(su_i / st_i * 100, 1) if st_i else 0.0
    cn = get_conntrack()
    with _st_lock:
        cur_st = dict(st)
    return {
        "t": t, "up": up, "mem": mem_str, "mu": mu, "mt": mt, "mp": mp,
        "ma": ma_i, "su": su_i, "st": st_i, "sp": sp_pct,
        "wg_info": c["wg_info"], "ai": c["ai"], "tg": c["tg"], "fast": c["fast"],
        "services": c["services"],
        "xray_all": bool(c.get("xray_all")),
        "xray_all_auto": bool(c.get("xray_all_auto")),
        "wg_profile": str(c.get("wg_profile") or ""),
        "wg_profiles": list(c.get("wg_profiles") or []),
        "p2p_block": bool(c.get("p2p_block")),
        "net_mode": "Xray-All" if c.get("xray_all") else "WG",
        "ru": c["ru"], "ru_health": c.get("ru_health"), "disk": c.get("disk"),
        "cn": cn, "pw": c["pw"], "ag": c["ag"],
        "ag_pause_until": _read_ag_pause_until(),
        "dl": c["dl"], "devices": c["devices"],
        **cur_st,
    }


def _validate_new_pin(pin):
    """Проверяет безопасность и длину нового PIN для EnvironmentFile systemd."""
    if not isinstance(pin, str):
        return False, "Новый PIN должен быть строкой."
    if not (4 <= len(pin) <= 32):
        return False, "Длина нового PIN должна быть от 4 до 32 символов."
    if pin.lower() in _INVALID_DASH_PINS:
        return False, "Этот шаблонный PIN запрещён — придумайте свой."
    for ch in pin:
        code = ord(ch)
        if code < 0x21 or code > 0x7E or ch in _PIN_FORBIDDEN_CHARS:
            return False, "Допустимы только латинские буквы, цифры и спецсимволы без пробелов, кавычек, $, ` и \\."
    return True, ""


# Извлекаем DASH_PIN через pop(), чтобы секрет не утекал в окружение дочерних процессов
DASH_PIN = os.environ.pop("DASH_PIN", "").strip()
if not DASH_PIN:
    try:
        DASH_PIN = bot_ext.load_env_file(DASH_ENV_FILE).get("DASH_PIN", "").strip()
    except Exception as e:
        sys.stderr.write(f"[init] Ошибка чтения {DASH_ENV_FILE}: {e}\n")
_pin_ok, _pin_err = _validate_new_pin(DASH_PIN)
if not _pin_ok:
    sys.stderr.write(f"[init] Критическая ошибка: не задан допустимый DASH_PIN ({_pin_err})\n")
    sys.exit(1)


def _get_dash_pin():
    """Потокобезопасно возвращает актуальный серверный PIN."""
    with _dash_pin_lock:
        return DASH_PIN


def _set_dash_pin(new_pin):
    """Потокобезопасно обновляет активный серверный PIN в памяти."""
    global DASH_PIN
    with _dash_pin_lock:
        DASH_PIN = new_pin


def _update_dash_env_pin(env_path, new_pin):
    """Атомарно обновляет DASH_PIN в EnvironmentFile, сохраняя остальные строки и права 0600."""
    lines = []
    if os.path.exists(env_path):
        with open(env_path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    new_lines = []
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = re.sub(r"^export\s+", "", stripped.split("=", 1)[0].strip())
            if key == "DASH_PIN":
                if not replaced:
                    new_lines.append(f"DASH_PIN={new_pin}")
                    replaced = True
                continue
        new_lines.append(line)
    if not replaced:
        new_lines.append(f"DASH_PIN={new_pin}")
    bot_ext._atomic_write(env_path, "\n".join(new_lines) + "\n", mode=0o600, root_own=True)

P = r"""<!DOCTYPE html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><title>__VPNPI_TITLE__</title><link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png"><meta name="theme-color" content="#05070e"><meta name="mobile-web-app-capable" content="yes"><script>(function(){try{var t=localStorage.getItem("dash_theme");if(t==="light"||t==="dark"){document.documentElement.setAttribute("data-theme",t)}else{document.documentElement.setAttribute("data-theme","dark")}}catch(_){document.documentElement.setAttribute("data-theme","dark")}})()</script><style>
:root,[data-theme="dark"]{
  --bg:#05070e;
  --orb-1:radial-gradient(circle,rgba(34,211,238,.18) 0%,rgba(14,165,233,.06) 40%,transparent 70%);
  --orb-2:radial-gradient(circle,rgba(129,140,248,.19) 0%,rgba(99,102,241,.07) 42%,transparent 70%);
  --orb-3:radial-gradient(circle,rgba(139,92,246,.14) 0%,rgba(59,130,246,.05) 45%,transparent 72%);
  --bg-hdr:linear-gradient(180deg,rgba(12,17,30,.72) 0%,rgba(8,11,20,.56) 100%);
  --glass-fill:linear-gradient(160deg,rgba(255,255,255,.065),rgba(255,255,255,.02));
  --glass-sub:linear-gradient(160deg,rgba(255,255,255,.045),rgba(255,255,255,.015));
  --glass-hover:linear-gradient(160deg,rgba(255,255,255,.085),rgba(255,255,255,.03));
  --glass-border:rgba(255,255,255,.09);
  --glass-border-soft:rgba(255,255,255,.065);
  --glass-border-strong:rgba(255,255,255,.15);
  --glass-spec:inset 0 1px 0 rgba(255,255,255,.16);
  --glass-spec-soft:inset 0 1px 0 rgba(255,255,255,.10);
  --glass-shadow:0 12px 36px rgba(0,0,0,.45);
  --glass-modal:linear-gradient(165deg,rgba(20,27,44,.86),rgba(10,14,24,.80));
  --dd-bg:#11192b;
  --dd-bd:rgba(148,163,184,.28);
  --card-sub:rgba(255,255,255,.032);
  --card-hover:rgba(255,255,255,.075);
  --text:#f1f5f9;
  --text-muted:#9fb0c6;
  --text-dim:#8092aa;
  --accent:#38bdf8;
  --accent-soft:rgba(56,189,248,.14);
  --ok:#34d399;
  --ok-bg:rgba(16,185,129,.13);
  --ok-bd:rgba(52,211,153,.34);
  --warn:#fbbf24;
  --warn-bg:rgba(245,158,11,.13);
  --warn-bd:rgba(251,191,36,.38);
  --err:#f87171;
  --err-bg:rgba(239,68,68,.13);
  --err-bd:rgba(248,113,113,.38);
  --purple:#c084fc;
  --orange:#fb923c;
  --green-line:#4ade80;
  --grid-line:rgba(255,255,255,.055);
  --axis-txt:#8d9fb8;
  --crosshair:rgba(255,255,255,.32);
  --dot-ring:#0a0e18;
  --modal-bg:rgba(3,5,12,.62);
  --track:rgba(255,255,255,.08);
  --ctrl-bg:linear-gradient(160deg,rgba(255,255,255,.07),rgba(255,255,255,.028));
  --ctrl-text:#e5edf6;
  --xall-on-bg:linear-gradient(160deg,rgba(220,38,38,.42),rgba(185,28,28,.28));
  --xall-on-bd:rgba(248,113,113,.48);
  --xall-on-glow:0 0 22px rgba(239,68,68,.22),inset 0 1px 0 rgba(255,200,200,.26);
  --focus-ring:0 0 0 2px rgba(56,189,248,.48);
  --grad-cpu:linear-gradient(90deg,#22d3ee,#3b82f6);
  --grad-swap:linear-gradient(90deg,#c084fc,#6366f1);
  --grad-ok:linear-gradient(90deg,#34d399,#22d3ee);
  --grad-warn:linear-gradient(90deg,#fbbf24,#f97316);
  --grad-err:linear-gradient(90deg,#fb7185,#ef4444);
  --area-op:0.22;
}
[data-theme="light"]{
  --bg:#e9eff8;
  --orb-1:radial-gradient(circle,rgba(56,189,248,.28) 0%,rgba(125,211,252,.10) 44%,transparent 72%);
  --orb-2:radial-gradient(circle,rgba(167,139,250,.24) 0%,rgba(196,181,253,.10) 44%,transparent 72%);
  --orb-3:radial-gradient(circle,rgba(52,211,153,.20) 0%,rgba(167,243,208,.08) 45%,transparent 72%);
  --bg-hdr:linear-gradient(180deg,rgba(255,255,255,.76) 0%,rgba(244,248,255,.62) 100%);
  --glass-fill:linear-gradient(160deg,rgba(255,255,255,.78),rgba(255,255,255,.52));
  --glass-sub:linear-gradient(160deg,rgba(255,255,255,.58),rgba(255,255,255,.34));
  --glass-hover:linear-gradient(160deg,rgba(255,255,255,.88),rgba(255,255,255,.64));
  --glass-border:rgba(255,255,255,.85);
  --glass-border-soft:rgba(15,23,42,.065);
  --glass-border-strong:rgba(15,23,42,.12);
  --glass-spec:inset 0 1px 0 rgba(255,255,255,.95);
  --glass-spec-soft:inset 0 1px 0 rgba(255,255,255,.85);
  --glass-shadow:0 10px 30px rgba(15,23,42,.07);
  --glass-modal:linear-gradient(165deg,rgba(255,255,255,.92),rgba(245,249,255,.84));
  --dd-bg:#ffffff;
  --dd-bd:rgba(15,23,42,.18);
  --card-sub:rgba(255,255,255,.46);
  --card-hover:rgba(255,255,255,.75);
  --text:#0f172a;
  --text-muted:#475569;
  --text-dim:#475569;
  --accent:#0369a1;
  --accent-soft:rgba(3,105,161,.12);
  --ok:#047857;
  --ok-bg:rgba(4,120,87,.10);
  --ok-bd:rgba(4,120,87,.30);
  --warn:#92400e;
  --warn-bg:rgba(217,119,6,.10);
  --warn-bd:rgba(146,64,14,.32);
  --err:#b91c1c;
  --err-bg:rgba(185,28,28,.09);
  --err-bd:rgba(185,28,28,.30);
  --purple:#7c3aed;
  --orange:#c2410c;
  --green-line:#059669;
  --grid-line:rgba(15,23,42,.06);
  --axis-txt:#475569;
  --crosshair:rgba(15,23,42,.28);
  --dot-ring:#ffffff;
  --modal-bg:rgba(15,23,42,.28);
  --track:rgba(15,23,42,.08);
  --ctrl-bg:linear-gradient(160deg,rgba(255,255,255,.72),rgba(255,255,255,.45));
  --ctrl-text:#0f172a;
  --xall-on-bg:linear-gradient(160deg,rgba(239,68,68,.20),rgba(220,38,38,.12));
  --xall-on-bd:rgba(220,38,38,.42);
  --xall-on-glow:0 0 18px rgba(220,38,38,.16),inset 0 1px 0 rgba(255,255,255,.8);
  --focus-ring:0 0 0 2px rgba(2,132,199,.42);
  --grad-cpu:linear-gradient(90deg,#0284c7,#2563eb);
  --grad-swap:linear-gradient(90deg,#9333ea,#4f46e5);
  --grad-ok:linear-gradient(90deg,#059669,#0284c7);
  --grad-warn:linear-gradient(90deg,#d97706,#ea580c);
  --grad-err:linear-gradient(90deg,#e11d48,#dc2626);
  --area-op:0.18;
}
*{box-sizing:border-box}
html{margin:0;padding:0;overflow-x:hidden;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;font-size:14px;-webkit-font-smoothing:antialiased}
body{margin:0;padding:0;overflow-x:hidden;min-height:100vh;position:relative;background:transparent;color:var(--text)}
body::before,body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:-1}
body::before{background:var(--orb-1),var(--orb-2);background-repeat:no-repeat;background-position:-18% -22%,118% -14%;background-size:720px 720px,680px 680px}
body::after{background:var(--orb-3);background-repeat:no-repeat;background-position:52% 118%;background-size:820px 640px}
.num{font-variant-numeric:tabular-nums}
.ico{width:16px;height:16px;display:inline-block;flex-shrink:0;vertical-align:middle}
.ico-sm{width:14px;height:14px}
@keyframes spin{to{transform:rotate(360deg)}}
.spin{animation:spin .8s linear infinite}

button:focus{outline:none}
button:focus-visible,input:focus-visible{outline:none;box-shadow:var(--focus-ring)}

.topbar{position:sticky;top:0;z-index:40;padding-top:env(safe-area-inset-top);background:var(--bg-hdr);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border-bottom:1px solid var(--glass-border);box-shadow:var(--glass-spec-soft),0 6px 24px rgba(0,0,0,.14)}
.topbar-in{max-width:1040px;margin:0 auto;padding:10px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{display:flex;align-items:center;gap:9px;min-width:0}
.brand-mark{width:30px;height:30px;border-radius:9px;background:var(--accent-soft);border:1px solid var(--glass-border-strong);box-shadow:var(--glass-spec-soft);color:var(--accent);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.brand-name{font-size:16px;font-weight:700;letter-spacing:-.025em;color:var(--text);white-space:nowrap}
.mode-pill{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;letter-spacing:.03em;padding:4px 11px;border-radius:999px;border:1px solid var(--ok-bd);background:var(--ok-bg);box-shadow:var(--glass-spec-soft);color:var(--ok);white-space:nowrap;cursor:pointer;font-family:inherit;transition:filter .15s,box-shadow .15s}
.mode-pill:hover{filter:brightness(1.08)}
.mode-pill.xall{border-color:var(--warn-bd);background:var(--warn-bg);color:var(--warn)}
.mode-pill.demo{border-color:var(--glass-border-strong);background:var(--card-sub);color:var(--text-muted)}
.mode-pill:disabled{opacity:.6;cursor:not-allowed}
.mode-pill.demo-live:disabled{opacity:1;cursor:default}
.mp-short{display:none}

.hdr-right{display:flex;align-items:center;gap:6px;flex-shrink:0}
.hdr-stat{display:inline-flex;align-items:center;gap:6px;font-size:11px;color:var(--text-muted);padding:5px 9px;border-radius:9px;border:1px solid var(--glass-border-soft);background:var(--card-sub);box-shadow:var(--glass-spec-soft);white-space:nowrap}
.hdr-btn{display:inline-flex;align-items:center;justify-content:center;gap:5px;min-width:32px;height:32px;padding:0 9px;border-radius:9px;border:1px solid var(--glass-border);background:var(--ctrl-bg);box-shadow:var(--glass-spec-soft);color:var(--text-muted);cursor:pointer;font-size:12px;font-weight:600;font-family:inherit;transition:background .15s,color .15s,border-color .15s}
.hdr-btn:hover{background:var(--glass-hover);color:var(--text);border-color:var(--glass-border-strong)}
.hdr-btn.authed{color:var(--ok);border-color:var(--ok-bd);background:var(--ok-bg)}
.kbd{font-size:10px;padding:1px 5px;border-radius:5px;border:1px solid var(--glass-border-strong);background:var(--card-sub);color:var(--text-dim);font-family:ui-monospace,SFMono-Regular,Consolas,monospace}

.wrap{max-width:1040px;margin:0 auto;padding:14px 14px 40px}
.offline-bar{display:none;align-items:center;gap:8px;margin-bottom:12px;padding:10px 13px;border-radius:12px;border:1px solid var(--err-bd);background:var(--err-bg);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);color:var(--err);font-size:12px;font-weight:600;box-shadow:var(--glass-spec-soft)}
.offline-bar.show{display:flex}

.tabs{display:flex;gap:4px;padding:4px;border-radius:999px;background:var(--glass-fill);backdrop-filter:blur(18px) saturate(150%);-webkit-backdrop-filter:blur(18px) saturate(150%);border:1px solid var(--glass-border);box-shadow:var(--glass-spec),var(--glass-shadow);margin-bottom:14px;overflow-x:auto;-webkit-overflow-scrolling:touch}
.tab{flex:1;min-width:fit-content;display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:8px 14px;border-radius:999px;border:1px solid transparent;background:transparent;color:var(--text-muted);font-size:13px;font-weight:600;cursor:pointer;font-family:inherit;white-space:nowrap;transition:background .18s,color .18s,border-color .18s,box-shadow .18s}
.tab:hover{color:var(--text);background:var(--card-sub)}
.tab[aria-selected="true"]{background:var(--accent-soft);color:var(--accent);border-color:var(--glass-border-strong);box-shadow:var(--glass-spec),0 2px 14px rgba(56,189,248,.16)}
[data-theme="light"] .tab[aria-selected="true"]{background:rgba(255,255,255,.86);color:var(--accent);border-color:rgba(255,255,255,.95);box-shadow:inset 0 1px 0 #fff,0 4px 12px rgba(2,132,199,.12)}

.pane{display:none}
.pane.active{display:block}

.card{background:var(--glass-fill);backdrop-filter:blur(18px) saturate(145%);-webkit-backdrop-filter:blur(18px) saturate(145%);border:1px solid var(--glass-border);border-radius:16px;padding:15px;margin-bottom:13px;box-shadow:var(--glass-spec),var(--glass-shadow)}
[data-theme="light"] .card{backdrop-filter:blur(18px) saturate(160%);-webkit-backdrop-filter:blur(18px) saturate(160%)}
.card-hd{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:11px}
.card-title{margin:0;font-size:14px;font-weight:600;letter-spacing:-.01em;color:var(--text);display:flex;align-items:center;gap:7px}
.card-title .ico{color:var(--accent)}

.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:11px;margin-bottom:13px}
.kpi-card{background:var(--glass-fill);backdrop-filter:blur(18px) saturate(145%);-webkit-backdrop-filter:blur(18px) saturate(145%);border:1px solid var(--glass-border);border-radius:14px;padding:13px 14px;min-width:0;box-shadow:var(--glass-spec),var(--glass-shadow);transition:border-color .18s}
.kpi-card:hover{border-color:var(--glass-border-strong)}
[data-theme="light"] .kpi-card{backdrop-filter:blur(18px) saturate(160%);-webkit-backdrop-filter:blur(18px) saturate(160%)}
.kpi-lbl{font-size:10.5px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:.07em;margin-bottom:7px;display:flex;align-items:center;justify-content:space-between;gap:4px}
.kpi-val{font-size:21px;font-weight:600;letter-spacing:-.02em;color:var(--text);line-height:1.25;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.kpi-sub{font-size:11px;color:var(--text-dim);margin-top:6px;line-height:1.35;font-variant-numeric:tabular-nums}
.bar{background:var(--track);border:1px solid var(--glass-border-soft);border-radius:999px;height:6px;overflow:hidden;margin-top:10px}
.fill{background:var(--grad-cpu);height:100%;border-radius:999px;transition:width .35s ease;box-shadow:0 0 10px rgba(56,189,248,.35)}
.fill.swap{background:var(--grad-swap);box-shadow:0 0 10px rgba(168,85,247,.32)}
.fill.ok{background:var(--grad-ok);box-shadow:0 0 10px rgba(52,211,153,.32)}
.fill.warn{background:var(--grad-warn);box-shadow:0 0 10px rgba(251,191,36,.32)}
.fill.err{background:var(--grad-err);box-shadow:0 0 10px rgba(248,113,113,.35)}

.seg{display:inline-flex;background:var(--card-sub);border:1px solid var(--glass-border-soft);border-radius:999px;padding:2px;gap:2px}
.seg button{border:1px solid transparent;background:transparent;color:var(--text-muted);font-size:11px;font-weight:600;padding:4px 10px;border-radius:999px;cursor:pointer;font-family:inherit;white-space:nowrap;transition:background .15s,color .15s,box-shadow .15s}
.seg button:hover{color:var(--text)}
.seg button.active{background:var(--glass-hover);color:var(--accent);border-color:var(--glass-border);box-shadow:var(--glass-spec-soft)}
[data-theme="light"] .seg button.active{background:rgba(255,255,255,.88);box-shadow:inset 0 1px 0 #fff,0 2px 6px rgba(15,23,42,.08)}

.chart-meta{font-size:12px;color:var(--text-muted);margin-bottom:7px;font-variant-numeric:tabular-nums}
.chart-wrap{background:var(--glass-sub);border:1px solid var(--glass-border-soft);border-radius:12px;padding:9px 7px 7px;box-shadow:var(--glass-spec-soft)}
.chart-wrap svg{width:100%;height:auto;display:block;touch-action:pan-y;cursor:crosshair}
.chart-leg{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:6px 12px;font-size:11px;color:var(--text-muted);margin-top:8px;padding:0 4px}
.leg-row{display:flex;flex-wrap:wrap;gap:6px}
.leg-btn{display:inline-flex;align-items:center;gap:5px;border:1px solid var(--glass-border-soft);background:var(--card-sub);color:var(--text-muted);border-radius:999px;padding:3px 9px;font-size:11px;font-weight:600;cursor:pointer;font-family:inherit;transition:opacity .15s,border-color .15s,background .15s}
.leg-btn:hover{border-color:var(--glass-border-strong);color:var(--text);background:var(--card-hover)}
.leg-btn.off{opacity:.36;text-decoration:line-through}
.leg-sw{width:10px;height:3px;border-radius:2px;display:inline-block}
.leg-sw.dash{background:transparent;border-top:2px dashed currentColor;height:0}
.chart-tip{font-size:11px;color:var(--accent);font-variant-numeric:tabular-nums;min-height:16px}

.live-strip{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:13px}
.live-box{background:var(--glass-fill);backdrop-filter:blur(18px) saturate(145%);-webkit-backdrop-filter:blur(18px) saturate(145%);border:1px solid var(--glass-border);border-radius:12px;padding:11px 13px;font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);box-shadow:var(--glass-spec),var(--glass-shadow)}
.live-box strong{display:block;font-size:15px;font-weight:600;text-transform:none;letter-spacing:-.01em;color:var(--text);margin-top:4px;font-variant-numeric:tabular-nums}

.gw-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.box{background:var(--glass-sub);border:1px solid var(--glass-border-soft);padding:12px 13px;border-radius:12px;min-width:0;overflow-wrap:anywhere;transition:border-color .18s,box-shadow .18s,background .18s}
.box:hover{border-color:var(--glass-border);box-shadow:var(--glass-spec-soft)}
.box-hd{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:5px;font-size:13px;font-weight:600;color:var(--text)}
.sub{font-size:12px;color:var(--text-muted);margin-top:3px;line-height:1.42;font-variant-numeric:tabular-nums}
.badge{display:inline-flex;align-items:center;gap:3px;background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn-bd);border-radius:6px;padding:1px 6px;font-size:10px;font-weight:600;margin-left:5px;vertical-align:middle;white-space:nowrap}
.badge.ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok-bd)}
.badge.err{background:var(--err-bg);color:var(--err);border-color:var(--err-bd)}
.badge.gw{background:var(--card-sub);color:var(--text-muted);border-color:var(--glass-border-strong);margin-left:0;font-size:10px;padding:2px 8px;border-radius:999px;flex-shrink:0}

.ov-bottom{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:13px;align-items:stretch}
.ov-bottom.single{grid-template-columns:1fr}
.ov-bottom .card,.sys-bottom .card{margin-bottom:0;display:flex;flex-direction:column}
.sys-bottom{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:13px;align-items:stretch}
.svcs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:auto;padding-top:13px}
.svc{background:var(--card-sub);border:1px solid var(--glass-border-soft);border-radius:999px;padding:4px 10px;font-size:11px;font-weight:600;display:inline-flex;align-items:center;justify-content:center;gap:6px;color:var(--text-muted);box-shadow:var(--glass-spec-soft)}
.svc-btn{cursor:pointer;font-family:inherit;transition:background .15s,border-color .15s,color .15s}
.svc-btn:hover{background:var(--card-hover);border-color:var(--glass-border-strong);color:var(--text)}
.demo-banner{display:none;align-items:center;gap:8px;margin-bottom:12px;padding:8px 12px;border-radius:11px;border:1px solid var(--glass-border-strong);background:var(--glass-sub);color:var(--text-muted);font-size:12px;font-weight:500;box-shadow:var(--glass-spec-soft)}
.demo-banner.show{display:flex}
.card-note{margin-top:11px;padding-top:9px;border-top:1px solid var(--glass-border-soft);font-size:11.5px;color:var(--text-dim);line-height:1.4}
body[data-http-demo="1"] #demobadge{display:inline-flex!important}
body[data-http-demo="1"] #demobanner{display:flex}
body[data-http-demo="1"] #demoinfocard{display:block}
body[data-http-demo="1"] #authbtn,
body[data-http-demo="1"] #openpinbtn,
body[data-http-demo="1"] #logoutbtn,
body[data-http-demo="1"] #xallbtn,
body[data-http-demo="1"] #p2pbtn,
body[data-http-demo="1"] #dnsbtn,
body[data-http-demo="1"] #rtbtn,
body[data-http-demo="1"] #nettopbtn,
body[data-http-demo="1"] #nettopcard,
body[data-http-demo="1"] #wgprofwrap,
body[data-http-demo="1"] #agresbtn,
body[data-http-demo="1"] .ag-pause-bar,
body[data-http-demo="1"] #updcard,
body[data-http-demo="1"] #svcmgrcard,
body[data-http-demo="1"] #sysbottom,
body[data-http-demo="1"] #updcheckbtn,
body[data-http-demo="1"] #rebootbtn,
body[data-http-demo="1"] #logunit,
body[data-http-demo="1"] #loglvl,
body[data-http-demo="1"] #logrefbtn,
body[data-http-demo="1"] #expbtn,
body[data-http-demo="1"] .bot-hint{display:none!important}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot.on{background:var(--ok);box-shadow:0 0 8px rgba(52,211,153,.55),0 0 0 2px var(--ok-bg)}
.dot.off{background:var(--err);box-shadow:0 0 8px rgba(248,113,113,.5),0 0 0 2px var(--err-bg)}
.dot.warn{background:var(--warn);box-shadow:0 0 8px rgba(251,191,36,.45),0 0 0 2px var(--warn-bg)}
.dot.stale{background:var(--text-dim)}

.ctl-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;margin-top:9px}
button.actbtn{display:inline-flex;align-items:center;justify-content:center;gap:7px;background:var(--ctrl-bg);color:var(--ctrl-text);border:1px solid var(--glass-border);box-shadow:var(--glass-spec-soft);min-height:40px;padding:8px 11px;border-radius:11px;font-size:12.5px;font-weight:600;cursor:pointer;line-height:1.2;width:100%;font-family:inherit;transition:background .18s,border-color .18s,box-shadow .18s,color .18s}
button.actbtn:hover{background:var(--glass-hover);border-color:var(--glass-border-strong);box-shadow:var(--glass-spec)}
button.actbtn:active{filter:brightness(1.06)}
button.actbtn:disabled{cursor:not-allowed;opacity:.5}
button.actbtn.wide{min-height:42px;font-size:13px}
button.actbtn.xall-off{background:var(--ctrl-bg);color:var(--ctrl-text);border-color:var(--glass-border)}
button.actbtn.xall-off:hover{border-color:var(--warn-bd);box-shadow:var(--glass-spec),0 0 18px rgba(251,191,36,.12)}
button.actbtn.xall-on{background:var(--xall-on-bg);color:#fff;border-color:var(--xall-on-bd);box-shadow:var(--xall-on-glow)}
[data-theme="light"] button.actbtn.xall-on{color:var(--err)}
button.actbtn.p2p-on{background:var(--ok-bg);color:var(--ok);border-color:var(--ok-bd);box-shadow:var(--glass-spec-soft),0 0 16px rgba(52,211,153,.14)}
button.actbtn.p2p-on:hover{filter:brightness(1.06);border-color:var(--ok-bd)}
button.actbtn.prim .ico{color:var(--accent)}
button.actbtn.prim:hover{border-color:rgba(56,189,248,.42);background:rgba(56,189,248,.10);box-shadow:var(--glass-spec-soft),0 0 16px rgba(56,189,248,.16)}
button.actbtn.ok-tint .ico{color:var(--ok)}
button.actbtn.ok-tint:hover{border-color:var(--ok-bd);background:var(--ok-bg);box-shadow:var(--glass-spec-soft),0 0 16px rgba(52,211,153,.15)}
button.actbtn.warn-tint .ico{color:var(--warn)}
button.actbtn.warn-tint:hover{border-color:var(--warn-bd);background:var(--warn-bg);box-shadow:var(--glass-spec-soft),0 0 16px rgba(251,191,36,.15)}
button.actbtn.info-tint .ico{color:var(--purple)}
button.actbtn.info-tint:hover{border-color:rgba(192,132,252,.42);background:rgba(192,132,252,.11);box-shadow:var(--glass-spec-soft),0 0 16px rgba(192,132,252,.15)}

.ag-pause-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-top:12px;padding:10px 12px;border-radius:12px;background:var(--glass-sub);border:1px solid var(--glass-border-soft);box-shadow:var(--glass-spec-soft)}
.ag-pause-info{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--text-muted);font-weight:600}
.ag-timer{color:var(--warn);font-variant-numeric:tabular-nums;font-weight:600}
.ag-btns{display:flex;flex-wrap:wrap;gap:6px}
.mini-btn{display:inline-flex;align-items:center;gap:4px;padding:5px 10px;min-height:30px;border-radius:9px;border:1px solid var(--glass-border);background:var(--ctrl-bg);box-shadow:var(--glass-spec-soft);color:var(--text-muted);font-size:11px;font-weight:600;cursor:pointer;font-family:inherit;transition:background .15s,color .15s,border-color .15s}
.mini-btn:hover{background:var(--glass-hover);color:var(--text);border-color:var(--glass-border-strong)}
.mini-btn:disabled{opacity:.48;cursor:not-allowed}
.mini-btn.active{border-color:var(--warn-bd);background:var(--warn-bg);color:var(--warn)}
.mini-btn.resume{border-color:var(--ok-bd);background:var(--ok-bg);color:var(--ok)}

.probe-mini{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:5px;margin-top:auto;padding-top:11px}
.wgprof-row{display:flex;align-items:center;gap:6px;margin-top:7px;flex-wrap:wrap}
.wgprof-sel{height:26px;max-width:100%;padding:0 8px;border-radius:7px;border:1px solid var(--glass-border);background:var(--ctrl-bg);color:var(--ctrl-text);font-size:11px;font-weight:600;font-family:inherit;outline:none;cursor:pointer}
.wgprof-sel:focus-visible{box-shadow:var(--focus-ring)}
[data-theme="dark"] .wgprof-sel option{background:#0f172a;color:#f1f5f9}
[data-theme="light"] .wgprof-sel option{background:#ffffff;color:#0f172a}
.nettop-list{display:flex;flex-direction:column;gap:6px;margin-top:10px}
.nettop-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:6px 10px;padding:8px 11px;border-radius:10px;background:var(--glass-sub);border:1px solid var(--glass-border-soft);font-size:12px}
.nettop-stats{display:flex;flex-wrap:wrap;gap:6px;font-size:11px;color:var(--text-muted);font-variant-numeric:tabular-nums}
.nettop-p2p{color:var(--err);font-weight:700}
.pm-chip{display:flex;flex-direction:column;align-items:center;gap:2px;padding:6px 4px;border-radius:9px;border:1px solid var(--glass-border-soft);background:var(--card-sub);color:var(--text-muted);font-size:10px;font-weight:600;cursor:pointer;font-family:inherit;font-variant-numeric:tabular-nums;transition:border-color .15s,background .15s}
.pm-chip:hover{border-color:var(--glass-border-strong);background:var(--card-hover)}
.pm-top{display:inline-flex;align-items:center;gap:4px;color:var(--text)}
.pm-ms{font-size:10px;color:var(--text-dim);font-weight:600}
.pm-chip.ok .pm-ms{color:var(--ok)}
.pm-chip.warn .pm-ms{color:var(--warn)}
.pm-chip.err .pm-ms{color:var(--err)}

.probe-list{display:flex;flex-direction:column;gap:8px}
.probe-row{display:grid;grid-template-columns:minmax(140px,1.2fr) 74px minmax(100px,1.5fr) 110px;align-items:center;gap:10px;padding:10px 12px;border-radius:11px;background:var(--glass-sub);border:1px solid var(--glass-border-soft);transition:border-color .15s,box-shadow .15s}
.probe-row:hover{border-color:var(--glass-border);box-shadow:var(--glass-spec-soft)}
.probe-lbl{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:600;color:var(--text)}
.probe-ms{font-size:12.5px;font-weight:600;text-align:right;font-variant-numeric:tabular-nums}
.probe-detail{font-size:11px;color:var(--text-muted);overflow-wrap:anywhere}
.probe-bar{height:6px;border-radius:999px;background:var(--track);border:1px solid var(--glass-border-soft);overflow:hidden}
.probe-bar>div{height:100%;border-radius:999px}

.dev-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px}
.search-box{position:relative;flex:1;min-width:190px}
.search-box .ico{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--text-dim);pointer-events:none}
.search-inp{width:100%;height:36px;padding:0 12px 0 34px;border-radius:10px;border:1px solid var(--glass-border);background:var(--card-sub);color:var(--text);font-size:13px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
.search-inp:focus{border-color:var(--accent);box-shadow:var(--focus-ring)}

.dev-list{display:flex;flex-direction:column;gap:7px}
.dev-row{background:var(--glass-sub);border:1px solid var(--glass-border-soft);border-radius:12px;padding:10px 13px;display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:56px;transition:border-color .18s,box-shadow .18s,background .18s}
.dev-row:hover{border-color:var(--glass-border);box-shadow:var(--glass-spec-soft)}
.dev-main{display:flex;align-items:center;gap:10px;min-width:0;flex:1}
.dev-txt{min-width:0;flex:1}
.dev-name{font-size:13px;font-weight:600;color:var(--text);display:flex;align-items:center;gap:6px;flex-wrap:wrap;overflow-wrap:anywhere}
.dev-chips{display:flex;flex-wrap:wrap;gap:5px;margin-top:4px}
.copy-chip{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:7px;border:1px solid var(--glass-border-soft);background:var(--card-sub);color:var(--text-muted);font-size:11px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-variant-numeric:tabular-nums;cursor:pointer;transition:border-color .15s,color .15s,background .15s}
.copy-chip:hover{border-color:var(--accent);color:var(--accent);background:var(--accent-soft)}
.sw-wrap{display:flex;align-items:center;gap:8px;flex-shrink:0}
.sw-lbl{font-size:11px;color:var(--text-muted);white-space:nowrap}
.sw{position:relative;display:inline-flex;align-items:center;width:42px;height:24px;border-radius:999px;border:1px solid var(--glass-border-strong);background:var(--track);cursor:pointer;padding:2px;transition:background .2s,border-color .2s,box-shadow .2s;flex-shrink:0}
.sw::after{content:"";width:18px;height:18px;border-radius:50%;background:var(--text-muted);box-shadow:0 1px 3px rgba(0,0,0,.3);transition:transform .2s,background .2s}
.sw[aria-checked="true"]{background:linear-gradient(90deg,#f59e0b,#ea580c);border-color:var(--warn-bd);box-shadow:0 0 12px rgba(245,158,11,.28)}
.sw[aria-checked="true"]::after{transform:translateX(18px);background:#fff}
.sw:disabled{opacity:.42;cursor:not-allowed}

.mem-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.mem-item{background:var(--glass-sub);border:1px solid var(--glass-border-soft);border-radius:12px;padding:12px 13px;box-shadow:var(--glass-spec-soft)}
.mem-top{display:flex;justify-content:space-between;align-items:baseline;gap:8px;font-size:13px;color:var(--text)}
.mem-top span{font-size:12px;color:var(--text-muted);white-space:nowrap;font-variant-numeric:tabular-nums}
.mem-sub{font-size:11px;color:var(--text-dim);margin-top:7px;font-variant-numeric:tabular-nums}
.sys-kv{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;margin-top:11px}
.kv-box{background:var(--glass-sub);border:1px solid var(--glass-border-soft);border-radius:11px;padding:9px 11px;transition:border-color .15s,box-shadow .15s}
.kv-box:hover{border-color:var(--glass-border);box-shadow:var(--glass-spec-soft)}
.kv-k{font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:var(--text-dim)}
.kv-v{font-size:14px;font-weight:600;color:var(--text);margin-top:3px;font-variant-numeric:tabular-nums}

.log-box{background:var(--glass-sub);border:1px solid var(--glass-border-soft);border-radius:11px;max-height:280px;overflow-y:auto;padding:4px 0;font-size:12px;scrollbar-width:thin;scrollbar-color:var(--glass-border-strong) transparent}
.log-box::-webkit-scrollbar,.cmd-list::-webkit-scrollbar{width:7px;height:7px}
.log-box::-webkit-scrollbar-track,.cmd-list::-webkit-scrollbar-track{background:transparent}
.log-box::-webkit-scrollbar-thumb,.cmd-list::-webkit-scrollbar-thumb{background:var(--glass-border-strong);border-radius:999px;border:2px solid transparent;background-clip:padding-box}
.log-box::-webkit-scrollbar-thumb:hover,.cmd-list::-webkit-scrollbar-thumb:hover{background:var(--text-dim);background-clip:padding-box}
.log-row{display:flex;flex-wrap:wrap;gap:6px 8px;padding:6px 12px;border-bottom:1px solid var(--glass-border-soft);align-items:baseline}
.log-row:last-child{border-bottom:none}
.log-ts{font-size:11px;color:var(--text-dim);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;flex-shrink:0}
.log-unit{font-size:10px;font-weight:600;padding:1px 6px;border-radius:5px;flex-shrink:0;background:var(--card-sub);border:1px solid var(--glass-border-soft);color:var(--text-muted);font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.log-lv{font-size:10px;font-weight:600;padding:1px 6px;border-radius:5px;flex-shrink:0;text-transform:uppercase}
.log-lv.info{background:var(--accent-soft);color:var(--accent)}
.log-lv.warn{background:var(--warn-bg);color:var(--warn)}
.log-lv.err{background:var(--err-bg);color:var(--err)}
.log-txt{color:var(--text);overflow-wrap:anywhere;flex:1;min-width:160px}
.log-ctrls{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.card.dd-open,#sysbottom.dd-open{position:relative;z-index:35}
.log-dd{position:relative;display:inline-flex;align-items:center}
.log-dd.open{z-index:46}
.log-dd-btn{display:inline-flex;align-items:center;justify-content:space-between;gap:7px;height:30px;min-width:128px;max-width:200px;padding:0 9px 0 10px;border-radius:9px;border:1px solid var(--glass-border);background:var(--ctrl-bg);color:var(--ctrl-text);font-size:11.5px;font-weight:600;font-family:inherit;outline:none;cursor:pointer;box-shadow:var(--glass-spec-soft);transition:background .15s,border-color .15s,box-shadow .15s}
.log-dd-btn:hover{background:var(--glass-hover);border-color:var(--glass-border-strong)}
.log-dd-btn:focus-visible{box-shadow:var(--focus-ring)}
.log-dd-btn:disabled{opacity:.48;cursor:not-allowed}
.log-dd-lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.log-dd-chev{width:13px;height:13px;color:var(--text-muted);flex-shrink:0;transition:transform .16s ease}
.log-dd.open .log-dd-chev{transform:rotate(180deg);color:var(--accent)}
.log-dd-menu{position:absolute;top:calc(100% + 5px);left:0;min-width:196px;max-width:calc(100vw - 36px);max-height:min(340px,65vh);overflow-y:auto;padding:5px;border-radius:12px;border:1px solid var(--dd-bd);background:var(--dd-bg);box-shadow:var(--glass-spec),0 18px 42px rgba(0,0,0,.62);z-index:45;display:flex;flex-direction:column;gap:2px}
.log-dd-menu.align-right{left:auto;right:0}
[data-theme="light"] .log-dd-menu{box-shadow:inset 0 1px 0 #fff,0 16px 38px rgba(15,23,42,.20)}
.log-dd-menu[hidden]{display:none}
.log-dd-opt{display:flex;align-items:center;justify-content:space-between;width:100%;padding:8px 10px;border:1px solid transparent;border-radius:8px;background:transparent;color:var(--text);font-size:12.5px;font-weight:500;font-family:inherit;text-align:left;cursor:pointer;outline:none;transition:background .12s,color .12s,border-color .12s}
.log-dd-opt:hover,.log-dd-opt:focus-visible{background:var(--glass-hover);border-color:var(--glass-border-soft)}
[data-theme="light"] .log-dd-opt:hover,[data-theme="light"] .log-dd-opt:focus-visible{background:rgba(15,23,42,.06);border-color:rgba(15,23,42,.08)}
.log-dd-opt.active{background:var(--accent-soft);color:var(--accent);border-color:rgba(56,189,248,.32);font-weight:600}
[data-theme="light"] .log-dd-opt.active{border-color:rgba(3,105,161,.28)}
.log-dd-opt.active::after{content:"";width:6px;height:6px;border-radius:50%;background:var(--accent);flex-shrink:0;margin-left:8px}
.log-empty{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;color:var(--text-muted);font-size:12px}

.pin-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px}

.modal-bg{position:fixed;inset:0;background:var(--modal-bg);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);display:none;align-items:center;justify-content:center;padding:14px;z-index:60}
.modal-bg.open{display:flex}
#confirm-modal{z-index:75}
.modal{background:var(--glass-modal);backdrop-filter:blur(24px) saturate(165%);-webkit-backdrop-filter:blur(24px) saturate(165%);border:1px solid var(--glass-border-strong);border-radius:16px;padding:18px;width:100%;max-width:396px;box-shadow:var(--glass-spec),0 20px 56px rgba(0,0,0,.48)}
[data-theme="light"] .modal{box-shadow:inset 0 1px 0 #fff,0 18px 48px rgba(15,23,42,.16)}
.modal h3{margin:0 0 13px;font-size:15px;font-weight:600;color:var(--text);display:flex;align-items:center;gap:7px}
.mfld{display:flex;flex-direction:column;gap:5px;margin-bottom:11px}
.mfld label{font-size:11.5px;color:var(--text-muted);font-weight:600}
.mfld input{background:var(--card-sub);color:var(--text);border:1px solid var(--glass-border-strong);border-radius:10px;padding:10px 12px;font-size:14px;min-height:40px;width:100%;outline:none;font-family:inherit;transition:border-color .15s,box-shadow .15s}
.mfld input:focus{border-color:var(--accent);box-shadow:var(--focus-ring)}
.merr{font-size:12px;color:var(--err);min-height:16px;margin:2px 0 8px}
.mbtns{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.mbtn{border:1px solid rgba(56,189,248,.4);border-radius:10px;min-height:38px;font-size:13px;font-weight:600;cursor:pointer;color:var(--accent);background:var(--accent-soft);box-shadow:var(--glass-spec-soft);font-family:inherit;transition:filter .15s,background .15s}
.mbtn:hover{filter:brightness(1.1)}
.mbtn.sec{background:var(--ctrl-bg);color:var(--ctrl-text);border-color:var(--glass-border)}
.mbtn.warn{background:var(--warn-bg);color:var(--warn);border-color:var(--warn-bd)}
.mbtn.danger{background:var(--err-bg);color:var(--err);border-color:var(--err-bd)}
.mbtn:disabled{opacity:.48;cursor:not-allowed}
.confirm-modal{max-width:416px}
.confirm-text{margin:0 0 16px;font-size:13px;line-height:1.5;color:var(--text-muted)}

.svc-mgr-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
button.actbtn.danger-tint{background:var(--err-bg);color:var(--err);border-color:var(--err-bd)}
button.actbtn.danger-tint .ico{color:var(--err)}
button.actbtn.danger-tint:hover{filter:brightness(1.06);border-color:var(--err-bd);box-shadow:var(--glass-spec-soft),0 0 16px rgba(248,113,113,.16)}
.upd-list{display:flex;flex-direction:column;gap:8px}
.upd-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px 12px;padding:10px 12px;border-radius:11px;background:var(--glass-sub);border:1px solid var(--glass-border-soft)}
.upd-main{display:flex;flex-direction:column;gap:3px;min-width:0}
.upd-name{font-size:13px;font-weight:600;color:var(--text);display:flex;align-items:center;gap:6px;flex-wrap:wrap;overflow-wrap:anywhere}
.upd-ver{font-size:12px;color:var(--text-muted);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.upd-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.upd-link{font-size:11.5px;font-weight:600;color:var(--accent);text-decoration:none;padding:3px 9px;border-radius:8px;border:1px solid rgba(56,189,248,.35);background:var(--accent-soft);transition:filter .15s}
.upd-link:hover{filter:brightness(1.1)}
.upd-meta{font-size:11px;color:var(--text-dim);margin-top:8px}

.cmd-modal{max-width:486px;padding:0;overflow:hidden}
.cmd-inp-wrap{display:flex;align-items:center;gap:9px;padding:12px 15px;border-bottom:1px solid var(--glass-border)}
.cmd-inp{flex:1;background:transparent;border:none;color:var(--text);font-size:14px;font-family:inherit;outline:none}
.cmd-inp:focus-visible{box-shadow:none}
.cmd-list{max-height:320px;overflow-y:auto;padding:6px;scrollbar-width:thin;scrollbar-color:var(--glass-border-strong) transparent}
.cmd-item{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;padding:9px 11px;border:1px solid transparent;border-radius:9px;background:transparent;color:var(--text);font-size:13px;font-weight:500;cursor:pointer;font-family:inherit;text-align:left;transition:background .12s,border-color .12s}
.cmd-item:hover,.cmd-item.sel{background:var(--accent-soft);color:var(--accent);border-color:var(--glass-border-soft)}
.cmd-item-l{display:flex;align-items:center;gap:8px}
.cmd-grp{font-size:11px;color:var(--text-dim)}

.toasts{position:fixed;right:14px;bottom:14px;z-index:80;display:flex;flex-direction:column;gap:7px;max-width:320px;pointer-events:none}
.toast{pointer-events:auto;background:var(--glass-modal);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--glass-border-strong);border-radius:11px;padding:10px 13px;font-size:12px;font-weight:600;color:var(--text);box-shadow:var(--glass-spec),var(--glass-shadow);display:flex;align-items:center;gap:8px}
.toast.ok{border-color:var(--ok-bd)}
.toast.err{border-color:var(--err-bd);color:var(--err)}
.toast.warn{border-color:var(--warn-bd)}

@media (max-width:860px){
  .ov-bottom,.sys-bottom{grid-template-columns:1fr}
}
@media (max-width:780px){
  .kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .probe-row{grid-template-columns:1fr auto;gap:4px 10px}
  .probe-bar{grid-column:1/-1}
  .probe-detail{grid-column:1/-1}
  .sys-kv{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media (max-width:580px){
  #uphdr{display:none}
  .hdr-stat{padding:5px 7px}
  .cmd-kbd-lbl{display:none}
  .gw-grid{grid-template-columns:1fr}
  .mem-grid{grid-template-columns:1fr}
  .live-strip{grid-template-columns:repeat(2,minmax(0,1fr))}
  .live-strip .live-box.live-ping{grid-column:1 / -1}
  .svcs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
  .svc{justify-content:center;padding:5px 8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .probe-mini{grid-template-columns:repeat(3,minmax(0,1fr))}
  .svc-mgr-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .topbar-in{padding:9px 10px}
  .wrap{padding:10px 10px 30px}
}
@media (max-width:480px){
  .tabs{overflow-x:hidden}
  .tab{flex-direction:column;gap:3px;padding:6px 4px;font-size:10.5px;min-width:0}
  .tab .ico{width:15px;height:15px}
}
@media (max-width:420px){
  .topbar-in{padding:8px 8px;gap:6px;flex-wrap:nowrap}
  .brand{gap:6px;min-width:0;flex:1 1 auto}
  .brand-mark{width:26px;height:26px;border-radius:8px}
  .brand-name{font-size:13px}
  .mode-pill{font-size:10px;padding:3px 7px;display:inline-flex;align-items:center;line-height:1.2;white-space:nowrap;flex-shrink:0}
  #demobadge{font-size:9.5px;padding:2px 6px}
  .mp-full{display:none}
  .mp-short{display:inline}
  .hdr-right{gap:4px}
  .hdr-btn{min-width:28px;height:28px;padding:0 6px}
}
</style></head><body__VPNPI_BODY_ATTR__>

<header class=topbar>
  <div class=topbar-in>
    <div class=brand>
      <div class=brand-mark aria-hidden=true>
        <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
      </div>
      <span class=brand-name>vpnpi</span>
      <button id=modepill type=button class=mode-pill title="Переключить режим маршрутизации"><span class=mp-full>Штатный (WG)</span><span class=mp-short>WG</span></button>
      <span id=demobadge class="badge gw" style="display:none">Витрина</span>
    </div>
    <div class=hdr-right>
      <span class=hdr-stat title="Аптайм системы">
        <span id=conndot class="dot stale"></span>
        <span id=uphdr class=num>--</span>
      </span>
      <button id=cmdbtn type=button class=hdr-btn title="Палитра команд (Ctrl+K)" aria-label="Палитра команд">
        <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <span class="kbd cmd-kbd-lbl">Ctrl+K</span>
      </button>
      <button id=themebtn type=button class=hdr-btn title="Переключить тему (Shift+T)" aria-label="Переключить тему"></button>
      <button id=authbtn type=button class=hdr-btn title="Авторизация PIN" aria-label="Авторизация PIN"></button>
    </div>
  </div>
</header>

<main class=wrap>
  <div id=demobanner class=demo-banner role=note>
    <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
    <span>Гостевая витрина: просмотр статуса, графиков и тест сети. Изменение настроек недоступно.</span>
  </div>
  <div id=offlinebar class=offline-bar role=alert>
    <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
    <span id=offlinetxt>Нет связи с сервером pi-dash. Повторная попытка...</span>
    <button id=reauthbtn type=button class=mini-btn style="display:none;margin-left:auto">Повторить вход</button>
  </div>

  <nav class=tabs role=tablist aria-label="Разделы панели">
    <button type=button class=tab role=tab data-tab=overview aria-selected=true>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
      <span>Обзор</span>
    </button>
    <button type=button class=tab role=tab data-tab=telemetry aria-selected=false>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
      <span>Телеметрия</span>
    </button>
    <button type=button class=tab role=tab data-tab=devices aria-selected=false>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
      <span>Устройства</span>
    </button>
    <button type=button class=tab role=tab data-tab=system aria-selected=false>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
      <span>Система</span>
    </button>
  </nav>

  <!-- TAB 1: OVERVIEW -->
  <section id=pane-overview class="pane active" role=tabpanel>
    <div class=kpi-grid>
      <div class=kpi-card>
        <div class=kpi-lbl><span>CPU / Темп.</span><span id=t class=num>-- °C</span></div>
        <div class=kpi-val><span id=cpu>0</span>%</div>
        <div class=bar><div id=cb class=fill style="width:0%"></div></div>
      </div>
      <div class=kpi-card>
        <div class=kpi-lbl><span id=ramlbl>RAM / ZRAM</span><span id=mp class=num>0%</span></div>
        <div class=kpi-val><span id=mu>0</span> / <span id=mt>0</span> МБ</div>
        <div class=bar><div id=mb class=fill style="width:0%"></div></div>
      </div>
      <div class=kpi-card>
        <div class=kpi-lbl><span>AdGuard</span><span id=agbadge></span></div>
        <div id=ag class=kpi-val>--</div>
        <div class=kpi-sub>Питание: <b id=pw>--</b></div>
      </div>
      <div class=kpi-card>
        <div class=kpi-lbl><span>NAT / База РФ</span></div>
        <div class=kpi-val><span id=cn>0</span> <span style="font-size:13px;font-weight:500;color:var(--text-muted)">сессий</span></div>
        <div class=kpi-sub>Подсети РФ: <b id=ru>0</b></div>
      </div>
    </div>

    <div class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M3 3v18h18"/><path d="M18.7 8l-5.1 5.2-2.8-2.7L7 14.3"/></svg>
          <span>Нагрузка, RAM и температура</span>
        </h2>
        <div class=seg data-win=h role=group aria-label="Диапазон графика нагрузки">
          <button type=button data-r=15m>15м</button>
          <button type=button data-r=1h class=active>1ч</button>
          <button type=button data-r=6h>6ч</button>
          <button type=button data-r=24h>24ч</button>
        </div>
      </div>
      <div id=hs class=chart-meta>Загрузка истории...</div>
      <div class=chart-wrap>
        <svg id=hchart viewBox="0 0 600 185"></svg>
        <div class=chart-leg>
          <div class=leg-row id=hleg>
            <button type=button class=leg-btn data-chart=h data-key=temp><span class=leg-sw style="background:var(--orange)"></span>Темп. (°C)</button>
            <button type=button class=leg-btn data-chart=h data-key=cpu><span class=leg-sw style="background:var(--accent)"></span>CPU (%)</button>
            <button type=button class=leg-btn data-chart=h data-key=ram><span class=leg-sw style="background:var(--purple)"></span>RAM (%)</button>
            <span style="display:inline-flex;align-items:center;gap:4px;font-size:11px;color:var(--warn)"><span class="leg-sw dash"></span>60°C</span>
          </div>
          <div id=htip class=chart-tip>Нажмите на график</div>
        </div>
      </div>
    </div>

    <div id=ovbottom class=ov-bottom>
      <div class=card>
        <div class=card-hd>
          <h2 class=card-title>
            <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>Состояние шлюза</span>
          </h2>
          <span id=netmode class="badge ok" style="margin-left:0">Штатный (WG)</span>
        </div>
        <div class=gw-grid>
          <div class=box>
            <div class=box-hd><span>WireGuard (wg0)</span><span id=wgdot class="dot stale"></span></div>
            <div id=wgs class=sub>--</div>
            <div id=wgh class=sub></div>
            <div id=wgt class=sub></div>
            <div id=wgprofwrap class=wgprof-row style="display:none"></div>
          </div>
          <div class=box>
            <div class=box-hd><span>ИИ-шлюз (best)</span><span id=aidot class="dot stale"></span></div>
            <div id=aim class=sub>--</div>
            <div id=ain class=sub></div>
          </div>
          <div class=box>
            <div class=box-hd><span>Слот fast</span><span id=fastdot class="dot stale"></span></div>
            <div id=fastn class=sub>--</div>
            <div id=fasts class=sub></div>
          </div>
          <div class=box>
            <div class=box-hd><span>Telegram</span><span id=tgdot class="dot stale"></span></div>
            <div id=tgm class=sub>--</div>
            <div id=tgn class=sub></div>
          </div>
        </div>
        <div id=svcs class=svcs></div>
        <div class="card-note bot-hint">Правила сайтов, узлы Xray, подписки и переименование устройств — в Telegram-боте.</div>
      </div>

      <div id=ctrlcard class=card>
        <div class=card-hd>
          <h2 class=card-title>
            <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/></svg>
            <span id=ctrltitle>Управление</span>
          </h2>
        </div>
        <button id=xallbtn type=button class="actbtn wide xall-off" title="Аварийный режим маршрутизации зарубежного TCP через Xray (слот fast)">Всё через Xray: ВЫКЛ</button>
        <button id=p2pbtn type=button class="actbtn wide xall-off" style="margin-top:8px" title="Блокировка торрентов (TCP/UDP 6881-6889, 6969, 51413, 1337) на wg0">Блок торрентов: ВЫКЛ</button>
        <div class=ctl-grid>
          <button id=dnsbtn type=button class="actbtn ok-tint">
            <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M21 12a9 9 0 0 1-9 9m9-9a9 9 0 0 0-9-9m9 9H3m9 9a9 9 0 0 1-9-9m9 9c1.66 0 3-4.03 3-9s-1.34-9-3-9m0 18c-1.66 0-3-4.03-3-9s1.34-9 3-9"/></svg>
            <span>Сброс DNS</span>
          </button>
          <button id=rtbtn type=button class="actbtn warn-tint">
            <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg>
            <span>Обновить маршруты</span>
          </button>
          <button id=prbbtn type=button class="actbtn info-tint" style="grid-column:1 / -1">
            <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
            <span>Проверка связи</span>
          </button>
        </div>

        <div class=ag-pause-bar>
          <div class=ag-pause-info>
            <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>
            <span>Пауза AdGuard</span>
            <span id=agtimer class=ag-timer></span>
          </div>
          <div class=ag-btns>
            <button type=button class=mini-btn data-agp=15>15м</button>
            <button type=button class=mini-btn data-agp=30>30м</button>
            <button type=button class=mini-btn data-agp=60>1ч</button>
            <button type=button id=agresbtn class="mini-btn resume" data-agp=0 disabled>Возобновить</button>
          </div>
        </div>

        <div id=probemin class=probe-mini title="Нажмите для перехода к проверке связи"></div>
      </div>
    </div>
  </section>

  <!-- TAB 2: TELEMETRY -->
  <section id=pane-telemetry class="pane" role=tabpanel>
    <div class=live-strip>
      <div class=live-box>VPN wg0<strong class=num><span id=vrx style="color:var(--green-line)">0</span>↓ · <span id=vtx style="color:var(--warn)">0</span>↑ Мбит/с</strong></div>
      <div class=live-box>Кабель LAN<strong class=num><span id=rx style="color:var(--green-line)">0</span>↓ · <span id=tx style="color:var(--accent)">0</span>↑ Мбит/с</strong></div>
      <div class="live-box live-ping">Пинг (live)<strong class=num><span id=pgwl>--</span> / <span id=pextl>--</span> мс</strong></div>
    </div>

    <div class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48l2.83 2.83M2 12h4m12 0h4"/></svg>
          <span>Скорость (Мбит/с)</span>
        </h2>
        <div class=seg data-win=s role=group aria-label="Диапазон графика скорости">
          <button type=button data-r=15m>15м</button>
          <button type=button data-r=1h class=active>1ч</button>
          <button type=button data-r=6h>6ч</button>
          <button type=button data-r=24h>24ч</button>
        </div>
      </div>
      <div class=chart-wrap>
        <svg id=schart viewBox="0 0 600 185"></svg>
        <div class=chart-leg>
          <div class=leg-row>
            <button type=button class=leg-btn data-chart=s data-key=rx><span class=leg-sw style="background:var(--green-line)"></span>LAN ↓</button>
            <button type=button class=leg-btn data-chart=s data-key=tx><span class=leg-sw style="background:var(--accent)"></span>LAN ↑</button>
            <button type=button class=leg-btn data-chart=s data-key=vrx><span class="leg-sw dash" style="color:var(--ok)"></span>WG ↓</button>
            <button type=button class=leg-btn data-chart=s data-key=vtx><span class="leg-sw dash" style="color:var(--warn)"></span>WG ↑</button>
          </div>
          <div id=stip class=chart-tip>Нажмите на график</div>
        </div>
      </div>
    </div>

    <div class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 0 1 0 8.49m-8.48-.01a6 6 0 0 1 0-8.49m11.31-2.82a10 10 0 0 1 0 14.14m-14.14 0a10 10 0 0 1 0-14.14"/></svg>
          <span>Пинг (мс)</span>
        </h2>
        <div class=seg data-win=p role=group aria-label="Диапазон графика пинга">
          <button type=button data-r=15m>15м</button>
          <button type=button data-r=1h class=active>1ч</button>
          <button type=button data-r=6h>6ч</button>
          <button type=button data-r=24h>24ч</button>
        </div>
      </div>
      <div id=ps class=chart-meta>Ожидание замеров...</div>
      <div class=chart-wrap>
        <svg id=pchart viewBox="0 0 600 185"></svg>
        <div class=chart-leg>
          <div class=leg-row>
            <button type=button class=leg-btn data-chart=p data-key=pgw><span class=leg-sw style="background:var(--green-line)"></span>Шлюз</button>
            <button type=button class=leg-btn data-chart=p data-key=pext><span class=leg-sw style="background:var(--purple)"></span><span id=pextleg>Внешний (wg0)</span></button>
          </div>
          <div id=ptip class=chart-tip>Нажмите на график</div>
        </div>
      </div>
    </div>

    <div id=probecard class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
          <span>Проверка связи</span>
        </h2>
        <div style="display:flex;align-items:center;gap:8px">
          <span id=probets class=sub style="margin:0">Не запускалась</span>
          <button type=button id=prbbtn2 class="mini-btn">Проверить</button>
        </div>
      </div>
      <div id=probemap class=probe-list>
        <div class=sub>Нажмите «Проверить», чтобы измерить задержки DNS, WireGuard, ИИ-шлюза, слота fast, Telegram и маршрутов.</div>
      </div>
    </div>
  </section>

  <!-- TAB 3: DEVICES -->
  <section id=pane-devices class="pane" role=tabpanel>
    <div class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
          <span>Устройства в сети</span>
        </h2>
        <span id=devcnt class=sub style="margin:0">0</span>
      </div>
      <div class=dev-toolbar>
        <div class=search-box>
          <svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input id=devsearch class=search-inp type=search placeholder="Поиск по имени, IP или MAC..." autocomplete=off>
        </div>
        <div class=seg id=devflt role=group aria-label="Фильтр устройств">
          <button type=button data-flt=all class=active>Все</button>
          <button type=button data-flt=online>Онлайн</button>
          <button type=button data-flt=bypass>Мимо VPN</button>
        </div>
      </div>
      <div id=devlist class=dev-list><div class=sub>Загрузка...</div></div>
      <div class="card-note bot-hint">Правила сайтов, узлы Xray, подписки и переименование устройств — в Telegram-боте.</div>
    </div>

    <div id=nettopcard class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M18 20V10"/><path d="M12 20V4"/><path d="M6 20v-6"/></svg>
          <span>Кто шумит в сети</span>
        </h2>
        <button id=nettopbtn type=button class=mini-btn>Показать топ</button>
      </div>
      <div id=nettoplist class=nettop-list><div class=sub>Нажмите «Показать топ», чтобы увидеть самые активные устройства (нужен PIN и HTTPS).</div></div>
    </div>
  </section>

  <!-- TAB 4: SYSTEM -->
  <section id=pane-system class="pane" role=tabpanel>
    <div class=card>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/></svg>
          <span>Память и параметры системы</span>
        </h2>
      </div>
      <div class=mem-grid>
        <div class=mem-item>
          <div class=mem-top><b>RAM</b><span id=memr>-- / -- МБ</span></div>
          <div class=bar><div id=memrb class=fill style="width:0%"></div></div>
          <div class=mem-sub id=memrs>Доступно: -- МБ</div>
        </div>
        <div id=swapitem class=mem-item>
          <div class=mem-top><b id=swaplbl>ZRAM / Swap</b><span id=mems>-- / -- МБ</span></div>
          <div id=swapbar class=bar><div id=memsb class="fill swap" style="width:0%"></div></div>
          <div class=mem-sub id=memss>Использовано: --%</div>
        </div>
        <div class=mem-item style="grid-column:1 / -1">
          <div class=mem-top><b>Диск (/)</b><span id=diskv>-- / -- ГБ</span></div>
          <div class=bar><div id=diskb class=fill style="width:0%"></div></div>
          <div class=mem-sub id=disks>Свободно: -- ГБ (--%)</div>
        </div>
      </div>
      <div class=sys-kv>
        <div class=kv-box><div class=kv-k>Аптайм</div><div id=up class=kv-v>--</div></div>
        <div class=kv-box><div class=kv-k>Режим</div><div id=sysmode class=kv-v>--</div></div>
        <div class=kv-box><div class=kv-k>Питание</div><div id=syspw class=kv-v>--</div></div>
        <div class=kv-box><div class=kv-k>База РФ</div><div id=sysru class=kv-v>0</div></div>
        <div class=kv-box><div class=kv-k>NAT сессии</div><div id=syscn class=kv-v>0</div></div>
        <div class=kv-box><div class=kv-k>Опрос</div><div id=lastsync class=kv-v>--</div></div>
      </div>
    </div>

    <div class=card id=demoinfocard style="display:none">
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
          <span>Гостевой режим</span>
        </h2>
        <span class="badge gw">Витрина</span>
      </div>
      <div class=sub style="margin:0">Гостевая витрина: доступны просмотр статуса, графиков, списка устройств и тест сети. Системный журнал, обновления и управление службами доступны по HTTPS (:443) после ввода PIN.</div>
    </div>

    <div class=card id=svcmgrcard>
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>
          <span>Управление службами и шлюзом</span>
        </h2>
        <span class="badge gw">нужен PIN</span>
      </div>
      <div class=svc-mgr-grid>
        <button type=button class="actbtn prim svc-rst-btn" data-svc=AdGuardHome><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>AdGuard</span></button>
        <button type=button class="actbtn prim svc-rst-btn" data-svc=xray-ai><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>Xray</span></button>
        <button type=button class="actbtn prim svc-rst-btn" data-svc=wg-quick@wg0><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>WireGuard (wg0)</span></button>
        <button type=button class="actbtn prim svc-rst-btn" data-svc=tg-bot><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>Telegram-бот</span></button>
        <button type=button class="actbtn warn-tint svc-rst-btn" data-svc=pi-dash><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>Веб-панель</span></button>
        <button type=button id=rebootbtn class="actbtn danger-tint"><svg class="ico ico-sm" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg><span>Перезагрузить шлюз</span></button>
      </div>
    </div>

    <div id=sysbottom class=sys-bottom>
      <div class=card>
        <div class=card-hd>
          <h2 class=card-title>
            <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
            <span>Системный журнал</span>
          </h2>
          <div class=log-ctrls>
            <div id=logunit class=log-dd>
              <button type=button id=logunitbtn class=log-dd-btn aria-haspopup=listbox aria-expanded=false aria-controls=logunitmenu aria-label="Фильтр службы">
                <span id=logunitlbl class=log-dd-lbl>Все службы</span>
                <svg class="ico ico-sm log-dd-chev" viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="6 9 12 15 18 9"/></svg>
              </button>
              <div id=logunitmenu class=log-dd-menu role=listbox aria-label="Служба" hidden>
                <button type=button class="log-dd-opt active" role=option data-val=all aria-selected=true>Все службы</button>
                <button type=button class=log-dd-opt role=option data-val=wg-quick@wg0 aria-selected=false>WireGuard (wg0)</button>
                <button type=button class=log-dd-opt role=option data-val=AdGuardHome aria-selected=false>AdGuard</button>
                <button type=button class=log-dd-opt role=option data-val=xray-ai aria-selected=false>Xray</button>
                <button type=button class=log-dd-opt role=option data-val=tg-bot aria-selected=false>Telegram-бот</button>
                <button type=button class=log-dd-opt role=option data-val=pi-dash aria-selected=false>Веб-панель</button>
                <button type=button class=log-dd-opt role=option data-val=tailscaled aria-selected=false>Tailscale</button>
                <button type=button class=log-dd-opt role=option data-val=ru-zone aria-selected=false>База РФ (ru-zone)</button>
                <button type=button class=log-dd-opt role=option data-val=vpnpi-cert aria-selected=false>TLS-серт. (vpnpi-cert)</button>
              </div>
            </div>
            <div class=seg id=loglvl role=group aria-label="Уровень журнала">
              <button type=button data-lv=warn class=active>Важные</button>
              <button type=button data-lv=info>Все</button>
            </div>
            <button type=button id=logrefbtn class=mini-btn>Обновить</button>
          </div>
        </div>
        <div id=evlog class=log-box><div class=log-empty><span>Для просмотра системного журнала нужен PIN.</span></div></div>
      </div>

      <div class=card>
        <div class=card-hd>
          <h2 class=card-title>
            <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            <span>Управление доступом</span>
          </h2>
          <span id=pinstate class="badge gw">PIN не сохранён</span>
        </div>
        <div id=pininfo class=sub style="margin:0 0 14px">PIN хранится только в вашем браузере и используется для подтверждения управляющих действий.</div>
        <div class=pin-actions style="margin-top:auto">
          <button type=button id=openpinbtn class="actbtn prim" style="flex:1;min-width:120px">Сменить PIN</button>
          <button type=button id=logoutbtn class="actbtn" style="flex:1;min-width:100px">Выйти</button>
          <button type=button id=expbtn class=actbtn style="flex:1 1 100%">Снимок отладки (JSON)</button>
        </div>
      </div>
    </div>

    <div class=card id=updcard style="margin-top:13px">
      <div class=card-hd>
        <h2 class=card-title>
          <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
          <span>Обновления компонентов</span>
        </h2>
        <button type=button id=updcheckbtn class=mini-btn>Проверить обновления</button>
      </div>
      <div id=updlist class=upd-list><div class=sub>Нажмите «Проверить обновления».</div></div>
      <div id=updmeta class=upd-meta></div>
    </div>
  </section>
</main>

<!-- Confirm Modal -->
<div id=confirm-modal class=modal-bg role=dialog aria-modal=true aria-labelledby=confirm-title aria-describedby=confirm-text>
  <div class="modal confirm-modal">
    <h3 id=confirm-title></h3>
    <p id=confirm-text class=confirm-text></p>
    <div class=mbtns>
      <button id=confirm-cancel type=button class="mbtn sec">Отмена</button>
      <button id=confirm-ok type=button class=mbtn>Подтвердить</button>
    </div>
  </div>
</div>

<!-- Change PIN Modal -->
<div id=pinmodal class=modal-bg role=dialog aria-modal=true aria-labelledby=pintitle>
  <form id=pinform class=modal>
    <h3 id=pintitle>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <span>Смена PIN</span>
    </h3>
    <div class=mfld><label for=pincur>Текущий PIN</label><input id=pincur type=password autocomplete=current-password required></div>
    <div class=mfld><label for=pinnew>Новый PIN (4–32 символа)</label><input id=pinnew type=password autocomplete=new-password minlength=4 maxlength=32 required></div>
    <div class=mfld><label for=pinrep>Повторите новый PIN</label><input id=pinrep type=password autocomplete=new-password minlength=4 maxlength=32 required></div>
    <div id=pinerr class=merr></div>
    <div class=mbtns>
      <button id=pinsave type=submit class=mbtn>Сохранить</button>
      <button id=pincancel type=button class="mbtn sec">Отмена</button>
    </div>
  </form>
</div>

<!-- Enter PIN Modal -->
<div id=authmodal class=modal-bg role=dialog aria-modal=true aria-labelledby=authtitle>
  <form id=authform class=modal>
    <h3 id=authtitle>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
      <span>Введите PIN</span>
    </h3>
    <div class=mfld><label for=authinp>PIN доступа (латиница, цифры, символы)</label><input id=authinp type=password autocomplete=current-password required></div>
    <div id=autherr class=merr></div>
    <div class=mbtns>
      <button type=submit class=mbtn>Продолжить</button>
      <button id=authcancel type=button class="mbtn sec">Отмена</button>
    </div>
  </form>
</div>

<!-- Command Palette -->
<div id=cmdmodal class=modal-bg role=dialog aria-modal=true aria-label="Палитра команд">
  <div class="modal cmd-modal">
    <div class=cmd-inp-wrap>
      <svg class=ico viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id=cmdinp class=cmd-inp type=text placeholder="Введите команду или раздел..." autocomplete=off>
      <span class=kbd>Esc</span>
    </div>
    <div id=cmdlist class=cmd-list></div>
  </div>
</div>

<div id=toasts class=toasts aria-live=polite></div>

<script>
const NS="http://www.w3.org/2000/svg";
function svgEl(tag,attrs,text){
  const el=document.createElementNS(NS,tag);
  if(attrs)for(const k in attrs)el.setAttribute(k,attrs[k]);
  if(text!==undefined)el.textContent=text;
  return el;
}
function mkEl(tag,cls,text){
  const el=document.createElement(tag);
  if(cls)el.className=cls;
  if(text!==undefined)el.textContent=text;
  return el;
}
function makeSpinnerSvg(){
  const s=svgEl("svg",{class:"ico ico-sm spin",viewBox:"0 0 24 24",fill:"none",stroke:"currentColor","stroke-width":"2.5"});
  s.appendChild(svgEl("circle",{cx:"12",cy:"12",r:"9",opacity:"0.25"}));
  s.appendChild(svgEl("path",{d:"M21 12a9 9 0 0 0-9-9","stroke-linecap":"round"}));
  return s;
}
function makeIcon(paths,cls){
  const s=svgEl("svg",{class:cls||"ico ico-sm",viewBox:"0 0 24 24",fill:"none",stroke:"currentColor","stroke-width":"2","stroke-linecap":"round","stroke-linejoin":"round"});
  for(const p of paths){
    if(p[0]==="circle")s.appendChild(svgEl("circle",p[1]));
    else if(p[0]==="line")s.appendChild(svgEl("line",p[1]));
    else if(p[0]==="rect")s.appendChild(svgEl("rect",p[1]));
    else if(p[0]==="polyline")s.appendChild(svgEl("polyline",p[1]));
    else s.appendChild(svgEl("path",p[1]));
  }
  return s;
}
function cssVar(name){
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()||"#888";
}

function isAsciiPin(v){
  return typeof v==="string"&&v.length>0&&/^[\x21-\x7e]+$/.test(v);
}
let httpDemoMode=(document.body&&document.body.getAttribute("data-http-demo")==="1"),authPromptActive=false,serverDemoChecked=httpDemoMode;
function isHttpDemo(){
  return httpDemoMode||(location.protocol==="http:"&&!!(lastApiData&&lastApiData.http_demo));
}
function shouldSendPinHeader(){
  if(isHttpDemo())return false;
  if(location.protocol==="http:"&&!serverDemoChecked)return false;
  return true;
}
function applyHttpDemoUi(on){
  const next=!!on;
  const changed=(next!==httpDemoMode);
  httpDemoMode=next;
  if(document.body){
    if(next)document.body.setAttribute("data-http-demo","1");
    else document.body.removeAttribute("data-http-demo");
  }
  const hideIds=["authbtn","openpinbtn","logoutbtn","xallbtn","p2pbtn","dnsbtn","rtbtn","nettopbtn","nettopcard","wgprofwrap","agresbtn","updcard","svcmgrcard","sysbottom","updcheckbtn","rebootbtn","logunit","loglvl","logrefbtn","expbtn"];
  for(const id of hideIds){
    const el=document.getElementById(id);
    if(!el)continue;
    if(next){
      if("disabled"in el)el.disabled=true;
      el.style.display="none";
      if(id==="loglvl"||id==="logunit")el.querySelectorAll("button").forEach(b=>{b.disabled=true});
    }else if(changed){
      el.style.display="";
      if(id!=="agresbtn"&&"disabled"in el)el.disabled=false;
      if(id==="loglvl"||id==="logunit")el.querySelectorAll("button").forEach(b=>{b.disabled=false});
    }
  }
  const dban=document.getElementById("demobanner");
  if(dban)dban.style.display=next?"flex":"none";
  const dinfo=document.getElementById("demoinfocard");
  if(dinfo)dinfo.style.display=next?"block":"none";
  const db=document.getElementById("demobadge");
  if(db)db.style.display=next?"inline-flex":"none";
  const ct=document.getElementById("ctrltitle");
  if(ct)ct.textContent=next?"Проверка связи":"Управление";
  const pi=document.getElementById("pininfo");
  if(pi)pi.textContent=next?"Гостевая витрина: доступны просмотр телеметрии, графиков, устройств и проверка связи.":"PIN хранится только в вашем браузере и используется для подтверждения управляющих действий.";
  const ds=document.getElementById("devsearch");
  if(ds)ds.placeholder=next?"Поиск по имени или IP...":"Поиск по имени, IP или MAC...";
  document.querySelectorAll("[data-agp],.ag-pause-bar,.bot-hint").forEach(el=>{
    if(next){el.style.display="none";if("disabled"in el)el.disabled=true;}
    else if(changed){el.style.display="";if("disabled"in el)el.disabled=false;}
  });
  const mp=document.getElementById("modepill");
  if(mp){
    mp.disabled=next;
    mp.style.cursor=next?"default":"pointer";
    mp.title=next?"Режим маршрутизации (только просмотр)":"Переключить режим маршрутизации";
  }
  if(next){
    setReauthBar(false);
    closeAuthModal(null);
    closePinModal();
    closeCmd();
    sysLogEntries=[];
    sysLogState="https_only";
    sysLogMsg="Системный журнал доступен только по HTTPS (:443).";
    renderSystemLogs();
  }
  if(changed){
    updateAuthUi();
    renderDevices();
    if(lastApiData)renderGateway(lastApiData);
  }
}
function sanitizeStoredPin(){
  try{
    const p=localStorage.getItem("dash_pin");
    if(p!==null&&!isAsciiPin(p)){
      localStorage.removeItem("dash_pin");
    }
  }catch(_){}
}
function readStoredPin(){
  try{
    const p=localStorage.getItem("dash_pin");
    if(!p)return "";
    if(!isAsciiPin(p)){
      localStorage.removeItem("dash_pin");
      return "";
    }
    return p;
  }catch(_){return ""}
}
function saveStoredPin(p){
  try{localStorage.setItem("dash_pin",p)}catch(_){}
  updateAuthUi();
}
function clearStoredPin(){
  try{localStorage.removeItem("dash_pin")}catch(_){}
  updateAuthUi();
}
function updateAuthUi(){
  const demo=isHttpDemo();
  const has=!!readStoredPin();
  const ab=document.getElementById("authbtn");
  if(ab){
    ab.textContent="";
    ab.className="hdr-btn"+(has?" authed":"");
    ab.title=has?"PIN сохранён (нажмите для выхода)":"Ввести PIN доступа";
    if(has){
      ab.appendChild(makeIcon([["rect",{x:"3",y:"11",width:"18",height:"11",rx:"2"}],["path",{d:"M7 11V7a5 5 0 0 1 9.9-1"}]],"ico ico-sm"));
    }else{
      ab.appendChild(makeIcon([["rect",{x:"3",y:"11",width:"18",height:"11",rx:"2"}],["path",{d:"M7 11V7a5 5 0 0 1 10 0v4"}]],"ico ico-sm"));
    }
  }
  const ps=document.getElementById("pinstate");
  if(ps){
    if(demo){
      ps.textContent="Витрина";
      ps.className="badge gw";
    }else{
      ps.textContent=has?"PIN сохранён":"PIN не сохранён";
      ps.className="badge "+(has?"ok":"gw");
    }
  }
  const lb=document.getElementById("logoutbtn");
  if(lb){
    const showLogout=!demo&&has;
    lb.style.display=showLogout?"":"none";
    lb.disabled=!showLogout;
  }
}

let sysLogEntries=[],logUnit="all",logLevel="warn",sysLogCtrl=null,sysLogState="nopin",sysLogMsg="";
const LOG_UNIT_SHORT={"wg-quick@wg0":"wg0","AdGuardHome":"AdGuard","xray-ai":"xray-ai","tg-bot":"tg-bot","pi-dash":"pi-dash","tailscaled":"tailscaled","ru-zone":"ru-zone","vpnpi-cert":"vpnpi-cert"};
function fmtTimeSec(d){
  return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")+":"+String(d.getSeconds()).padStart(2,"0");
}
function fmtLogTs(ts){
  if(!isNumVal(ts)||Number(ts)<=0)return "--:--:--";
  const d=new Date(Number(ts)*1000);
  return String(d.getDate()).padStart(2,"0")+"."+String(d.getMonth()+1).padStart(2,"0")+" "+fmtTimeSec(d);
}
function renderSystemLogs(){
  const box=document.getElementById("evlog");
  if(!box)return;
  box.textContent="";
  if(sysLogState==="nopin"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","",sysLogMsg||"Для просмотра системного журнала нужен PIN."));
    const btn=mkEl("button","mini-btn","Ввести PIN");
    btn.type="button";
    btn.addEventListener("click",()=>{openAuthModal().then(p=>{if(p)loadSystemLogs(false)})});
    wrap.appendChild(btn);
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="https_only"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","",sysLogMsg||"Системный журнал доступен только по HTTPS (:443)"));
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="loading"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","","Загрузка системного журнала..."));
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="error"){
    const wrap=mkEl("div","log-empty");
    const msgEl=mkEl("span","",sysLogMsg||"Не удалось загрузить системный журнал.");
    msgEl.style.color="var(--err)";
    wrap.appendChild(msgEl);
    box.appendChild(wrap);
    return;
  }
  if(!sysLogEntries.length){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","","Записей по выбранному фильтру не найдено."));
    box.appendChild(wrap);
    return;
  }
  for(const e of sysLogEntries){
    const r=mkEl("div","log-row");
    r.appendChild(mkEl("span","log-ts",fmtLogTs(e.ts)));
    r.appendChild(mkEl("span","log-unit",LOG_UNIT_SHORT[e.unit]||e.unit||"sys"));
    const lv=(e.level==="err"||e.level==="warn"||e.level==="info")?e.level:"info";
    r.appendChild(mkEl("span","log-lv "+lv,lv));
    r.appendChild(mkEl("span","log-txt",String(e.msg||"")));
    box.appendChild(r);
  }
}
async function loadSystemLogs(promptPin){
  if(isHttpDemo()){
    sysLogEntries=[];
    sysLogState="https_only";
    sysLogMsg="Системный журнал доступен только по HTTPS (:443)";
    renderSystemLogs();
    return;
  }
  let pin=readStoredPin();
  if(!pin&&promptPin)pin=await openAuthModal();
  if(!pin){
    sysLogEntries=[];
    sysLogState="nopin";
    sysLogMsg="";
    renderSystemLogs();
    return;
  }
  if(sysLogCtrl){try{sysLogCtrl.abort()}catch(_){}sysLogCtrl=null}
  const ctrl=new AbortController();
  sysLogCtrl=ctrl;
  const refBtn=document.getElementById("logrefbtn");
  if(refBtn)refBtn.disabled=true;
  sysLogState="loading";
  sysLogMsg="";
  renderSystemLogs();
  const tOut=setTimeout(()=>ctrl.abort(),15000);
  try{
    const r=await fetch("/api/logs",{
      method:"POST",
      headers:{"X-Auth-Token":pin,"Content-Type":"application/json"},
      body:JSON.stringify({unit:logUnit,level:logLevel,limit:60}),
      signal:ctrl.signal
    });
    if(sysLogCtrl!==ctrl)return;
    if(r.status===401){
      clearStoredPin();
      sysLogEntries=[];
      sysLogState="nopin";
      sysLogMsg="Неверный PIN — введите его заново.";
      renderSystemLogs();
      toast("Неверный PIN","err");
      return;
    }
    let d=null;try{d=await r.json()}catch(_){}
    if(r.status===403){
      sysLogEntries=[];
      sysLogState="https_only";
      sysLogMsg=(d&&d.error==="HTTPS Required")?"Системный журнал доступен только по HTTPS (:443)":((d&&d.info)||"Доступ к системному журналу запрещён.");
      renderSystemLogs();
      return;
    }
    if(r.ok&&d&&d.ok){
      sysLogEntries=Array.isArray(d.entries)?d.entries:[];
      sysLogState="ok";
      sysLogMsg="";
      renderSystemLogs();
      return;
    }
    sysLogEntries=[];
    sysLogState="error";
    sysLogMsg=(d&&d.info)||("Ошибка HTTP "+r.status);
    renderSystemLogs();
  }catch(e){
    if(sysLogCtrl!==ctrl)return;
    sysLogEntries=[];
    sysLogState="error";
    sysLogMsg=(e&&e.name==="AbortError")?"Таймаут загрузки журнала.":"Сбой сети при загрузке журнала.";
    renderSystemLogs();
  }finally{
    clearTimeout(tOut);
    if(sysLogCtrl===ctrl){
      sysLogCtrl=null;
      if(refBtn)refBtn.disabled=false;
    }
  }
}

function toast(text,kind){
  const box=document.getElementById("toasts");
  if(!box)return;
  while(box.children.length>=3)box.removeChild(box.firstChild);
  const el=mkEl("div","toast "+(kind||""));
  const dot=mkEl("span","dot "+(kind==="ok"?"on":(kind==="err"?"off":(kind==="warn"?"warn":"stale"))));
  el.appendChild(dot);
  el.appendChild(mkEl("span","",text));
  box.appendChild(el);
  const dur=(kind==="err"||kind==="warn"||String(text||"").length>60)?5000:2800;
  setTimeout(()=>{if(el.parentNode)el.parentNode.removeChild(el)},dur);
}

function copyText(val,label){
  const done=()=>{toast("Скопировано: "+(label||val),"ok")};
  const fallback=()=>{
    try{
      const ta=document.createElement("textarea");
      ta.value=val;
      ta.setAttribute("readonly","");
      ta.style.position="fixed";
      ta.style.left="-9999px";
      ta.style.opacity="0";
      document.body.appendChild(ta);
      ta.select();
      const ok=document.execCommand("copy");
      document.body.removeChild(ta);
      if(ok)done();
      else toast("Не удалось скопировать","err");
    }catch(_){toast("Не удалось скопировать","err")}
  };
  if(navigator.clipboard&&window.isSecureContext){
    navigator.clipboard.writeText(val).then(done).catch(fallback);
  }else{
    fallback();
  }
}

function applyTheme(t){
  const next=t==="light"?"light":"dark";
  document.documentElement.setAttribute("data-theme",next);
  try{localStorage.setItem("dash_theme",next)}catch(_){}
  const metaTheme=document.querySelector('meta[name="theme-color"]');
  if(metaTheme)metaTheme.setAttribute("content",next==="light"?"#e9eff8":"#05070e");
  const btn=document.getElementById("themebtn");
  if(btn){
    btn.textContent="";
    if(next==="dark"){
      btn.appendChild(makeIcon([["circle",{cx:"12",cy:"12",r:"5"}],["line",{x1:"12",y1:"1",x2:"12",y2:"3"}],["line",{x1:"12",y1:"21",x2:"12",y2:"23"}],["line",{x1:"4.22",y1:"4.22",x2:"5.64",y2:"5.64"}],["line",{x1:"18.36",y1:"18.36",x2:"19.78",y2:"19.78"}],["line",{x1:"1",y1:"12",x2:"3",y2:"12"}],["line",{x1:"21",y1:"12",x2:"23",y2:"12"}],["line",{x1:"4.22",y1:"19.78",x2:"5.64",y2:"18.36"}],["line",{x1:"18.36",y1:"5.64",x2:"19.78",y2:"4.22"}]],"ico ico-sm"));
    }else{
      btn.appendChild(makeIcon([["path",{d:"M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"}]],"ico ico-sm"));
    }
  }
  renderAllCharts();
}
function toggleTheme(){
  const cur=document.documentElement.getAttribute("data-theme")==="light"?"light":"dark";
  const next=cur==="light"?"dark":"light";
  applyTheme(next);
}

let activeTab="overview";
function setTab(name){
  const valid=["overview","telemetry","devices","system"];
  if(!valid.includes(name))return;
  if(name!=="system"&&typeof closeLogUnitMenu==="function")closeLogUnitMenu(false);
  activeTab=name;
  for(const b of document.querySelectorAll(".tab")){
    b.setAttribute("aria-selected",b.dataset.tab===name?"true":"false");
  }
  for(const p of document.querySelectorAll(".pane")){
    p.classList.toggle("active",p.id==="pane-"+name);
  }
  if(name==="telemetry"||name==="overview")renderAllCharts();
  if(name==="system"){
    if(isHttpDemo()){
      sysLogEntries=[];sysLogState="https_only";sysLogMsg="Системный журнал доступен только по HTTPS (:443).";renderSystemLogs();
    }else{
      if(readStoredPin()){loadSystemLogs(false);}
      else{sysLogEntries=[];sysLogState="nopin";sysLogMsg="";renderSystemLogs();}
      loadUpdates(false);
    }
  }
}

const modalTriggers={};
function saveModalTrigger(id){
  const active=document.activeElement;
  if(active&&active!==document.body&&active!==document.documentElement&&!(active.closest&&active.closest(".modal-bg:not(.open)")))modalTriggers[id]=active;
}
function restoreModalTrigger(id){
  const el=modalTriggers[id];
  modalTriggers[id]=null;
  if(el&&el.isConnected&&!el.disabled&&typeof el.focus==="function"){
    try{el.focus()}catch(_){}
  }
}
function trapModalFocus(e){
  const ids=["confirm-modal","cmdmodal","authmodal","pinmodal"];
  let modal=null;
  for(const id of ids){
    const el=document.getElementById(id);
    if(el&&el.classList.contains("open")){modal=el;break;}
  }
  if(!modal)return;
  const raw=Array.from(modal.querySelectorAll('button:not([disabled]),[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'));
  const items=raw.filter(el=>el.offsetParent!==null);
  if(!items.length){e.preventDefault();return;}
  const first=items[0],last=items[items.length-1],actEl=document.activeElement;
  if(e.shiftKey){
    if(actEl===first||!modal.contains(actEl)){e.preventDefault();last.focus();}
  }else if(actEl===last||!modal.contains(actEl)){
    e.preventDefault();first.focus();
  }
}

let confirmResolver=null,confirmFocusTimer=null;
function openConfirmModal(opts){
  const cfg=opts||{};
  const m=document.getElementById("confirm-modal");
  const tEl=document.getElementById("confirm-title");
  const txtEl=document.getElementById("confirm-text");
  const okBtn=document.getElementById("confirm-ok");
  const cBtn=document.getElementById("confirm-cancel");
  if(!m||!tEl||!txtEl||!okBtn||!cBtn)return Promise.resolve(false);
  if(confirmFocusTimer){clearTimeout(confirmFocusTimer);confirmFocusTimer=null;}
  if(confirmResolver){const prev=confirmResolver;confirmResolver=null;prev(false);}
  if(!m.classList.contains("open"))saveModalTrigger("confirm-modal");
  tEl.textContent=String(cfg.title||"Подтверждение");
  txtEl.textContent=String(cfg.text||"");
  okBtn.textContent=String(cfg.confirmLabel||"Подтвердить");
  const tone=cfg.tone==="danger"?"danger":(cfg.tone==="warn"?"warn":"");
  okBtn.className="mbtn"+(tone?" "+tone:"");
  return new Promise(resolve=>{
    confirmResolver=resolve;
    m.classList.add("open");
    confirmFocusTimer=setTimeout(()=>{confirmFocusTimer=null;if(m.classList.contains("open"))cBtn.focus()},20);
  });
}
function closeConfirmModal(result){
  if(confirmFocusTimer){clearTimeout(confirmFocusTimer);confirmFocusTimer=null;}
  const m=document.getElementById("confirm-modal");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  if(wasOpen)restoreModalTrigger("confirm-modal");
  if(confirmResolver){const r=confirmResolver;confirmResolver=null;r(!!result);}
}

async function confirmToggleXrayAll(triggerBtn){
  if(isHttpDemo())return;
  const isXall=!!(lastApiData&&lastApiData.xray_all);
  const isAuto=!!(isXall&&lastApiData&&lastApiData.xray_all_auto);
  const ok=await openConfirmModal(isXall?{
    title:"Вернуть «Штатный (WG)»?",
    text:(isAuto
      ?"Внимание: режим «Всё через Xray · АВТО» был включён автоматически (возможно, из-за недоступности wg0). При ручном возврате зарубежный трафик может пропасть, если туннель ещё не восстановился. "
      :"")+"Весь зарубежный трафик вернётся в «Штатный (WG)» через WireGuard (wg0). Активные соединения кратковременно переподключатся.",
    confirmLabel:"Штатный (WG)",
    tone:"warn"
  }:{
    title:"Включить «Всё через Xray»?",
    text:"Весь зарубежный TCP-трафик пойдёт через Xray (слот fast) вместо WireGuard (wg0). Зарубежный UDP (кроме DNS и NTP) будет заблокирован. Активные соединения кратковременно переподключатся.",
    confirmLabel:"Всё через Xray",
    tone:"danger"
  });
  if(!ok)return;
  return act("/xray_all",triggerBtn||document.getElementById("xallbtn"),{label:"Всё через Xray",body:{enable:!isXall}});
}

function toggleP2pBlock(btn){
  if(isHttpDemo())return;
  const isP2p=!!(lastApiData&&lastApiData.p2p_block);
  return act("/p2p_block",btn||document.getElementById("p2pbtn"),{label:"Блок торрентов",body:{enable:!isP2p}});
}

const SVC_RESTART_META={
  "AdGuardHome":{
    label:"AdGuard",
    title:"Перезапустить AdGuard?",
    text:"Кратковременно пропадёт DNS/DHCP в домашней сети (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "xray-ai":{
    label:"Xray",
    title:"Перезапустить Xray?",
    text:"Прервутся активные ИИ- и Telegram-прокси (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "wg-quick@wg0":{
    label:"WireGuard (wg0)",
    title:"Перезапустить WireGuard (wg0)?",
    text:"Переподключится зарубежный туннель WireGuard (~2–5 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "tg-bot":{
    label:"Telegram-бот",
    title:"Перезапустить Telegram-бот?",
    text:"Telegram-бот и связь панели с ботом кратковременно перезапустятся (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "pi-dash":{
    label:"Веб-панель",
    title:"Перезапустить веб-панель?",
    text:"Веб-панель переподключится через пару секунд.",
    confirmLabel:"Перезапустить",
    tone:"warn"
  }
};

async function restartServiceConfirm(svc,btn){
  if(isHttpDemo())return;
  const meta=SVC_RESTART_META[svc];
  if(!meta)return;
  const ok=await openConfirmModal(meta);
  if(!ok)return;
  await act("/api/service/restart",btn,{
    label:"Рестарт "+(meta.label||svc),
    body:{service:svc},
    timeout:55000,
    onOk:res=>{
      if(res&&res.delayed&&svc==="pi-dash"){
        setTimeout(()=>{u();},3500);
      }
    }
  });
}

async function rebootSystemConfirm(btn){
  if(isHttpDemo())return;
  const ok=await openConfirmModal({
    title:"Перезагрузить шлюз?",
    text:"Интернет и связь в домашней сети пропадут на 1–2 минуты. Продолжить?",
    confirmLabel:"Перезагрузить",
    tone:"danger"
  });
  if(!ok)return;
  await act("/api/system/reboot",btn,{
    label:"Ребут",
    body:{},
    timeout:15000
  });
}

const UPD_URL_PATHS=[
  "/AdguardTeam/AdGuardHome/releases/",
  "/XTLS/Xray-core/releases/"
];
function isSafeGithubReleaseUrl(url){
  if(typeof url!=="string"||!url)return false;
  try{
    const uObj=new URL(url);
    if(uObj.protocol!=="https:"||uObj.hostname.toLowerCase()!=="github.com")return false;
    if(uObj.username||uObj.password||(uObj.port&&uObj.port!=="443"))return false;
    return UPD_URL_PATHS.some(p=>uObj.pathname.startsWith(p));
  }catch(_){return false;}
}
function isSafeGithubProjectUrl(url,repo){
  if(typeof url!=="string"||!url||typeof repo!=="string"||!repo)return false;
  if(!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)||repo.includes(".."))return false;
  try{
    const uObj=new URL(url);
    if(uObj.protocol!=="https:"||uObj.hostname.toLowerCase()!=="github.com")return false;
    if(uObj.username||uObj.password||(uObj.port&&uObj.port!=="443"))return false;
    return uObj.pathname.startsWith("/"+repo+"/");
  }catch(_){return false;}
}
let updatesLoadedAt=0,lastUpdatesData=null,updatesCtrl=null,updatesGen=0;
const UPDATES_TTL_MS=900000;
function renderUpdates(data){
  const box=document.getElementById("updlist");
  const meta=document.getElementById("updmeta");
  if(!box)return;
  box.textContent="";
  if(meta)meta.textContent="";
  if(!data||typeof data!=="object"){
    box.appendChild(mkEl("div","sub","Не удалось получить информацию об обновлениях."));
    return;
  }
  if(!data.demo&&!data.never_checked)lastUpdatesData=data;
  const note="Установка обновления проекта выполняется из Telegram-бота.";
  if(data.demo===true){
    box.appendChild(mkEl("div","sub","Проверка обновлений отключена в демо-режиме."));
    if(meta)meta.textContent="Демо-режим: сетевые запросы отключены (нужен HTTPS). "+note;
    return;
  }
  if(data.never_checked===true){
    box.appendChild(mkEl("div","sub","Не проверялось. Нажмите «Проверить обновления»."));
    if(meta)meta.textContent=note;
    return;
  }
  if(data.project&&typeof data.project==="object"){
    const pr=data.project;
    const pst=String(pr.status||"unknown");
    const row=mkEl("div","upd-row");
    const main=mkEl("div","upd-main");
    const nm=mkEl("div","upd-name");
    nm.appendChild(mkEl("span","","Проект (Git)"));
    let bCls="badge gw",bTxt="Неизвестно";
    if(pst==="unconfigured"){bCls="badge gw";bTxt="Не настроен";}
    else if(pst==="up_to_date"){bCls="badge ok";bTxt="Актуально";}
    else if(pst==="update_available"){bCls="badge";bTxt="Есть обновление";}
    else if(pr.error){bCls="badge err";bTxt="Ошибка";}
    nm.appendChild(mkEl("span",bCls,bTxt));
    main.appendChild(nm);
    if(!pr.configured){
      main.appendChild(mkEl("div","sub",pr.error?String(pr.error):"Репозиторий проекта не настроен в параметрах бота."));
    }else{
      const isBr=pr.mode==="branch";
      const inst=isBr?(pr.installed_sha?String(pr.installed_sha).slice(0,12):"не определён"):(pr.installed_version||"не определена");
      const lat=isBr?(pr.latest_sha?String(pr.latest_sha).slice(0,12):"не получен"):(pr.latest_version||"не получена");
      main.appendChild(mkEl("div","upd-ver",inst+" → "+lat));
      if(pr.error)main.appendChild(mkEl("div","sub",String(pr.error)));
    }
    row.appendChild(main);
    const right=mkEl("div","upd-right");
    if(pr.published_at)right.appendChild(mkEl("span","sub",String(pr.published_at).slice(0,10)));
    if(pr.configured&&isSafeGithubProjectUrl(pr.url,pr.repo)){
      const a=document.createElement("a");
      a.className="upd-link";
      a.href=pr.url;
      a.target="_blank";
      a.rel="noopener noreferrer";
      a.textContent=pr.mode==="branch"?"Коммит":"Релиз";
      right.appendChild(a);
    }
    row.appendChild(right);
    box.appendChild(row);
  }
  for(const [k,defName] of [["adguard","AdGuard Home"],["xray","Xray-core"]]){
    const it=(data[k]&&typeof data[k]==="object")?data[k]:{};
    const st=String(it.status||"unknown");
    const row=mkEl("div","upd-row");
    const main=mkEl("div","upd-main");
    const nm=mkEl("div","upd-name");
    nm.appendChild(mkEl("span","",it.name||defName));
    let bCls="badge gw",bTxt="Неизвестно";
    if(st==="up_to_date"){bCls="badge ok";bTxt="Актуально";}
    else if(st==="update_available"){bCls="badge";bTxt="Есть обновление";}
    nm.appendChild(mkEl("span",bCls,bTxt));
    main.appendChild(nm);
    const inst=it.installed||"не определена";
    const lat=it.latest||"не получена";
    main.appendChild(mkEl("div","upd-ver",inst+" → "+lat));
    if(it.error)main.appendChild(mkEl("div","sub",String(it.error)));
    row.appendChild(main);
    const right=mkEl("div","upd-right");
    if(it.published_at)right.appendChild(mkEl("span","sub",String(it.published_at).slice(0,10)));
    if(isSafeGithubReleaseUrl(it.url)){
      const a=document.createElement("a");
      a.className="upd-link";
      a.href=it.url;
      a.target="_blank";
      a.rel="noopener noreferrer";
      a.textContent="О релизе";
      right.appendChild(a);
    }
    row.appendChild(right);
    box.appendChild(row);
  }
  if(meta){
    if(data.cooldown)meta.textContent="Повторная проверка доступна раз в 60 с (показан кэш). "+note;
    else if(data.stale)meta.textContent="Кэш устарел (старше 15 мин) — нажмите «Проверить обновления». "+note;
    else if(data.cached)meta.textContent="Данные из кэша (TTL 15 мин). "+note;
    else if(isNumVal(data.checked_at)&&Number(data.checked_at)>0){
      meta.textContent="Проверено: "+fmtTimeSec(new Date(Number(data.checked_at)*1000))+". "+note;
    }else{
      meta.textContent=note;
    }
  }
}
async function loadUpdates(force,btn){
  const box=document.getElementById("updlist");
  const meta=document.getElementById("updmeta");
  if(!box)return;
  if(!force&&updatesLoadedAt&&(Date.now()-updatesLoadedAt)<UPDATES_TTL_MS&&!isHttpDemo())return;
  if(force){
    if(isHttpDemo())return;
    const p=await getPin();
    if(!p)return;
    const savedBtnNodes=btn?cloneChildren(btn):null;
    if(btn){
      btn.disabled=true;
      btn.textContent="";
      btn.appendChild(makeSpinnerSvg());
      btn.appendChild(mkEl("span","","Проверка..."));
    }
    const showUpdErr=(msg)=>{
      if(lastUpdatesData){
        renderUpdates(lastUpdatesData);
        if(meta){
          meta.textContent=msg+" (показан предыдущий результат)";
          meta.style.color="var(--err)";
        }
        return;
      }
      box.textContent="";
      const er=mkEl("div","sub",msg);
      er.style.color="var(--err)";
      box.appendChild(er);
    };
    if(meta)meta.style.color="";
    if(!lastUpdatesData){
      box.textContent="";
      const ldRow=mkEl("div","log-empty");
      const ldWrap=mkEl("span","");
      ldWrap.style.display="inline-flex";
      ldWrap.style.alignItems="center";
      ldWrap.style.gap="7px";
      ldWrap.appendChild(makeSpinnerSvg());
      ldWrap.appendChild(mkEl("span","","Проверяю обновления..."));
      ldRow.appendChild(ldWrap);
      box.appendChild(ldRow);
    }else if(meta){
      meta.textContent="Проверяю обновления...";
    }
    try{
      const r=await fetchWithTimeout("/api/updates/check",{
        method:"POST",
        headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
        body:"{}"
      },35000);
      if(r.status===401){
        clearStoredPin();
        updatesLoadedAt=0;
        const msg="Неверный PIN — введите его заново.";
        box.textContent="";
        const wrap=mkEl("div","log-empty");
        const em=mkEl("span","",msg);
        em.style.color="var(--err)";
        wrap.appendChild(em);
        const pb=mkEl("button","mini-btn","Ввести PIN");
        pb.type="button";
        pb.addEventListener("click",()=>{openAuthModal().then(np=>{if(np){setReauthBar(false);loadUpdates(false);uh(true)}})});
        wrap.appendChild(pb);
        box.appendChild(wrap);
        toast("Неверный PIN","err");
        return;
      }
      let d=null;try{d=await r.json();}catch(_){}
      if(r.ok&&d&&d.ok){
        updatesLoadedAt=Date.now();
        if(meta)meta.style.color="";
        renderUpdates(d);
        toast(d.cooldown?"Показан кэш (повтор через 60 с)":"Проверка обновлений завершена",d.cooldown?"warn":"ok");
      }else{
        const errMsg=(d&&d.info)||("Ошибка HTTP "+r.status);
        showUpdErr(errMsg);
        toast(errMsg,r.status===409?"warn":"err");
      }
    }catch(_){
      const netMsg="Сбой сети при проверке обновлений.";
      showUpdErr(netMsg);
      toast(netMsg,"err");
    }finally{
      if(btn){
        btn.disabled=isHttpDemo();
        if(savedBtnNodes)restoreChildren(btn,savedBtnNodes);
      }
    }
    return;
  }
  if(updatesCtrl){try{updatesCtrl.abort()}catch(_){}updatesCtrl=null}
  const gen=++updatesGen;
  const ctrl=new AbortController();
  updatesCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),15000);
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const r=await fetch("/api/updates",{headers:hdrs,signal:ctrl.signal});
    if(gen!==updatesGen)return;
    if(r.status===401){
      updatesLoadedAt=0;
      box.textContent="";
      const wrap=mkEl("div","log-empty");
      wrap.appendChild(mkEl("span","","Для просмотра обновлений нужен PIN."));
      if(!isHttpDemo()){
        const pb=mkEl("button","mini-btn","Ввести PIN");
        pb.type="button";
        pb.addEventListener("click",()=>{openAuthModal().then(p=>{if(p){setReauthBar(false);loadUpdates(false);uh(true)}})});
        wrap.appendChild(pb);
      }
      box.appendChild(wrap);
      return;
    }
    let d=null;try{d=await r.json();}catch(_){}
    if(gen!==updatesGen)return;
    if(r.ok&&d&&d.ok){
      updatesLoadedAt=(d.never_checked||d.stale)?0:Date.now();
      if(meta)meta.style.color="";
      renderUpdates(d);
    }else if(!lastUpdatesData){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.info)||"Не удалось загрузить статус обновлений."));
    }
  }catch(e){
    if(gen!==updatesGen)return;
    if(!lastUpdatesData){
      box.textContent="";
      box.appendChild(mkEl("div","sub","Сбой сети при загрузке обновлений."));
    }
  }finally{
    clearTimeout(tOut);
    if(updatesCtrl===ctrl)updatesCtrl=null;
  }
}

let authResolver=null,authFocusTimer=null;
function openAuthModal(){
  if(isHttpDemo())return Promise.resolve(null);
  return new Promise(resolve=>{
    if(authFocusTimer){clearTimeout(authFocusTimer);authFocusTimer=null;}
    if(authResolver){const prev=authResolver;authResolver=null;prev(null);}
    authResolver=resolve;
    const m=document.getElementById("authmodal");
    const inp=document.getElementById("authinp");
    const err=document.getElementById("autherr");
    if(m&&!m.classList.contains("open"))saveModalTrigger("authmodal");
    if(err)err.textContent="";
    if(inp)inp.value="";
    if(m)m.classList.add("open");
    authFocusTimer=setTimeout(()=>{authFocusTimer=null;if(m&&m.classList.contains("open")&&inp)inp.focus()},30);
  });
}
function closeAuthModal(val){
  if(authFocusTimer){clearTimeout(authFocusTimer);authFocusTimer=null;}
  const m=document.getElementById("authmodal");
  const inp=document.getElementById("authinp");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  if(inp)inp.value="";
  if(wasOpen)restoreModalTrigger("authmodal");
  if(authResolver){const r=authResolver;authResolver=null;r(val||null)}
}
async function getPin(){
  if(isHttpDemo())return null;
  const p=readStoredPin();
  if(p)return p;
  return await openAuthModal();
}

function logoutPin(){
  clearStoredPin();
  if(sysLogCtrl){try{sysLogCtrl.abort()}catch(_){}sysLogCtrl=null}
  sysLogEntries=[];
  sysLogState="nopin";
  sysLogMsg="";
  renderSystemLogs();
  toast("PIN удалён","ok");
}
function confirmLogoutPin(){
  if(!readStoredPin())return;
  openConfirmModal({
    title:"Удалить сохранённый PIN?",
    text:"PIN будет удалён из этого браузера. Для управляющих действий и журнала его потребуется ввести снова.",
    confirmLabel:"Выйти",
    tone:"warn"
  }).then(ok=>{if(ok)logoutPin()});
}
let pinFocusTimer=null;
function openPinModal(){
  if(isHttpDemo())return;
  const el=document.getElementById("pinmodal"),err=document.getElementById("pinerr");
  if(!el)return;
  if(pinFocusTimer){clearTimeout(pinFocusTimer);pinFocusTimer=null;}
  if(!el.classList.contains("open"))saveModalTrigger("pinmodal");
  if(err)err.textContent="";
  for(const id of ["pincur","pinnew","pinrep"]){const x=document.getElementById(id);if(x)x.value=""}
  el.classList.add("open");
  pinFocusTimer=setTimeout(()=>{pinFocusTimer=null;const c=document.getElementById("pincur");if(el.classList.contains("open")&&c)c.focus()},30);
}
function closePinModal(){
  if(pinFocusTimer){clearTimeout(pinFocusTimer);pinFocusTimer=null;}
  const el=document.getElementById("pinmodal");
  const wasOpen=!!(el&&el.classList.contains("open"));
  if(el)el.classList.remove("open");
  for(const id of ["pincur","pinnew","pinrep"]){const x=document.getElementById(id);if(x)x.value=""}
  const err=document.getElementById("pinerr");if(err)err.textContent="";
  if(wasOpen)restoreModalTrigger("pinmodal");
}
function validatePinClient(v){
  if(typeof v!=="string"||v.length<4||v.length>32)return "Длина нового PIN должна быть от 4 до 32 символов.";
  if(!/^[\x21-\x7e]{4,32}$/.test(v)||/['"$`\\]/.test(v))return "Допустимы только латинские буквы, цифры и спецсимволы без пробелов, кавычек, $, ` и \\.";
  if(v.toLowerCase()==="your_pin_here")return "Этот шаблонный PIN запрещён — придумайте свой.";
  return "";
}
function submitPin(ev){
  ev.preventDefault();
  if(isHttpDemo()){closePinModal();return}
  const cur=document.getElementById("pincur").value;
  const nw=document.getElementById("pinnew").value;
  const rep=document.getElementById("pinrep").value;
  const err=document.getElementById("pinerr"),btn=document.getElementById("pinsave");
  if(!isAsciiPin(cur)){err.textContent="Текущий PIN должен содержать только латинские буквы, цифры и допустимые символы.";return}
  const vErr=validatePinClient(nw);
  if(vErr){err.textContent=vErr;return}
  if(nw!==rep){err.textContent="Новые PIN не совпадают.";return}
  err.textContent="";btn.disabled=true;btn.textContent="Сохранение...";
  fetchWithTimeout("/change_pin",{
    method:"POST",
    headers:{"X-Auth-Token":cur,"Content-Type":"application/json"},
    body:JSON.stringify({current_pin:cur,new_pin:nw})
  },10000).then(async r=>{
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d&&d.ok){
      saveStoredPin(nw);
      closePinModal();
      toast("PIN обновлён","ok");
      if(activeTab==="system")loadSystemLogs(false);
    }else if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      err.textContent="Слишком много попыток. Повторите через "+waitSec+" с.";
    }else{
      err.textContent=(d&&d.info)?d.info:(r.status===401?"Неверный текущий PIN.":"Ошибка смены PIN ("+r.status+")");
    }
  }).catch(()=>{err.textContent="Сбой сети"}).finally(()=>{btn.disabled=false;btn.textContent="Сохранить"});
}

async function fetchWithTimeout(url,opts,timeoutMs){
  const ctrl=new AbortController();
  const t=setTimeout(()=>ctrl.abort(),timeoutMs||10000);
  try{
    return await fetch(url,Object.assign({},opts||{},{signal:ctrl.signal}));
  }finally{
    clearTimeout(t);
  }
}

function cloneChildren(el){
  const arr=[];
  for(const c of el.childNodes)arr.push(c.cloneNode(true));
  return arr;
}
function restoreChildren(el,nodes){
  el.textContent="";
  for(const c of nodes)el.appendChild(c);
}

async function act(url,btn,opts){
  if(isHttpDemo()){toast("Режим просмотра: управление доступно по HTTPS","warn");return null}
  const cfg=opts||{};
  if(btn&&btn.disabled)return;
  const p=await getPin();
  if(!p)return;
  const savedNodes=btn?cloneChildren(btn):null;
  const mp=document.getElementById("modepill");
  const isXallReq=(url==="/xray_all");
  if(isXallReq&&mp)mp.disabled=true;
  if(btn){
    btn.disabled=true;
    btn.textContent="";
    btn.appendChild(makeSpinnerSvg());
    btn.appendChild(mkEl("span","","..."));
  }
  const hdrs={"X-Auth-Token":p};
  const fetchOpts={method:"POST",headers:hdrs};
  if(cfg.body!==undefined){
    hdrs["Content-Type"]="application/json";
    fetchOpts.body=JSON.stringify(cfg.body);
  }
  try{
    const r=await fetchWithTimeout(url,fetchOpts,cfg.timeout||75000);
    if(r.status===401){
      clearStoredPin();
      toast("Неверный PIN","err");
      return null;
    }
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok){
      const msgTxt=(d&&d.info)?d.info:(cfg.okText||"Готово");
      if(!cfg.silentMsg)toast(msgTxt,"ok");
      if(cfg.onOk)cfg.onOk(d);
      u();
      return d||{ok:true};
    }else{
      const errTxt=(d&&d.info)?d.info:("Ошибка HTTP "+r.status);
      toast(errTxt,(r.status===409||r.status===429)?"warn":"err");
      return null;
    }
  }catch(e){
    const isAbort=e&&e.name==="AbortError";
    const errTxt=isAbort?"Таймаут запроса":"Сбой сети";
    toast(errTxt,"err");
    return null;
  }finally{
    if(isXallReq&&mp)mp.disabled=isHttpDemo();
    if(btn){
      if(btn.id==="agresbtn")updateAgTimerUi();
      else btn.disabled=isHttpDemo();
      if((btn.id==="xallbtn"||btn.id==="p2pbtn")&&lastApiData)renderGateway(lastApiData);
      else if(savedNodes)restoreChildren(btn,savedNodes);
    }
  }
}

const PROBE_STORAGE_KEY="vpnpi_last_probe";
function saveLastProbe(res){
  try{
    if(res&&typeof res==="object"&&Array.isArray(res.results)){
      sessionStorage.setItem(PROBE_STORAGE_KEY,JSON.stringify(res));
    }
  }catch(_){}
}
function loadLastProbe(){
  try{
    const raw=sessionStorage.getItem(PROBE_STORAGE_KEY);
    if(!raw)return null;
    const obj=JSON.parse(raw);
    if(obj&&typeof obj==="object"&&Array.isArray(obj.results))return obj;
  }catch(_){}
  return null;
}

function applyProbeResult(res){
  lastProbe=res;
  saveLastProbe(res);
  renderProbeMap();
  const items=res.results||[];
  const okCnt=items.filter(x=>x.ok).length;
  const hasWarn=items.some(x=>x.ok&&(x.status==="warn"||x.code==="WARN"));
  const tot=items.length;
  if(!res.all_ok)toast("Связь: "+okCnt+"/"+tot+" ОК","warn");
  else if(hasWarn)toast("Связь: "+okCnt+"/"+tot+" (предупреждение)","warn");
  else toast("Связь: "+okCnt+"/"+tot+" ОК","ok");
}
async function runProbe(triggerBtn){
  const b1=document.getElementById("prbbtn"),b2=document.getElementById("prbbtn2");
  const btn=triggerBtn||b1;
  if(isHttpDemo()){
    if(btn&&btn.disabled)return null;
    const savedNodes=btn?cloneChildren(btn):null;
    if(b1)b1.disabled=true;
    if(b2)b2.disabled=true;
    if(btn){
      btn.textContent="";
      btn.appendChild(makeSpinnerSvg());
      btn.appendChild(mkEl("span","","..."));
    }
    try{
      const r=await fetchWithTimeout("/probe",{method:"POST"},15000);
      let j=null;try{j=await r.json()}catch(_){}
      if(r.ok&&j){
        applyProbeResult(j);
        return j;
      }
      const errTxt=(j&&j.info)?j.info:("Ошибка HTTP "+r.status);
      toast(errTxt,(r.status===409||r.status===429)?"warn":"err");
      return null;
    }catch(e){
      toast((e&&e.name==="AbortError")?"Таймаут запроса":"Сбой сети","err");
      return null;
    }finally{
      if(btn&&savedNodes)restoreChildren(btn,savedNodes);
      if(b1)b1.disabled=false;
      if(b2)b2.disabled=false;
    }
  }
  const d=await act("/probe",btn,{label:"Проверка связи",okText:"Проверка завершена",timeout:15000,silentMsg:true,onOk:applyProbeResult});
  if(b1&&b1!==btn)b1.disabled=false;
  if(b2&&b2!==btn)b2.disabled=false;
  return d;
}

const PROBE_SHORT={dns:"DNS",wg0:"WG",best:"AI",fast:"Fast",tg:"TG"};
const PROBE_REMOTE_IDS=new Set(["wg0","best","fast","tg"]);
function isProbeSlowMs(id,ms){
  if(!isNumVal(ms))return false;
  const thr=PROBE_REMOTE_IDS.has(String(id||""))?350:120;
  return Number(ms)>=thr;
}
let lastProbe=null;
function renderProbeMini(){
  const mini=document.getElementById("probemin");
  if(!mini)return;
  mini.textContent="";
  const byId={};
  const routeItems=[];
  if(lastProbe&&Array.isArray(lastProbe.results)){
    for(const r of lastProbe.results){
      byId[r.id]=r;
      if(String(r.id||"").startsWith("route_"))routeItems.push(r);
    }
  }
  for(const cid of ["dns","wg0","best","fast","tg"]){
    const r=byId[cid];
    let cls="pm-chip",dotCls="dot stale",msTxt="—";
    if(r){
      if(r.ok){
        const mv=isNumVal(r.ms)?Number(r.ms):0;
        const slowOrWarn=!!(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(cid,r.ms));
        cls+=slowOrWarn?" warn":" ok";
        dotCls="dot "+(slowOrWarn?"warn":"on");
        msTxt=isNumVal(r.ms)?Math.round(mv)+" мс":"OK";
      }else{
        cls+=" err";
        dotCls="dot off";
        msTxt="сбой";
      }
    }
    const chip=mkEl("button",cls);
    chip.type="button";
    const top=mkEl("span","pm-top");
    top.appendChild(mkEl("span",dotCls));
    top.appendChild(document.createTextNode(PROBE_SHORT[cid]||cid));
    chip.appendChild(top);
    chip.appendChild(mkEl("span","pm-ms",msTxt));
    chip.onclick=()=>{setTab("telemetry");const pc=document.getElementById("probecard");if(pc)pc.scrollIntoView({behavior:"smooth",block:"start"})};
    mini.appendChild(chip);
  }
  const rFail=routeItems.filter(x=>!x.ok).length;
  const rWarn=routeItems.filter(x=>x.ok&&(x.status==="warn"||x.code==="WARN")).length;
  const rOk=routeItems.length-rFail;
  const rTot=routeItems.length;
  let rCls="pm-chip",rDot="dot stale",rTxt="—";
  if(rTot>0){
    if(rFail>0){rCls+=" err";rDot="dot off";}
    else if(rWarn>0){rCls+=" warn";rDot="dot warn";}
    else{rCls+=" ok";rDot="dot on";}
    rTxt=rOk+"/"+rTot;
  }
  const rChip=mkEl("button",rCls);
  rChip.type="button";
  const rTop=mkEl("span","pm-top");
  rTop.appendChild(mkEl("span",rDot));
  rTop.appendChild(document.createTextNode("Маршр."));
  rChip.appendChild(rTop);
  rChip.appendChild(mkEl("span","pm-ms",rTxt));
  rChip.onclick=()=>{setTab("telemetry");const pc=document.getElementById("probecard");if(pc)pc.scrollIntoView({behavior:"smooth",block:"start"})};
  mini.appendChild(rChip);
}
function renderProbeMap(){
  renderProbeMini();
  const box=document.getElementById("probemap"),tsEl=document.getElementById("probets");
  if(!box)return;
  if(!lastProbe||!Array.isArray(lastProbe.results)){
    if(tsEl)tsEl.textContent="Не запускалась";
    return;
  }
  if(tsEl)tsEl.textContent="Проверено в "+fmtTimeSec(new Date((lastProbe.ts||Math.floor(Date.now()/1000))*1000));
  box.textContent="";
  let maxMs=50;
  for(const r of lastProbe.results){if(isNumVal(r.ms)&&Number(r.ms)>maxMs)maxMs=Number(r.ms)}
  for(const r of lastProbe.results){
    const isWarn=!!(r.ok&&(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(r.id,r.ms)));
    const row=mkEl("div","probe-row");
    const lbl=mkEl("div","probe-lbl");
    lbl.appendChild(mkEl("span","dot "+(!r.ok?"off":(isWarn?"warn":"on"))));
    lbl.appendChild(mkEl("span","",r.label||r.id));
    const ms=mkEl("div","probe-ms",isNumVal(r.ms)?Number(r.ms).toFixed(1)+" мс":"—");
    ms.style.color=!r.ok?"var(--err)":(isWarn?"var(--warn)":"var(--ok)");
    const det=mkEl("div","probe-detail",r.detail||(r.ok?"OK":"Сбой"));
    const bar=mkEl("div","probe-bar");
    const bf=mkEl("div","");
    const hasMs=isNumVal(r.ms);
    const pct=hasMs?Math.max(8,Math.min(100,(Number(r.ms)/maxMs)*100)):0;
    bf.style.width=pct.toFixed(1)+"%";
    bf.style.background=!r.ok?"var(--grad-err)":(isWarn?"var(--grad-warn)":"var(--grad-ok)");
    bar.appendChild(bf);
    row.appendChild(lbl);
    row.appendChild(ms);
    row.appendChild(det);
    row.appendChild(bar);
    box.appendChild(row);
  }
}

let agPauseUntil=0,agTimerIv=null;
function fmtCountdown(sec){
  const s=Math.max(0,Math.floor(sec));
  const m=Math.floor(s/60),r=s%60;
  return String(m).padStart(2,"0")+":"+String(r).padStart(2,"0");
}
function updateAgTimerUi(){
  const el=document.getElementById("agtimer");
  const resBtn=document.getElementById("agresbtn");
  const badge=document.getElementById("agbadge");
  const now=Date.now()/1000;
  const rem=agPauseUntil-now;
  if(rem>0){
    const txt="осталось "+fmtCountdown(rem);
    if(el)el.textContent=txt;
    if(resBtn)resBtn.disabled=false;
    if(badge){badge.className="badge";badge.textContent=fmtCountdown(rem)}
  }else{
    if(agTimerIv){clearInterval(agTimerIv);agTimerIv=null;}
    if(el)el.textContent="";
    if(agPauseUntil>0){
      agPauseUntil=0;
      u();
    }
    const agPaused=!!(lastApiData&&lastApiData.ag==="Пауза");
    if(resBtn)resBtn.disabled=isHttpDemo()||!agPaused;
    if(badge){badge.className="";badge.textContent=""}
  }
}
function ensureAgTimerLoop(){
  updateAgTimerUi();
  if(agPauseUntil>Date.now()/1000){
    if(!agTimerIv)agTimerIv=setInterval(updateAgTimerUi,1000);
  }else if(agTimerIv){
    clearInterval(agTimerIv);
    agTimerIv=null;
  }
}

let allDevices=[],devFilter="all",devQuery="";
function renderDevices(devs){
  if(Array.isArray(devs))allDevices=devs;
  const box=document.getElementById("devlist"),cnt=document.getElementById("devcnt");
  if(!box)return;
  const demo=isHttpDemo();
  const q=devQuery.trim().toLowerCase();
  const filtered=allDevices.filter(d=>{
    if(devFilter==="online"&&!d.online)return false;
    if(devFilter==="bypass"&&!d.bypass)return false;
    if(q){
      const hay=((d.name||"")+" "+(d.ip||"")+" "+(d.mac||"")).toLowerCase();
      if(!hay.includes(q))return false;
    }
    return true;
  });
  if(cnt)cnt.textContent=filtered.length+" / "+allDevices.length;
  box.textContent="";
  if(!filtered.length){
    box.appendChild(mkEl("div","sub",allDevices.length?"По фильтру ничего не найдено":"Устройств нет"));
    return;
  }
  for(const d of filtered){
    const row=mkEl("div","dev-row");
    const main=mkEl("div","dev-main");
    main.appendChild(mkEl("span","dot "+(d.online?"on":"stale")));
    const txt=mkEl("div","dev-txt");
    const nm=mkEl("div","dev-name");
    nm.appendChild(mkEl("span","",d.name||"Устройство"));
    if(d.is_gw){
      nm.appendChild(mkEl("span","badge gw","Шлюз"));
    }
    if(d.bypass){
      nm.appendChild(mkEl("span","badge","Мимо VPN"));
    }
    const chips=mkEl("div","dev-chips");
    if(d.ip){
      const ic=mkEl("button","copy-chip",d.ip);
      ic.type="button";
      ic.title="Нажмите, чтобы скопировать IP";
      ic.onclick=()=>copyText(d.ip,d.ip);
      chips.appendChild(ic);
    }
    if(d.mac){
      const mc=mkEl("button","copy-chip",d.mac);
      mc.type="button";
      mc.title="Нажмите, чтобы скопировать MAC";
      mc.onclick=()=>copyText(d.mac,d.mac);
      chips.appendChild(mc);
    }
    txt.appendChild(nm);
    txt.appendChild(chips);
    main.appendChild(txt);
    row.appendChild(main);

    if(demo){
      const swWrap=mkEl("div","sw-wrap");
      swWrap.appendChild(mkEl("span",d.bypass?"badge":"badge ok",d.bypass?"Мимо":"VPN"));
      row.appendChild(swWrap);
    }else if(d.mac){
      const swWrap=mkEl("div","sw-wrap");
      const canDisableOnly=(d.is_gw&&!d.bypass);
      swWrap.appendChild(mkEl("span","sw-lbl",d.is_gw&&d.bypass?"Снять":(d.bypass?"Мимо":"VPN")));
      const sw=mkEl("button","sw");
      sw.type="button";
      sw.setAttribute("role","switch");
      sw.setAttribute("aria-checked",d.bypass?"true":"false");
      sw.setAttribute("aria-label","Мимо VPN для "+(d.name||d.ip||"устройства"));
      if(canDisableOnly){
        sw.disabled=true;
        sw.title="Шлюз по умолчанию защищён от обхода VPN";
      }else{
        sw.onclick=()=>toggleBypass(d.mac,sw,sw.getAttribute("aria-checked")!=="true",!!d.is_gw);
      }
      swWrap.appendChild(sw);
      row.appendChild(swWrap);
    }
    box.appendChild(row);
  }
}

async function toggleBypass(mac,btn,nextVal,isGw){
  if(isHttpDemo())return;
  if(isGw&&nextVal){
    toast("Нельзя включить обход для шлюза","err");
    return;
  }
  const p=await getPin();
  if(!p)return;
  btn.disabled=true;
  try{
    const r=await fetchWithTimeout("/bypass",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:JSON.stringify({mac:mac,enable:nextVal})
    },12000);
    if(r.status===401){clearStoredPin();toast("Неверный PIN","err");return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d){
      btn.setAttribute("aria-checked",d.bypass?"true":"false");
      const txt=(d.bypass?"Мимо VPN: ":"Через VPN: ")+mac;
      toast(txt,"ok");
      u();
    }else{
      const err=(d&&d.info)?d.info:"Ошибка переключения";
      toast(err,"err");
    }
  }catch(_){
    toast("Сбой сети","err");
  }finally{
    btn.disabled=false;
  }
}

const SVC_LIST=[
  ["wg-quick@wg0","WireGuard (wg0)"],
  ["AdGuardHome","AdGuard"],
  ["xray-ai","Xray"],
  ["tg-bot","Telegram-бот"],
  ["pi-dash","Веб-панель"],
  ["tailscaled","Tailscale"]
];

function setLimBadge(el,txt,limited,okTxt){
  el.textContent="";
  el.appendChild(document.createTextNode(txt));
  if(limited){
    el.appendChild(mkEl("span","badge","лимит"));
  }else if(okTxt){
    el.appendChild(mkEl("span","badge ok",okTxt));
  }
}

let lastWgProfilesKey="";
function renderWgProfiles(active,profiles){
  const wrap=document.getElementById("wgprofwrap");
  if(!wrap)return;
  if(isHttpDemo()){wrap.style.display="none";wrap.textContent="";lastWgProfilesKey="";return}
  const list=Array.isArray(profiles)?profiles.filter(x=>typeof x==="string"&&x):[];
  const act=typeof active==="string"?active:"";
  const key=act+"|"+list.join(",");
  if(key===lastWgProfilesKey)return;
  lastWgProfilesKey=key;
  wrap.textContent="";
  if(!list.length){
    wrap.style.display="none";
    return;
  }
  wrap.style.display="flex";
  if(list.length===1){
    wrap.appendChild(mkEl("span","badge ok","Профиль: "+(act||list[0])));
    return;
  }
  const lbl=mkEl("span","sub","Профиль:");
  lbl.style.margin="0";
  const sel=mkEl("select","wgprof-sel");
  sel.id="wgprofsel";
  sel.setAttribute("aria-label","Профиль WireGuard");
  for(const name of list){
    const opt=mkEl("option","",name);
    opt.value=name;
    if(name===act)opt.selected=true;
    sel.appendChild(opt);
  }
  sel.onchange=()=>switchWgProfile(sel.value,sel,act);
  wrap.appendChild(lbl);
  wrap.appendChild(sel);
}

async function switchWgProfile(name,selEl,prevActive){
  if(isHttpDemo()){if(selEl)selEl.value=prevActive;return}
  if(!name||name===prevActive)return;
  const okConf=await openConfirmModal({
    title:"Сменить профиль WireGuard?",
    text:"Переключить WireGuard на профиль «"+name+"»? Туннель кратковременно переподключится.",
    confirmLabel:"Переключить",
    tone:"warn"
  });
  if(!okConf){
    if(selEl)selEl.value=prevActive;
    return;
  }
  const p=await getPin();
  if(!p){if(selEl)selEl.value=prevActive;return}
  if(selEl)selEl.disabled=true;
  try{
    const r=await fetchWithTimeout("/wg_profile",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:JSON.stringify({name:name})
    },95000);
    if(r.status===401){clearStoredPin();if(selEl)selEl.value=prevActive;toast("Неверный PIN","err");return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d&&d.ok){
      lastWgProfilesKey="";
      toast((d&&d.info)||("Профиль: "+name),"ok");
      u();
    }else{
      if(selEl)selEl.value=prevActive;
      toast((d&&d.info)||("Ошибка переключения ("+r.status+")"),"err");
    }
  }catch(_){
    if(selEl)selEl.value=prevActive;
    toast("Сбой сети при смене профиля","err");
  }finally{
    if(selEl)selEl.disabled=false;
  }
}

async function loadNetTop(btn){
  const box=document.getElementById("nettoplist");
  if(!box)return;
  if(isHttpDemo()){box.textContent="";box.appendChild(mkEl("div","sub","Доступно только по HTTPS (:443)."));return}
  const p=await getPin();
  if(!p)return;
  if(btn)btn.disabled=true;
  box.textContent="";
  box.appendChild(mkEl("div","sub","Загружаю топ..."));
  try{
    const r=await fetchWithTimeout("/api/net_top",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:"{}"
    },10000);
    if(r.status===401){clearStoredPin();box.textContent="";box.appendChild(mkEl("div","sub","Неверный PIN."));return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.status===403){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.error==="HTTPS Required")?"Доступно только по HTTPS (:443).":((d&&d.info)||"Доступ запрещён.")));
      return;
    }
    if(!r.ok||!d||!d.ok){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.info)||("Ошибка HTTP "+r.status)));
      return;
    }
    const items=Array.isArray(d.items)?d.items:[];
    box.textContent="";
    if(!items.length){
      box.appendChild(mkEl("div","sub","Активных LAN-сессий не обнаружено."));
      return;
    }
    for(const it of items){
      const row=mkEl("div","nettop-row");
      const left=mkEl("div","dev-name");
      left.appendChild(mkEl("span","",it.name||it.ip||"?"));
      if(it.ip&&it.name!==it.ip){
        const ic=mkEl("button","copy-chip",it.ip);
        ic.type="button";
        ic.title="Нажмите, чтобы скопировать IP";
        ic.onclick=()=>copyText(it.ip,it.ip);
        left.appendChild(ic);
      }
      if(it.bypass)left.appendChild(mkEl("span","badge","Мимо VPN"));
      const stats=mkEl("div","nettop-stats");
      stats.appendChild(mkEl("span","","Всего: "+(it.total||0)));
      stats.appendChild(mkEl("span","","TCP: "+(it.tcp||0)));
      stats.appendChild(mkEl("span","","UDP: "+(it.udp||0)));
      stats.appendChild(mkEl("span","","Прочие UDP: "+(it.nonstd||0)));
      if((it.p2p||0)>0)stats.appendChild(mkEl("span","nettop-p2p","P2P: "+it.p2p));
      row.appendChild(left);
      row.appendChild(stats);
      box.appendChild(row);
    }
  }catch(_){
    box.textContent="";
    box.appendChild(mkEl("div","sub","Сбой сети при загрузке топа."));
  }finally{
    if(btn)btn.disabled=false;
  }
}

function fmtWgHandshake(raw){
  const s=String(raw||"").trim();
  if(!s||s==="нет"||s.toLowerCase()==="(none)"||s.toLowerCase()==="none")return "нет данных";
  if(s.toLowerCase()==="now")return "только что";
  let out=s.replace(/\s+ago$/i,"");
  out=out.replace(/(\d+)\s+years?/ig,"$1г")
    .replace(/(\d+)\s+months?/ig,"$1мес")
    .replace(/(\d+)\s+weeks?/ig,"$1нед")
    .replace(/(\d+)\s+days?/ig,"$1д")
    .replace(/(\d+)\s+hours?/ig,"$1ч")
    .replace(/(\d+)\s+minutes?/ig,"$1м")
    .replace(/(\d+)\s+seconds?/ig,"$1с")
    .replace(/,\s*/g," ")
    .trim();
  return out.endsWith("назад")?out:out+" назад";
}
function fmtWgBytesRu(raw){
  const s=String(raw||"").trim();
  if(!s)return "0 Б";
  return s.replace(/\bPiB\b/g,"ПБ").replace(/\bTiB\b/g,"ТБ").replace(/\bGiB\b/g,"ГБ")
    .replace(/\bMiB\b/g,"МБ").replace(/\bKiB\b/g,"КБ")
    .replace(/\bPB\b/g,"ПБ").replace(/\bTB\b/g,"ТБ").replace(/\bGB\b/g,"ГБ")
    .replace(/\bMB\b/g,"МБ").replace(/\bKB\b/g,"КБ").replace(/\bB\b/g,"Б");
}
function renderGateway(d){
  const demo=isHttpDemo();
  const wg=d.wg_info||{};
  const wgs=document.getElementById("wgs");
  const wgdot=document.getElementById("wgdot");
  wgs.textContent=wg.active?"Активен":"Остановлен";
  wgs.style.color=wg.active?"var(--ok)":"var(--err)";
  if(wgdot)wgdot.className="dot "+(wg.active?"on":"off");
  document.getElementById("wgh").textContent="Связь с VPN: "+fmtWgHandshake(wg.handshake);
  document.getElementById("wgt").textContent="↓ "+fmtWgBytesRu(wg.rx_total||"0 B")+" · ↑ "+fmtWgBytesRu(wg.tx_total||"0 B");
  renderWgProfiles(d.wg_profile,d.wg_profiles);

  const p2pb=document.getElementById("p2pbtn");
  if(p2pb){
    const p2pOn=!!d.p2p_block;
    p2pb.className="actbtn wide "+(p2pOn?"p2p-on":"xall-off");
    p2pb.textContent="Блок торрентов: "+(p2pOn?"ВКЛ":"ВЫКЛ");
  }

  const xall=!!d.xray_all,xauto=!!d.xray_all_auto;
  const modeLabel=xall?(xauto?"Всё через Xray · авто":"Всё через Xray"):"Штатный (WG)";
  const modeShort=xall?(xauto?"Xray · АВТО":"Xray"):"WG";
  const pill=document.getElementById("modepill");
  if(pill){
    pill.textContent="";
    pill.appendChild(mkEl("span","mp-full",modeLabel));
    pill.appendChild(mkEl("span","mp-short",modeShort));
    pill.className="mode-pill"+(xall?" xall":"")+(demo?" demo-live":"");
    pill.setAttribute("aria-label",modeLabel);
  }
  const nm=document.getElementById("netmode");
  if(nm){
    nm.textContent=modeLabel;
    nm.className="badge "+(xall?"":"ok");
    nm.style.marginLeft="0";
  }
  const sysm=document.getElementById("sysmode");
  if(sysm)sysm.textContent=modeLabel;
  const xb=document.getElementById("xallbtn");
  if(xb){
    xb.className="actbtn wide "+(xall?"xall-on":"xall-off");
    xb.textContent=xall?(xauto?"Всё через Xray · АВТО (вернуть WG)":"Всё через Xray (вернуть WG)"):"Всё через Xray: ВЫКЛ";
  }

  const ai=d.ai||{};
  const aidot=document.getElementById("aidot");
  if(aidot)aidot.className="dot "+(ai.node?"on":"stale");
  const aiModeTxt=ai.mode==="best"?"Найденный":((!ai.mode||ai.mode==="unknown")?"не настроен":ai.mode);
  document.getElementById("aim").textContent="Режим: "+aiModeTxt;
  setLimBadge(document.getElementById("ain"),"Узел: "+(ai.node||"—"),!!ai.limited);

  const svcs=d.services||{};
  const fast=d.fast;
  const fastdot=document.getElementById("fastdot");
  const fastReady=!!(fast&&fast.exists===true&&fast.remark);
  const fastActive=fastReady&&!!svcs["xray-ai"];
  if(fastdot)fastdot.className="dot "+(fastActive?"on":(fastReady?"off":"stale"));
  const fastn=document.getElementById("fastn"),fasts=document.getElementById("fasts");
  if(fastReady){
    setLimBadge(fastn,fast.remark,!!fast.limited,fast.no_yt_ads?"без рекл. YT":"");
    const parts=[];
    if(isNumVal(fast.mbps))parts.push(Number(fast.mbps).toFixed(1)+" Мбит/с");
    if(isNumVal(fast.ms))parts.push(Math.round(Number(fast.ms))+" мс");
    fasts.textContent=parts.length?parts.join(" · "):"—";
  }else{
    fastn.textContent="не выбран (fallback на best)";
    fasts.textContent="—";
  }

  const tg=d.tg||{};
  const tgdot=document.getElementById("tgdot");
  if(tgdot)tgdot.className="dot "+((tg.mode==="wg0"||(tg.nodes&&tg.nodes.length))?"on":"stale");
  document.getElementById("tgm").textContent="Режим: "+(tg.mode==="wg0"?"Напрямую (wg0)":"Xray");
  const tgn=document.getElementById("tgn");
  const tgList=(tg.nodes&&tg.nodes.length)?tg.nodes.join(", "):"—";
  if(tg.mode==="wg0")setLimBadge(tgn,"Канал: wg0 напрямую",false);
  else setLimBadge(tgn,"Узлы: "+tgList,!!tg.limited);

  const sc=document.getElementById("svcs");
  sc.textContent="";
  for(const [unit,lbl] of SVC_LIST){
    const item=demo?mkEl("span","svc"):mkEl("button","svc svc-btn");
    if(!demo){
      item.type="button";
      item.title="Открыть журнал службы "+lbl;
      item.onclick=()=>{
        setTab("system");
        setLogUnit(unit,true);
      };
    }
    item.appendChild(mkEl("span","dot "+(svcs[unit]?"on":"off")));
    item.appendChild(document.createTextNode(lbl));
    sc.appendChild(item);
  }
  const pextLeg=document.getElementById("pextleg");
  if(pextLeg){
    const src=d.pext_src||(d.xray_all?"xray":(wg.active?"wg0":"direct"));
    pextLeg.textContent=src==="wg0"?"Внешний (wg0)":(src==="xray"?"Интернет (Xray)":"Интернет (прямой)");
  }
}

let histPts=[],histStep=30,curRange="1h",histCtrl=null;
const RANGE_LBL={"15m":"15 мин","1h":"1 ч","6h":"6 ч","24h":"24 ч"};
let hiddenSeries={h:{},s:{},p:{}};
let selIdx={h:-1,s:-1,p:-1};

function slicedPts(){
  return histPts;
}
function fmtStepLbl(sec){
  const s=Number(sec)||30;
  return s>=60?Math.round(s/60)+" мин":s+" с";
}
function setRange(rng){
  const norm=(rng==="15m"||rng==="1h"||rng==="6h"||rng==="24h")?rng:"1h";
  curRange=norm;
  selIdx={h:-1,s:-1,p:-1};
  document.querySelectorAll("[data-win] button").forEach(x=>x.classList.toggle("active",x.dataset.r===norm));
  uh(true);
}
function fmtTs(ts){
  const d=new Date(ts*1000);
  return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0");
}
function isNumVal(v){
  return v!==null&&v!==undefined&&v!==""&&typeof v!=="boolean"&&Number.isFinite(Number(v));
}
function ensureGrad(svg,id,color,topOp){
  let defs=svg.querySelector("defs");
  if(!defs){defs=svgEl("defs");svg.insertBefore(defs,svg.firstChild)}
  const g=svgEl("linearGradient",{id:id,x1:"0",y1:"0",x2:"0",y2:"1"});
  g.appendChild(svgEl("stop",{offset:"0%","stop-color":color,"stop-opacity":String(topOp)}));
  g.appendChild(svgEl("stop",{offset:"100%","stop-color":color,"stop-opacity":"0"}));
  defs.appendChild(g);
  return "url(#"+id+")";
}
function drawAreaSegs(svg,segs,B,gradUrl){
  for(const seg of segs){
    if(seg.length>=2){
      const x0=seg[0].split(",")[0];
      const x1=seg[seg.length-1].split(",")[0];
      svg.appendChild(svgEl("polygon",{points:x0+","+B+" "+seg.join(" ")+" "+x1+","+B,fill:gradUrl,stroke:"none"}));
    }
  }
}
function makeGlowDot(g,id,color,ring,r){
  g.appendChild(svgEl("circle",{id:id+"h",cx:0,cy:0,r:r+3.5,fill:color,opacity:0.22,visibility:"hidden"}));
  g.appendChild(svgEl("circle",{id:id,cx:0,cy:0,r:r,fill:color,stroke:ring,"stroke-width":1.4}));
}
function setGlowDot(cur,id,vis,x,y){
  const dot=cur.querySelector("#"+id),halo=cur.querySelector("#"+id+"h");
  if(vis){
    if(dot){dot.setAttribute("visibility","visible");dot.setAttribute("cx",x);dot.setAttribute("cy",y)}
    if(halo){halo.setAttribute("visibility","visible");halo.setAttribute("cx",x);halo.setAttribute("cy",y)}
  }else{
    if(dot)dot.setAttribute("visibility","hidden");
    if(halo)halo.setAttribute("visibility","hidden");
  }
}
function drawSegs(svg,segs,color,w,dash){
  for(const seg of segs){
    if(seg.length>=2){
      const attrs={points:seg.join(" "),fill:"none",stroke:color,"stroke-width":w,"stroke-linejoin":"round","stroke-linecap":"round"};
      if(dash)attrs["stroke-dasharray"]=dash;
      svg.appendChild(svgEl("polyline",attrs));
    }else if(seg.length===1){
      const [cx,cy]=seg[0].split(",");
      svg.appendChild(svgEl("circle",{cx:cx,cy:cy,r:2.6,fill:color}));
    }
  }
}
function addTimeLabels(svg,pts,xs){
  const n=pts.length;
  if(n<2)return;
  const y=176,fill=cssVar("--axis-txt");
  if(n===2){
    svg.appendChild(svgEl("text",{x:xs[0],y:y,"text-anchor":"start",fill:fill,"font-size":10},fmtTs(pts[0].ts)));
    svg.appendChild(svgEl("text",{x:xs[1],y:y,"text-anchor":"end",fill:fill,"font-size":10},fmtTs(pts[1].ts)));
    return;
  }
  const idxs=[0,Math.floor((n-1)/2),n-1],anchors=["start","middle","end"];
  for(let k=0;k<3;k++){
    const idx=idxs[k];
    svg.appendChild(svgEl("text",{x:xs[idx],y:y,"text-anchor":anchors[k],fill:fill,"font-size":10},fmtTs(pts[idx].ts)));
  }
}
function buildSeries(pts,L,W,T,H,key,yMin,yMax){
  const n=pts.length,arr=[],segs=[],span=Math.max(1e-6,yMax-yMin);
  let cur=[];
  for(let i=0;i<n;i++){
    const x=L+(W*i)/(n-1),v=pts[i][key];
    if(isNumVal(v)){
      const clamped=Math.min(yMax,Math.max(yMin,Number(v)));
      const y=T+H*(1-(clamped-yMin)/span);
      arr.push(y);cur.push(x.toFixed(1)+","+y.toFixed(1));
    }else{
      arr.push(null);if(cur.length){segs.push(cur);cur=[]}
    }
  }
  if(cur.length)segs.push(cur);
  return {ys:arr,segs:segs};
}

function updateChartTip(idx){
  const tip=document.getElementById("htip"),cur=document.getElementById("hcur");
  const pts=slicedPts("h");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=pts.length)idx=pts.length-1;
  selIdx.h=idx;
  const p=pts[idx];
  tip.textContent=fmtTs(p.ts)+" · T: "+(isNumVal(p.temp)?Number(p.temp).toFixed(1)+"°C":"н/д")+" · CPU: "+(isNumVal(p.cpu)?Number(p.cpu).toFixed(1)+"%":"н/д")+" · RAM: "+(isNumVal(p.ram)?Number(p.ram).toFixed(1)+"%":"н/д");
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["hcdot",cur._yCpu,"cpu"],["hrdot",cur._yRam,"ram"],["htdot",cur._yTmp,"temp"]]){
      setGlowDot(cur,id,!hiddenSeries.h[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderHistory(){
  const svg=document.getElementById("hchart"),hs=document.getElementById("hs");
  if(!svg||!hs)return;
  svg.textContent="";
  const pts=slicedPts("h");
  const n=pts.length;
  if(n===0){hs.textContent="Собираем историю... (точек: 0)"}
  else{
    const cpuPk=Math.max(...pts.map(p=>Number(p.cpu)||0));
    const rams=pts.map(p=>p.ram).filter(isNumVal).map(Number);
    const temps=pts.map(p=>p.temp).filter(isNumVal).map(Number);
    const rngTxt=RANGE_LBL[curRange]||curRange;
    hs.textContent=(n<2?"Собираем... · ":"")+"CPU пик: "+cpuPk.toFixed(0)+"% · RAM пик: "+(rams.length?Math.max(...rams).toFixed(1)+"%":"--")+" · Темп. пик: "+(temps.length?Math.max(...temps).toFixed(1)+" °C":"--")+" · "+rngTxt+" · "+n+" т. ("+fmtStepLbl(histStep)+")";
  }
  const L=36,R=564,T=12,B=158,W=R-L,H=B-T;
  const tempsAll=pts.map(p=>p.temp).filter(isNumVal).map(Number);
  const tMin=tempsAll.length?Math.min(30,Math.floor(Math.min(...tempsAll)/5)*5):30;
  let tMax=tempsAll.length?Math.max(80,Math.ceil(Math.max(...tempsAll)/5)*5):80;
  if(tMax<=tMin)tMax=tMin+50;
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt"),cTemp=cssVar("--orange"),cCpu=cssVar("--accent"),cRam=cssVar("--purple"),cWarn=cssVar("--warn");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:cTemp,"font-size":10},Math.round(tMax-(tMax-tMin)*i/4)+"°"));
    svg.appendChild(svgEl("text",{x:R+5,y:y+4,"text-anchor":"start",fill:axCol,"font-size":10},Math.round(100-i*25)+"%"));
  }
  const y60=T+H*(1-(60-tMin)/(tMax-tMin));
  if(y60>=T&&y60<=B){
    svg.appendChild(svgEl("line",{x1:L,y1:y60,x2:R,y2:y60,stroke:cWarn,"stroke-width":1,"stroke-dasharray":"4 3",opacity:0.75}));
    svg.appendChild(svgEl("text",{x:L+4,y:Math.max(T+10,y60-3),fill:cWarn,"font-size":10},"60°C"));
  }
  if(n<2){
    svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем историю..."));
    if(n===1)updateChartTip(0);
    return;
  }
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const sCpu=buildSeries(pts,L,W,T,H,"cpu",0,100);
  const sRam=buildSeries(pts,L,W,T,H,"ram",0,100);
  const sTmp=buildSeries(pts,L,W,T,H,"temp",tMin,tMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.h.cpu){
    drawAreaSegs(svg,sCpu.segs,B,ensureGrad(svg,"hg-cpu",cCpu,areaOp));
    drawSegs(svg,sCpu.segs,cCpu,2);
  }
  if(!hiddenSeries.h.ram){
    drawAreaSegs(svg,sRam.segs,B,ensureGrad(svg,"hg-ram",cRam,areaOp*0.72));
    drawSegs(svg,sRam.segs,cRam,2);
  }
  if(!hiddenSeries.h.temp){
    drawAreaSegs(svg,sTmp.segs,B,ensureGrad(svg,"hg-tmp",cTemp,areaOp*0.65));
    drawSegs(svg,sTmp.segs,cTemp,2.2);
  }
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"hcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"hcdot",cCpu,strokeDot,3.6);
  makeGlowDot(g,"hrdot",cRam,strokeDot,3.6);
  makeGlowDot(g,"htdot",cTemp,strokeDot,3.8);
  g._xs=xs;g._yCpu=sCpu.ys;g._yRam=sRam.ys;g._yTmp=sTmp.ys;
  svg.appendChild(g);
  updateChartTip(selIdx.h>=0&&selIdx.h<n?selIdx.h:n-1);
}

function updateSpeedTip(idx){
  const tip=document.getElementById("stip"),cur=document.getElementById("scur");
  const pts=slicedPts("s");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=pts.length)idx=pts.length-1;
  selIdx.s=idx;
  const p=pts[idx],fv=v=>isNumVal(v)?Number(v).toFixed(2):"н/д";
  tip.textContent=fmtTs(p.ts)+" · LAN "+fv(p.rx)+"↓/"+fv(p.tx)+"↑ · WG "+fv(p.vrx)+"↓/"+fv(p.vtx)+"↑ Мбит/с";
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["srd",cur._rx,"rx"],["std",cur._tx,"tx"],["svrd",cur._vrx,"vrx"],["svtd",cur._vtx,"vtx"]]){
      setGlowDot(cur,id,!hiddenSeries.s[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderSpeedChart(){
  const svg=document.getElementById("schart");
  if(!svg)return;
  svg.textContent="";
  const pts=slicedPts("s");
  const L=42,R=584,T=12,B=158,W=R-L,H=B-T;
  const all=[];
  for(const p of pts)for(const k of ["rx","tx","vrx","vtx"])if(!hiddenSeries.s[k]&&isNumVal(p[k]))all.push(Number(p[k]));
  const rawMax=all.length?Math.max(...all):1;
  const yMax=Math.max(1,rawMax<=5?Math.ceil(rawMax):Math.ceil(rawMax/5)*5);
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4,val=yMax*(1-i/4);
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:axCol,"font-size":10},val>=10?Math.round(val):val.toFixed(1)));
  }
  const n=pts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем скорость..."));if(n===1)updateSpeedTip(0);return}
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const cRx=cssVar("--green-line"),cTx=cssVar("--accent"),cVrx=cssVar("--ok"),cVtx=cssVar("--warn");
  const sRx=buildSeries(pts,L,W,T,H,"rx",0,yMax);
  const sTx=buildSeries(pts,L,W,T,H,"tx",0,yMax);
  const sVrx=buildSeries(pts,L,W,T,H,"vrx",0,yMax);
  const sVtx=buildSeries(pts,L,W,T,H,"vtx",0,yMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.s.rx){
    drawAreaSegs(svg,sRx.segs,B,ensureGrad(svg,"sg-rx",cRx,areaOp));
    drawSegs(svg,sRx.segs,cRx,2);
  }
  if(!hiddenSeries.s.tx){
    drawAreaSegs(svg,sTx.segs,B,ensureGrad(svg,"sg-tx",cTx,areaOp*0.75));
    drawSegs(svg,sTx.segs,cTx,1.8);
  }
  if(!hiddenSeries.s.vrx)drawSegs(svg,sVrx.segs,cVrx,1.8,"5 3");
  if(!hiddenSeries.s.vtx)drawSegs(svg,sVtx.segs,cVtx,1.8,"5 3");
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"scur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"srd",cRx,strokeDot,3.4);
  makeGlowDot(g,"std",cTx,strokeDot,3.2);
  makeGlowDot(g,"svrd",cVrx,strokeDot,3.2);
  makeGlowDot(g,"svtd",cVtx,strokeDot,3.2);
  g._xs=xs;g._rx=sRx.ys;g._tx=sTx.ys;g._vrx=sVrx.ys;g._vtx=sVtx.ys;
  svg.appendChild(g);
  updateSpeedTip(selIdx.s>=0&&selIdx.s<n?selIdx.s:n-1);
}

function updatePingTip(idx){
  const tip=document.getElementById("ptip"),cur=document.getElementById("pcur");
  const pts=slicedPts("p");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=pts.length)idx=pts.length-1;
  selIdx.p=idx;
  const p=pts[idx];
  const extLbl=(lastApiData&&lastApiData.pext_src==="wg0")?"Внешний (wg0)":((lastApiData&&(lastApiData.pext_src==="xray"||lastApiData.xray_all))?"Интернет (Xray)":"Интернет (прямой)");
  tip.textContent=fmtTs(p.ts)+" · Шлюз: "+(isNumVal(p.pgw)?Number(p.pgw).toFixed(1)+" мс":"потеря")+" · "+extLbl+": "+(isNumVal(p.pext)?Number(p.pext).toFixed(1)+" мс":"потеря");
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["pgdot",cur._gw,"pgw"],["pedot",cur._ext,"pext"]]){
      setGlowDot(cur,id,!hiddenSeries.p[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderPingChart(){
  const svg=document.getElementById("pchart"),ps=document.getElementById("ps");
  if(!svg||!ps)return;
  svg.textContent="";
  const pts=slicedPts("p");
  const gws=pts.map(p=>p.pgw).filter(isNumVal).map(Number);
  const exts=pts.map(p=>p.pext).filter(isNumVal).map(Number);
  if(!pts.length){ps.textContent="Ожидание замеров..."}
  else{
    const avg=a=>(a.reduce((x,y)=>x+y,0)/a.length).toFixed(1)+" мс";
    const gwTxt=gws.length?avg(gws):"100% потерь";
    const extTxt=exts.length?(avg(exts)+" (макс "+Math.max(...exts).toFixed(0)+" мс)"):"100% потерь / —";
    ps.textContent="Среднее: Шлюз "+gwTxt+" · Внешний "+extTxt;
  }
  const L=42,R=584,T=12,B=158,W=R-L,H=B-T;
  const all=(hiddenSeries.p.pgw?[]:gws).concat(hiddenSeries.p.pext?[]:exts);
  const rawMax=all.length?Math.max(...all):20;
  const yMax=Math.max(10,Math.ceil(rawMax/10)*10);
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:axCol,"font-size":10},Math.round(yMax*(1-i/4))));
  }
  const n=pts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем пинг..."));if(n===1)updatePingTip(0);return}
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const cGw=cssVar("--green-line"),cExt=cssVar("--purple");
  const sGw=buildSeries(pts,L,W,T,H,"pgw",0,yMax);
  const sExt=buildSeries(pts,L,W,T,H,"pext",0,yMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.p.pgw){
    drawAreaSegs(svg,sGw.segs,B,ensureGrad(svg,"pg-gw",cGw,areaOp*0.75));
    drawSegs(svg,sGw.segs,cGw,2);
  }
  if(!hiddenSeries.p.pext){
    drawAreaSegs(svg,sExt.segs,B,ensureGrad(svg,"pg-ext",cExt,areaOp));
    drawSegs(svg,sExt.segs,cExt,2.2);
  }
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"pcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"pgdot",cGw,strokeDot,3.5);
  makeGlowDot(g,"pedot",cExt,strokeDot,3.6);
  g._xs=xs;g._gw=sGw.ys;g._ext=sExt.ys;
  svg.appendChild(g);
  updatePingTip(selIdx.p>=0&&selIdx.p<n?selIdx.p:n-1);
}

function renderAllCharts(){
  renderHistory();
  renderSpeedChart();
  renderPingChart();
}

function bindChart(id,chartKey,L,R,cb){
  const svg=document.getElementById(id);if(!svg)return;
  function pick(clientX){
    const pts=slicedPts(chartKey);
    if(pts.length<2)return;
    const rect=svg.getBoundingClientRect();if(!rect.width)return;
    const vx=((clientX-rect.left)/rect.width)*600;
    const frac=Math.min(1,Math.max(0,(vx-L)/(R-L)));
    cb(Math.round(frac*(pts.length-1)));
  }
  svg.addEventListener("mousemove",e=>pick(e.clientX));
  svg.addEventListener("click",e=>pick(e.clientX));
  svg.addEventListener("touchstart",e=>{if(e.touches&&e.touches[0])pick(e.touches[0].clientX)},{passive:true});
}

let lastApiData=null,offlineStreak=0,tm=null,htm=null,pollCtrl=null,pollGen=0;
function setConnState(online,errDetail){
  const dot=document.getElementById("conndot"),bar=document.getElementById("offlinebar"),txt=document.getElementById("offlinetxt"),rb=document.getElementById("reauthbtn");
  if(rb)rb.style.display="none";
  if(online){
    offlineStreak=0;
    if(dot)dot.className="dot on";
    if(bar)bar.classList.remove("show");
  }else{
    offlineStreak++;
    if(dot)dot.className="dot off";
    if(bar)bar.classList.add("show");
    if(txt)txt.textContent="Нет связи с сервером pi-dash ("+(errDetail||"сетевая ошибка")+"). Повтор...";
  }
}

function setReauthBar(show){
  const bar=document.getElementById("offlinebar"),txt=document.getElementById("offlinetxt"),rb=document.getElementById("reauthbtn");
  if(show){
    if(bar)bar.classList.add("show");
    if(txt)txt.textContent="Для загрузки данных нужен PIN.";
    if(rb)rb.style.display="";
  }else{
    if(rb)rb.style.display="none";
    if(bar&&offlineStreak===0)bar.classList.remove("show");
  }
}

async function promptGetAuth(hadPin){
  if(isHttpDemo())return;
  if(hadPin)clearStoredPin();
  if(tm){clearTimeout(tm);tm=null}
  if(htm){clearTimeout(htm);htm=null}
  if(authPromptActive)return;
  authPromptActive=true;
  try{
    const p=await openAuthModal();
    if(p){setReauthBar(false);u();uh(true);}
    else{setReauthBar(true);}
  }finally{
    authPromptActive=false;
  }
}

function parseRetryAfterSec(resp,fallback){
  const raw=resp&&resp.headers?resp.headers.get("Retry-After"):"";
  const n=Number.parseInt(String(raw||"").trim(),10);
  if(Number.isFinite(n)&&n>0)return Math.min(300,Math.max(1,n));
  return fallback;
}
function applyApiSnapshot(d){
  lastApiData=d;
  applyHttpDemoUi(d.http_demo===true);
  setConnState(true);
  for(const k of ["cpu","mu","mt","ag","pw","cn","ru","up","vrx","vtx","rx","tx"]){
    const el=document.getElementById(k);if(el)el.textContent=d[k];
  }
  const tEl=document.getElementById("t");
  if(tEl){
    if(isNumVal(d.t)){
      const tv=Number(d.t);
      tEl.textContent=tv.toFixed(1)+" °C";
      tEl.style.color=tv<60?"var(--ok)":(tv<=70?"var(--warn)":"var(--err)");
    }else{
      tEl.textContent="н/д";
      tEl.style.color="var(--text-muted)";
    }
  }
  const mpEl=document.getElementById("mp");
  if(mpEl)mpEl.textContent=Number(d.mp||0).toFixed(1)+"%";
  const upHdr=document.getElementById("uphdr");if(upHdr)upHdr.textContent=d.up||"--";
  const syspw=document.getElementById("syspw");if(syspw)syspw.textContent=d.pw||"--";
  const sysru=document.getElementById("sysru");
  if(sysru){
    const rh=d.ru_health;
    if(rh&&typeof rh==="object"){
      sysru.textContent=(d.ru||"0")+(rh.age_txt?" · "+rh.age_txt:"");
      sysru.style.color=rh.ok?"":"var(--warn)";
      sysru.title="Статус ru.zone: "+(rh.status||"—");
    }else{
      sysru.textContent=d.ru||"0";
      sysru.style.color="";
      sysru.title="";
    }
  }
  const diskv=document.getElementById("diskv"),diskb=document.getElementById("diskb"),disks=document.getElementById("disks");
  const dk=d.disk;
  if(dk&&typeof dk==="object"&&isNumVal(dk.total_gb)&&isNumVal(dk.used_gb)){
    const fp=isNumVal(dk.free_pct)?Number(dk.free_pct):0;
    const up=isNumVal(dk.used_pct)?Number(dk.used_pct):Math.max(0,100-fp);
    if(diskv)diskv.textContent=Number(dk.used_gb).toFixed(1)+" / "+Number(dk.total_gb).toFixed(1)+" ГБ";
    if(diskb){
      diskb.style.width=Math.min(100,Math.max(0,up))+"%";
      diskb.className="fill"+(fp<15?" err":(fp<25?" warn":""));
    }
    if(disks){
      disks.textContent="Свободно: "+Number(dk.free_gb).toFixed(1)+" ГБ ("+fp.toFixed(1)+"%)";
      disks.style.color=fp<15?"var(--err)":(fp<25?"var(--warn)":"");
    }
  }else{
    if(diskv)diskv.textContent="-- / -- ГБ";
    if(diskb){diskb.style.width="0%";diskb.className="fill"}
    if(disks){disks.textContent="Свободно: -- ГБ (--%)";disks.style.color=""}
  }
  const syscn=document.getElementById("syscn");if(syscn)syscn.textContent=d.cn||"0";
  const ls=document.getElementById("lastsync");if(ls)ls.textContent=fmtTimeSec(new Date());

  const cb=document.getElementById("cb");
  if(cb){
    const cv=Math.min(100,Math.max(0,Number(d.cpu)||0));
    cb.style.width=cv+"%";
    cb.className="fill"+(cv>85?" err":(cv>65?" warn":""));
  }
  const mv=Math.min(100,Math.max(0,Number(d.mp)||0));
  const memCls="fill"+(mv>85?" err":(mv>70?" warn":""));
  const mb=document.getElementById("mb");
  if(mb){
    mb.style.width=mv+"%";
    mb.className=memCls;
  }
  const hasSwapNum=isNumVal(d.st);
  const hasSwap=hasSwapNum&&Number(d.st)>0;
  const ramlbl=document.getElementById("ramlbl");
  if(ramlbl)ramlbl.textContent=(hasSwapNum&&!hasSwap)?"RAM":"RAM / ZRAM";
  const mr=document.getElementById("memr"),mrb=document.getElementById("memrb"),mrs=document.getElementById("memrs");
  if(mr)mr.textContent=d.mu+" / "+d.mt+" МБ ("+Number(d.mp||0).toFixed(1)+"%)";
  if(mrb){mrb.style.width=mv+"%";mrb.className=memCls;}
  if(mrs)mrs.textContent="Доступно: "+(isNumVal(d.ma)?d.ma:"--")+" МБ";
  const swaplbl=document.getElementById("swaplbl"),swapbar=document.getElementById("swapbar");
  const ms=document.getElementById("mems"),msb=document.getElementById("memsb"),mss=document.getElementById("memss");
  if(hasSwapNum&&!hasSwap){
    if(swaplbl)swaplbl.textContent="Swap";
    if(ms)ms.textContent="отключён";
    if(swapbar)swapbar.style.display="none";
    if(msb)msb.style.width="0%";
    if(mss)mss.textContent="Файл подкачки / ZRAM не используется";
  }else{
    if(swaplbl)swaplbl.textContent="ZRAM / Swap";
    if(ms)ms.textContent=(isNumVal(d.su)?d.su:"--")+" / "+(hasSwapNum?d.st:"--")+" МБ";
    if(swapbar)swapbar.style.display="";
    if(msb)msb.style.width=Math.min(100,Math.max(0,Number(d.sp)||0))+"%";
    if(mss)mss.textContent="Использовано: "+(isNumVal(d.sp)?Number(d.sp).toFixed(1):"--")+"%";
  }

  const pg=document.getElementById("pgwl"),pe=document.getElementById("pextl");
  if(pg)pg.textContent=isNumVal(d.pgw)?Number(d.pgw).toFixed(0):"--";
  if(pe)pe.textContent=isNumVal(d.pext)?Number(d.pext).toFixed(0):"--";

  const nextPause=Number(d.ag_pause_until)||0;
  agPauseUntil=(nextPause>Date.now()/1000)?nextPause:0;
  ensureAgTimerLoop();

  const agEl=document.getElementById("ag");
  if(agEl){
    if(agPauseUntil>Date.now()/1000&&d.ag!=="Остановлен")agEl.textContent="Пауза";
    agEl.style.color=(agEl.textContent==="Активен")?"var(--ok)":((agEl.textContent==="Пауза"||agEl.textContent==="Неизвестно")?"var(--warn)":"var(--err)");
  }

  renderGateway(d);
  renderDevices(d.devices||[],d.devices_summary);
}
async function u(){
  if(tm){clearTimeout(tm);tm=null}
  if(document.hidden===true)return;
  if(pollCtrl){try{pollCtrl.abort()}catch(_){}pollCtrl=null}
  const gen=++pollGen;
  const ctrl=new AbortController();
  pollCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),8000);
  let nextDelayMs=4000;
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const resp=await fetch("/api",{headers:hdrs,signal:ctrl.signal});
    if(gen!==pollGen)return;
    if(resp.status===401){
      if(isHttpDemo())return;
      let d401=null;try{d401=await resp.json()}catch(_){}
      if(gen!==pollGen)return;
      if(d401&&d401.auth_required){
        httpDemoMode=false;
        serverDemoChecked=true;
        if(!curPin&&readStoredPin()){u();uh(true);return;}
        promptGetAuth(!!curPin);
        return;
      }
      throw new Error("HTTP 401");
    }
    if(resp.status===429){
      const waitSec=parseRetryAfterSec(resp,15);
      nextDelayMs=waitSec*1000;
      setConnState(false,"HTTP 429, повтор через "+waitSec+" с");
      return;
    }
    if(!resp.ok)throw new Error("HTTP "+resp.status);
    const d=await resp.json();
    if(gen!==pollGen)return;
    serverDemoChecked=true;
    applyApiSnapshot(d);
  }catch(e){
    if(gen!==pollGen)return;
    const msg=(e&&e.name==="AbortError")?"таймаут":(e&&e.message?e.message:"сбой сети");
    setConnState(false,msg);
  }finally{
    clearTimeout(tOut);
    if(pollCtrl===ctrl)pollCtrl=null;
  }
  if(gen===pollGen&&document.hidden!==true){
    if(tm){clearTimeout(tm);tm=null}
    tm=setTimeout(u,nextDelayMs);
  }
}

async function uh(force){
  if(htm){clearTimeout(htm);htm=null}
  if(document.hidden===true)return;
  if(histCtrl){try{histCtrl.abort()}catch(_){}histCtrl=null}
  const reqRng=curRange;
  const ctrl=new AbortController();
  histCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),10000);
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const resp=await fetch("/api/history?range="+encodeURIComponent(reqRng),{headers:hdrs,signal:ctrl.signal});
    if(resp.status===401){
      if(isHttpDemo())return;
      let d401=null;try{d401=await resp.json()}catch(_){}
      if(d401&&d401.auth_required){
        httpDemoMode=false;
        serverDemoChecked=true;
        if(!curPin&&readStoredPin()){uh(true);return;}
        promptGetAuth(!!curPin);
        return;
      }
      throw new Error("HTTP 401");
    }
    if(!resp.ok)throw new Error("HTTP "+resp.status);
    const r=await resp.json();
    if(histCtrl!==ctrl||reqRng!==curRange)return;
    if(Array.isArray(r.points)){
      histStep=Number(r.step_sec||r.step)||30;
      histPts=r.points;
      renderAllCharts();
    }
  }catch(e){
    if(e&&e.name==="AbortError"&&histCtrl!==ctrl)return;
    const msg=(e&&e.name==="AbortError")?"таймаут":(e&&e.message?e.message:"сбой сети");
    if(force)toast("История ("+(RANGE_LBL[reqRng]||reqRng)+"): "+msg,"err");
  }finally{
    clearTimeout(tOut);
    if(histCtrl===ctrl)histCtrl=null;
  }
  if(document.hidden!==true)htm=setTimeout(uh,30000);
}

function exportSnapshot(){
  const snap={
    exported_at:new Date().toISOString(),
    api:lastApiData||null,
    history:{step:histStep,points:histPts},
    probe:lastProbe||null,
    system_log:sysLogEntries.slice()
  };
  try{
    const blob=new Blob([JSON.stringify(snap,null,2)],{type:"application/json;charset=utf-8"});
    const url=URL.createObjectURL(blob);
    const a=document.createElement("a");
    a.href=url;
    a.download="vpnpi-snapshot-"+Math.floor(Date.now()/1000)+".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    toast("Снимок JSON скачан","ok");
  }catch(_){
    toast("Не удалось экспортировать JSON","err");
  }
}

/* Command Palette */
const CMD_ITEMS=[
  {id:"t-ov",label:"Перейти: Обзор",grp:"Раздел",run:()=>setTab("overview")},
  {id:"t-tl",label:"Перейти: Телеметрия",grp:"Раздел",run:()=>setTab("telemetry")},
  {id:"t-dv",label:"Перейти: Устройства",grp:"Раздел",run:()=>setTab("devices")},
  {id:"t-sy",label:"Перейти: Система",grp:"Раздел",run:()=>setTab("system")},
  {id:"theme",label:"Переключить тему (тёмная / светлая)",grp:"Вид",run:toggleTheme},
  {id:"r-15m",label:"Диапазон графиков: 15м",grp:"Графики",run:()=>setRange("15m")},
  {id:"r-1h",label:"Диапазон графиков: 1ч",grp:"Графики",run:()=>setRange("1h")},
  {id:"r-6h",label:"Диапазон графиков: 6ч",grp:"Графики",run:()=>setRange("6h")},
  {id:"r-24h",label:"Диапазон графиков: 24ч",grp:"Графики",run:()=>setRange("24h")},
  {id:"probe",label:"Проверка связи",grp:"Диагностика",run:()=>runProbe(document.getElementById("prbbtn2"))},
  {id:"xall",label:"Переключить «Всё через Xray»",grp:"Управление",run:()=>confirmToggleXrayAll(document.getElementById("xallbtn"))},
  {id:"p2p",label:"Блокировка торрентов на wg0",grp:"Управление",run:()=>toggleP2pBlock(document.getElementById("p2pbtn"))},
  {id:"nettop",label:"Показать кто шумит в сети",grp:"Устройства",run:()=>{setTab("devices");loadNetTop(document.getElementById("nettopbtn"))}},
  {id:"rst",label:"Перезапустить WireGuard (wg0)",grp:"Управление",run:()=>restartServiceConfirm("wg-quick@wg0",document.querySelector('.svc-rst-btn[data-svc="wg-quick@wg0"]'))},
  {id:"dns",label:"Сброс DNS (AdGuard)",grp:"Управление",run:()=>act("/dns",document.getElementById("dnsbtn"),{label:"Сброс DNS",okText:"AdGuard перезапускается..."})},
  {id:"rt",label:"Обновить маршруты (vpn-route.sh)",grp:"Управление",run:()=>act("/routes",document.getElementById("rtbtn"),{label:"Маршруты",okText:"Маршруты обновляются..."})},
  {id:"upd",label:"Проверить обновления компонентов",grp:"Управление",run:()=>{setTab("system");loadUpdates(true,document.getElementById("updcheckbtn"))}},
  {id:"reboot",label:"Перезагрузить шлюз",grp:"Управление",run:()=>rebootSystemConfirm(document.getElementById("rebootbtn"))},
  {id:"ag15",label:"Пауза AdGuard на 15 мин",grp:"AdGuard",run:()=>pauseAg(15)},
  {id:"ag30",label:"Пауза AdGuard на 30 мин",grp:"AdGuard",run:()=>pauseAg(30)},
  {id:"ag60",label:"Пауза AdGuard на 1 час",grp:"AdGuard",run:()=>pauseAg(60)},
  {id:"ag0",label:"Возобновить защиту AdGuard",grp:"AdGuard",run:()=>pauseAg(0)},
  {id:"exp",label:"Снимок отладки (JSON)",grp:"Система",run:exportSnapshot},
  {id:"pin",label:"Сменить PIN",grp:"Доступ",run:openPinModal},
  {id:"out",label:"Выйти (удалить PIN из браузера)",grp:"Доступ",run:confirmLogoutPin}
];
let cmdOpen=false,cmdFiltered=[],cmdSel=0,cmdFocusTimer=null;
function openCmd(){
  closeLogUnitMenu(false);
  const m=document.getElementById("cmdmodal"),inp=document.getElementById("cmdinp");
  if(!m||!inp)return;
  if(cmdFocusTimer){clearTimeout(cmdFocusTimer);cmdFocusTimer=null;}
  if(!m.classList.contains("open"))saveModalTrigger("cmdmodal");
  cmdOpen=true;
  inp.value="";
  m.classList.add("open");
  renderCmd("");
  cmdFocusTimer=setTimeout(()=>{cmdFocusTimer=null;if(cmdOpen)inp.focus()},20);
}
function closeCmd(restoreFocus){
  if(cmdFocusTimer){clearTimeout(cmdFocusTimer);cmdFocusTimer=null;}
  const m=document.getElementById("cmdmodal");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  cmdOpen=false;
  if(wasOpen&&restoreFocus!==false)restoreModalTrigger("cmdmodal");
}
function runFromCmd(fn){
  const trig=modalTriggers["cmdmodal"];
  closeCmd(false);
  modalTriggers["cmdmodal"]=null;
  if(trig&&trig.isConnected&&!trig.disabled&&typeof trig.focus==="function"){
    try{trig.focus()}catch(_){}
  }else if(document.activeElement&&document.activeElement.id==="cmdinp"){
    try{document.activeElement.blur()}catch(_){}
  }
  fn();
}
function renderCmd(q){
  const box=document.getElementById("cmdlist");if(!box)return;
  const s=(q||"").trim().toLowerCase();
  const demo=isHttpDemo();
  const allowedGrps=new Set(["Раздел","Вид","Графики","Диагностика"]);
  cmdFiltered=CMD_ITEMS.filter(it=>(!demo||allowedGrps.has(it.grp))&&(!s||it.label.toLowerCase().includes(s)||it.grp.toLowerCase().includes(s)));
  if(cmdSel>=cmdFiltered.length)cmdSel=0;
  box.textContent="";
  if(!cmdFiltered.length){
    box.appendChild(mkEl("div","sub","Команды не найдены"));
    return;
  }
  cmdFiltered.forEach((it,idx)=>{
    const b=mkEl("button","cmd-item"+(idx===cmdSel?" sel":""));
    b.type="button";
    b.appendChild(mkEl("span","cmd-item-l",it.label));
    b.appendChild(mkEl("span","cmd-grp",it.grp));
    b.onclick=()=>{runFromCmd(it.run)};
    box.appendChild(b);
  });
  const selEl=box.querySelector(".cmd-item.sel");
  if(selEl&&typeof selEl.scrollIntoView==="function")selEl.scrollIntoView({block:"nearest"});
}

async function pauseAg(minutes,btn){
  const d=await act("/ag_pause",btn,{
    label:"Пауза AdGuard",
    body:{minutes:minutes},
    timeout:45000,
    onOk:res=>{
      const u_ts=Number(res&&res.ag_pause_until)||0;
      agPauseUntil=(u_ts>Date.now()/1000)?u_ts:0;
      ensureAgTimerLoop();
    }
  });
  return d;
}

/* Wire events */
document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>setTab(b.dataset.tab)));
document.querySelectorAll("[data-win] button").forEach(b=>{
  b.addEventListener("click",()=>setRange(b.dataset.r));
});
document.querySelectorAll(".leg-btn[data-chart]").forEach(b=>{
  b.addEventListener("click",()=>{
    const ck=b.dataset.chart,sk=b.dataset.key;
    hiddenSeries[ck][sk]=!hiddenSeries[ck][sk];
    b.classList.toggle("off",!!hiddenSeries[ck][sk]);
    if(ck==="h")renderHistory();
    else if(ck==="s")renderSpeedChart();
    else if(ck==="p")renderPingChart();
  });
});
document.querySelectorAll("[data-agp]").forEach(b=>{
  b.addEventListener("click",()=>pauseAg(Number(b.dataset.agp),b));
});
document.getElementById("modepill").addEventListener("click",()=>{
  confirmToggleXrayAll(document.getElementById("xallbtn"));
});
document.getElementById("xallbtn").addEventListener("click",function(){confirmToggleXrayAll(this)});
document.getElementById("confirm-ok").addEventListener("click",()=>closeConfirmModal(true));
document.getElementById("confirm-cancel").addEventListener("click",()=>closeConfirmModal(false));
document.getElementById("confirm-modal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeConfirmModal(false)});
document.querySelectorAll(".svc-rst-btn").forEach(b=>{
  b.addEventListener("click",()=>restartServiceConfirm(b.dataset.svc||"",b));
});
document.getElementById("rebootbtn").addEventListener("click",function(){rebootSystemConfirm(this)});
document.getElementById("updcheckbtn").addEventListener("click",function(){loadUpdates(true,this)});
document.getElementById("p2pbtn").addEventListener("click",function(){toggleP2pBlock(this)});
document.getElementById("nettopbtn").addEventListener("click",function(){loadNetTop(this)});
document.getElementById("dnsbtn").addEventListener("click",function(){act("/dns",this,{label:"Сброс DNS",okText:"AdGuard перезапускается..."})});
document.getElementById("rtbtn").addEventListener("click",function(){act("/routes",this,{label:"Маршруты",okText:"Маршруты обновляются..."})});
document.getElementById("prbbtn").addEventListener("click",function(){runProbe(this)});
document.getElementById("prbbtn2").addEventListener("click",function(){runProbe(this)});
document.getElementById("themebtn").addEventListener("click",toggleTheme);
document.getElementById("cmdbtn").addEventListener("click",openCmd);
document.getElementById("reauthbtn").addEventListener("click",()=>{setReauthBar(false);promptGetAuth(false)});
document.getElementById("authbtn").addEventListener("click",()=>{
  if(readStoredPin()){
    confirmLogoutPin();
  }else{
    openAuthModal().then(p=>{if(p){setReauthBar(false);if(activeTab==="system"){loadSystemLogs(false);loadUpdates(false)}u();uh(true)}});
  }
});
document.getElementById("openpinbtn").addEventListener("click",openPinModal);
document.getElementById("logoutbtn").addEventListener("click",confirmLogoutPin);
document.getElementById("expbtn").addEventListener("click",exportSnapshot);
document.getElementById("logrefbtn").addEventListener("click",()=>{loadSystemLogs(true)});
function getLogUnitOpts(){
  return Array.from(document.querySelectorAll("#logunitmenu .log-dd-opt"));
}
function closeLogUnitMenu(restoreFocus){
  const dd=document.getElementById("logunit");
  const btn=document.getElementById("logunitbtn");
  const menu=document.getElementById("logunitmenu");
  if(!dd||!btn||!menu)return;
  if(menu.hidden)return;
  menu.hidden=true;
  menu.classList.remove("align-right");
  dd.classList.remove("open");
  const lc=dd.closest(".card");
  if(lc)lc.classList.remove("dd-open");
  const sb=dd.closest(".sys-bottom");
  if(sb)sb.classList.remove("dd-open");
  btn.setAttribute("aria-expanded","false");
  if(restoreFocus)btn.focus();
}
function openLogUnitMenu(focusLast){
  const dd=document.getElementById("logunit");
  const btn=document.getElementById("logunitbtn");
  const menu=document.getElementById("logunitmenu");
  if(!dd||!btn||!menu||btn.disabled)return;
  menu.classList.remove("align-right");
  menu.hidden=false;
  dd.classList.add("open");
  const lc=dd.closest(".card");
  if(lc)lc.classList.add("dd-open");
  const sb=dd.closest(".sys-bottom");
  if(sb)sb.classList.add("dd-open");
  if(typeof menu.getBoundingClientRect==="function"&&menu.getBoundingClientRect().right>(window.innerWidth||360)-12){
    menu.classList.add("align-right");
  }
  btn.setAttribute("aria-expanded","true");
  const opts=getLogUnitOpts();
  const target=focusLast?opts[opts.length-1]:(opts.find(o=>o.dataset.val===logUnit)||opts[0]);
  if(target)target.focus();
}
function setLogUnit(unit,doLoad){
  const opts=getLogUnitOpts();
  const next=opts.some(o=>o.dataset.val===unit)?unit:"all";
  logUnit=next;
  const lbl=document.getElementById("logunitlbl");
  opts.forEach(o=>{
    const sel=(o.dataset.val===next);
    o.classList.toggle("active",sel);
    o.setAttribute("aria-selected",sel?"true":"false");
    if(sel&&lbl)lbl.textContent=o.textContent;
  });
  if(doLoad)loadSystemLogs(false);
}
const logUnitBtn=document.getElementById("logunitbtn");
const logUnitMenu=document.getElementById("logunitmenu");
if(logUnitBtn&&logUnitMenu){
  logUnitBtn.addEventListener("click",()=>{
    if(logUnitMenu.hidden)openLogUnitMenu(false);
    else closeLogUnitMenu(false);
  });
  logUnitBtn.addEventListener("keydown",e=>{
    if(e.key==="ArrowDown"||e.key==="Enter"||e.key===" "){e.preventDefault();openLogUnitMenu(false)}
    else if(e.key==="ArrowUp"){e.preventDefault();openLogUnitMenu(true)}
  });
  logUnitMenu.addEventListener("keydown",e=>{
    const opts=getLogUnitOpts();
    const idx=opts.indexOf(document.activeElement);
    if(e.key==="ArrowDown"){e.preventDefault();opts[(idx+1+opts.length)%opts.length].focus()}
    else if(e.key==="ArrowUp"){e.preventDefault();opts[(idx-1+opts.length)%opts.length].focus()}
    else if(e.key==="Home"){e.preventDefault();if(opts[0])opts[0].focus()}
    else if(e.key==="End"){e.preventDefault();if(opts.length)opts[opts.length-1].focus()}
    else if(e.key==="Enter"||e.key===" "){
      e.preventDefault();
      if(idx>=0){setLogUnit(opts[idx].dataset.val||"all",true);closeLogUnitMenu(true)}
    }else if(e.key==="Tab"){closeLogUnitMenu(false)}
  });
  getLogUnitOpts().forEach(o=>{
    o.addEventListener("click",()=>{
      setLogUnit(o.dataset.val||"all",true);
      closeLogUnitMenu(true);
    });
  });
  document.addEventListener("click",e=>{
    const dd=document.getElementById("logunit");
    if(dd&&!dd.contains(e.target))closeLogUnitMenu(false);
  });
}
document.querySelectorAll("#loglvl button").forEach(b=>{
  b.addEventListener("click",()=>{
    document.querySelectorAll("#loglvl button").forEach(x=>x.classList.toggle("active",x===b));
    logLevel=b.dataset.lv==="info"?"info":"warn";
    loadSystemLogs(false);
  });
});
document.getElementById("pinform").addEventListener("submit",submitPin);
document.getElementById("pincancel").addEventListener("click",closePinModal);
document.getElementById("pinmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closePinModal()});
document.getElementById("authform").addEventListener("submit",async e=>{
  e.preventDefault();
  if(isHttpDemo()){closeAuthModal(null);return}
  const inp=document.getElementById("authinp"),err=document.getElementById("autherr");
  const subBtn=e.currentTarget.querySelector('button[type="submit"]');
  const val=inp.value;
  if(!isAsciiPin(val)){err.textContent="PIN должен содержать только латинские буквы, цифры и допустимые символы.";return}
  err.textContent="";
  if(subBtn){subBtn.disabled=true;subBtn.textContent="Проверка...";}
  try{
    const r=await fetchWithTimeout("/api",{headers:{"X-Auth-Token":val}},8000);
    if(r.status===401){
      err.textContent="Неверный PIN.";
      return;
    }
    if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      err.textContent="Слишком много попыток. Повторите через "+waitSec+" с.";
      return;
    }
    if(!r.ok){
      err.textContent="Ошибка проверки PIN (HTTP "+r.status+").";
      return;
    }
    let d=null;try{d=await r.json()}catch(_){}
    serverDemoChecked=true;
    saveStoredPin(val);
    if(d&&typeof d==="object")applyApiSnapshot(d);
    closeAuthModal(val);
  }catch(_){
    err.textContent="Сбой сети при проверке PIN.";
  }finally{
    if(subBtn){subBtn.disabled=false;subBtn.textContent="Продолжить";}
  }
});
document.getElementById("authcancel").addEventListener("click",()=>closeAuthModal(null));
document.getElementById("authmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeAuthModal(null)});
document.getElementById("cmdmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeCmd()});
document.getElementById("cmdinp").addEventListener("input",e=>{cmdSel=0;renderCmd(e.target.value)});
document.getElementById("cmdinp").addEventListener("keydown",e=>{
  if(e.key==="ArrowDown"){e.preventDefault();cmdSel=(cmdSel+1)%Math.max(1,cmdFiltered.length);renderCmd(e.target.value)}
  else if(e.key==="ArrowUp"){e.preventDefault();cmdSel=(cmdSel-1+Math.max(1,cmdFiltered.length))%Math.max(1,cmdFiltered.length);renderCmd(e.target.value)}
  else if(e.key==="Enter"){e.preventDefault();if(cmdFiltered[cmdSel]){const fn=cmdFiltered[cmdSel].run;runFromCmd(fn)}}
});
document.getElementById("devsearch").addEventListener("input",e=>{devQuery=e.target.value;renderDevices()});
document.querySelectorAll("#devflt button").forEach(b=>{
  b.addEventListener("click",()=>{
    document.querySelectorAll("#devflt button").forEach(x=>x.classList.toggle("active",x===b));
    devFilter=b.dataset.flt||"all";
    renderDevices();
  });
});

document.addEventListener("keydown",e=>{
  const tag=(e.target&&e.target.tagName)||"";
  const typing=(tag==="INPUT"||tag==="TEXTAREA"||tag==="SELECT");
  if(e.key==="Tab"){
    trapModalFocus(e);
    return;
  }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){
    e.preventDefault();
    if(
      document.getElementById("confirm-modal").classList.contains("open")||
      document.getElementById("authmodal").classList.contains("open")||
      document.getElementById("pinmodal").classList.contains("open")
    )return;
    if(cmdOpen)closeCmd();else openCmd();
    return;
  }
  if(e.key==="Escape"){
    if(document.getElementById("confirm-modal").classList.contains("open")){closeConfirmModal(false);return;}
    if(cmdOpen){closeCmd();return;}
    if(document.getElementById("authmodal").classList.contains("open")){closeAuthModal(null);return;}
    if(document.getElementById("pinmodal").classList.contains("open")){closePinModal();return;}
    const lum=document.getElementById("logunitmenu");
    if(lum&&!lum.hidden){closeLogUnitMenu(true);return;}
    return;
  }
  if(!typing&&e.shiftKey&&e.key.toLowerCase()==="t"){
    e.preventDefault();
    toggleTheme();
  }
});

bindChart("hchart","h",36,564,updateChartTip);
bindChart("schart","s",42,584,updateSpeedTip);
bindChart("pchart","p",42,584,updatePingTip);

sanitizeStoredPin();
applyHttpDemoUi(httpDemoMode);
updateAuthUi();
lastProbe=loadLastProbe();
renderProbeMap();
renderSystemLogs();
applyTheme(document.documentElement.getAttribute("data-theme")||"dark");

document.addEventListener("visibilitychange",()=>{
  if(document.hidden===true){
    if(tm){clearTimeout(tm);tm=null}
    if(htm){clearTimeout(htm);htm=null}
  }else{
    u();uh();
  }
});
u();uh();
if("serviceWorker"in navigator&&window.isSecureContext){navigator.serviceWorker.register("/sw.js").catch(()=>{})}
</script></body></html>"""


def _build_csp_header(html_doc):
    """Формирует строгий CSP с SHA-256 хэшами всех inline <script>-блоков (без 'unsafe-inline' в script-src)."""
    hashes = []
    for body in re.findall(r"<script>(.*?)</script>", html_doc, re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
        hashes.append(f"'sha256-{digest}'")
    script_src = " ".join(hashes) if hashes else "'none'"
    return (
        f"default-src 'self'; script-src {script_src}; style-src 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )


_DEVICE_MODEL = _safe_device_model()
_NORMAL_TITLE = f"vpnpi · {html.escape(_DEVICE_MODEL, quote=True)}" if _DEVICE_MODEL else "vpnpi"
P_DEMO = P.replace("__VPNPI_TITLE__", "vpnpi", 1).replace("__VPNPI_BODY_ATTR__", ' data-http-demo="1"', 1)
P = P.replace("__VPNPI_TITLE__", _NORMAL_TITLE, 1).replace("__VPNPI_BODY_ATTR__", "", 1)
_CSP_HEADER = _build_csp_header(P)
P_BYTES = P.encode("utf-8")
P_DEMO_BYTES = P_DEMO.encode("utf-8")

_PWA_MANIFEST_BYTES = json.dumps({
    "name": "vpnpi",
    "short_name": "vpnpi",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#05070e",
    "theme_color": "#05070e",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
    ],
}, ensure_ascii=False).encode("utf-8")

_SW_JS_BYTES = (
    b'self.addEventListener("install",()=>self.skipWaiting());\n'
    b'self.addEventListener("activate",e=>e.waitUntil(self.clients.claim()));\n'
    b'self.addEventListener("fetch",e=>{if(e.request.method!=="GET")return;if(new URL(e.request.url).pathname.startsWith("/api"))return;e.respondWith(fetch(e.request));});\n'
)

_ICON_192_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAAAMFBMVEUFBw4NHy0UNk0cTmwWOlQRJjwLEiQaS2sphLE4vfgpibkbVHkMIDobl7Ii0+4TXHYv7zIEAAAFYElEQVR42u2dDZaiQAyEhUVgQeT+t10cfwYQO5WkGuy3nQNgfVQl8sYhfTrlypUrV65cuXLl+l+qmKqMWLfrx9Neln92qRsHXf1e4mcQVPmLi1fRaslQ0OVX1fl8rqPW9AG/HBSEl/wqsvQFRsVCeMrfU/2SwYdQHCV/juAgKA+UP0MoffE5TP4PgiNGd/3VofqfJlgIiuNv/9yEIln9RoJ7fr5C/4NAmaJv0v8kSFe/nqD4Mv0PgiJd/UqCW4Aqxqc2TTtV0zCuVeEhIhkwqf/7KAaDwoKSoH+69X8XNRlBIChRAyqueg5DBVrgM2AWnE0IR5hACzwGCOq9DJgFZgM+BIcYJsgCowEK9Q4GxAKDAVBwKGFCLLgB7KLexCAD6BKkDo43THKGCjxBiPqu6/uu4zGcRQAwQVBwJvGXn5ogWGESM1QCCdKp5zJUEoDYAlDsu4X4F0Tnb4hbEzhaAIz95WO5G0JqgiAAkJxVcDYZACM+I3gAGoJ6mKFxAHyCbw2xD4Up7EFgDBW2KdoYY29siMY2RwNTtPEGRxemxjZHtQAu9UGGPQA6t/hAQ8QG6HjqtxsiKgAhOGKYogJEkf+DkAEyQAbIABkgA2SADJABMkAGyAAZIDbAMFyvw5AswDjJv9UwJgrw0D8RpAnw0n+9jikCzPSvLUgCYK4/RYCF/gQBlvrT64Fxqf+a2hRa60/te0DS/+0Aov4vB1jrHxJ7mBsHUf9XAyD6vxoA0X8owDhMNfr0HwkwBIWB+g8EGMLS1vrHgwG6wIQcZP3Xj0nb61fKNwuGYDxg/f1uP3R3IYmj+gt4w4AIAIt/twne49Go/4L8u40DIJChwFO+Qj+SIA/A3IIOTYlC/zxBbR0DALfgpRN4gNMZ4AKo0TZ+EWj0L1q4jgPQgpP0STAOCv090sJOgNAk3SLQ6IdmqBcgNEk3CFT6L5gBToDQt/E7gUo/1sJegMAklQiG8YImqK3jAYQtCBGMHAO8AKFJGiQQ9IMzlADQhi0YB5t+cIYSABrBgm0CST86QwkA4Un6gUDUf4EN8AMIbbxFIOuHW5gAIExS7QOEboZSAEQLVgSAfoUBBABpkq4IAP34DOUAtKIFs8doRD8+QzkAjWzB70/ZF6UBzQ4A4iR9/KVRfv5Rz1ASAGKBolQGUACQLjD9hwpgAAdg8TJHz9MPGMABqHlv0izfnqn3Ali8E9exGgBJEAlg9UIQST+SIBLAiqCnNACknwWwerGyZ+hv6z0BGAQW/TyAxt/IHfYKcSQAfyPrG5gL4CWw6WcC+NrA1ABkAA+BVT8XYPWN3FufIBT6yQDmNjA2AB3ASmDXzwawPVP0dv10AEsjmxs4CoCewKU/AkCjHEW96QkiIsB63UEYYb2/QL0pLALA28KGHo2PQT8A8Ed9zbetK59MeFsf0eo/S1hNUpgA3vfGdPL0t+mvPfuFVAS9ePtN+s+RADYWr3TC7bc0QDyATYI+dPtt+uU9beZVl1v7q54IW/KNu0elJWG2OfqhD54TtddscPJNUescDZlAvP01sCiv8K17xbYr+pa+yrsWHQt3sY2v9usDC0c9GYJMcC0OBveNunY2S0uDPddGFqb6lzYHELy7p6GtwYy12a1y+x3RAIoF2ya4V3+jm7NLzuZ1avMqDCBZsDahJWzAR1eXkyxYmMBY4A8vj+edn/A0oWXpR09QoB2gUN8PUKBcSnGAQvpHWCR/iEj6x7ikf5BO+kcZJX+YVPrHeaV/oFr6R9qdkj9U8JT+sY7pH6x5Sv5o0wVCmofLLhGSPN73jpD0Act3hqSPuP6lSPeQ8Vy5cuXKlStXrlxfV/8A8hkk7epaET0AAAAASUVORK5CYII="
)
_ICON_512_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAAMFBMVEUFBw4NHy0UNk0cTmwWOlQRJjwLEiQaS2sphLE4vfgpibkbVHkMIDoTXHYbl7Ii0+7jEnhGAAAQn0lEQVR42u2cDXbazBJEDcZIBovsf7cvdr684B/QSHT3dLVuLSDnQN2pqhmSPD0hhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQve026Bw/f1b2P/W82b1/um3ycK788/oioTtUID3W6YA8+chqHz0MbgJgopBgPubZgD31zCA+zCA/SBQ3P7Db7380XFD+u8jv3/6ygjctf/D+CM6foBQEYE79h+w/jsGh1oI3LQf81dAIIfALftxfy0DWgjsb7iPwU0Q/MzAXvv4c/YfzgGRELhhP64axIACAjvs90RgJ9j+2G+JwF4t/g/4+IgOUjWw4/RHpMBOJv6x3weBvUb8Y78bAhlrYEf5R06BXXb/Of7OIbDLXf/Yb49A5iGw5/jHh8A+r/+YFbIE9kn95/hH1cA+o//Ef2AN7BP6j0mRNbDHfwjI5D/xHz4E9vgPAfgPARnef/G/EwE7/IcA/IeAvgMA/3sSsMd/COhaAPjfm4Ad/kNAtwLg/TfBq/Ae/yGgTwHgfxICdgwAZkCHAsD/NATsKYBlGsbx9bfGcaAE1gaArP/D8GH+X43DUICAPQWwyn1tBsJLYCfu/3/B/5M0y+AluASkC2C4af6/IKAEigbAMO++ZhnERoBoADS7r8hAZATsFP2/U/t3GBAqg0NcBOzlCmBYYb7aIHgJiwCxABgecV+pDMIiQCkADNyXYSAqAnQCYFXtCw+CoAgQCYDB1HyJQRATAQoBMPi4n74MQiLgKgA26H5yBgIiIHkAGNe+2iAIiIDMC2AIMj/vIAhYAVkDYIh2P2cZXEWAewO8bN79hAy8eHfAPl8AhNW+xCA4+HZAugAYupufbBA4R8AuUwAMedxPVAYHVwD2aQIgnftZGHjx7IAsDZCg9tMOAtcOSNEAQ2LzMwwCzw7o3gCDgvudy8CzA/r+DCDkflcG/N6CejZA6trPNQj8OqBbAwyS5vcaBH4d0AUA/+A/nc+nSmXgBkCHBohw/+1DlRjw6oBdcAC41/7pr/t/GTjVGAQvTgCENoD/0f/sfhADIYPAqwP2UZfAkNp/u6EKg8AJgJgJEFf7t6XOwMHlJSBiAkTX/j0GhAeBzwhwB6BP7XdkwG0Q+ADgOgG61v4dBkTLwGUE7N0mQIbarzUIDh4AOG3APLVfaBB4rECXCZCt9qsMAo8RYA9AztrvOwi2A0Dq2u86CPIDYOK/RvD3KIPB9Bqwy3kJGFXdj2BgzHkNsARgVKn9PoNgrA7AIFX7HQbBUBuAQTT4A8tgSAiA3SVgrOK+HwOj3TUgHwCDau1HDoKhMACjcu1HDYIxHQB270A1gt+7DNK9BJkBMBR135iBAQBy1773IAAAgdr3HASJAeh5CTgpuG9SBo9eAyoCIOT+4wwAgFLtOwwCAFCrfeNBAACywW9TBgBQx/1VDACAbO3bDILNA3AqZv7SQbBpAE5V3V9QBtsFoLj7rQxsFIBytb96EGwUgM3Y/4EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKzTNF0+NE0AsEEApsuv/+syAcDGALi2fwUCACAOwBf7PxAAgO0A8IP/ywgAAGkAfvR/EQEAoAzADf9//ZoAYAsA3PR/AQEAoAvAdNv/9hIAAFkA7vnfHgEAoArAff+bIwAARAGY8R8AigMw5/+vXwBQGYB5/1tHAAAoAjBdAGDTADT4DwCFAWjxHwDqAtDkPwCUBaDNf24BVQFo9J93gKIANPoPAEUBmBr957eAmgA0+8+vgSUBaPafvw9QEgAH/wFACIB2//k7gRUBcPEfAGQAmC4e/gOADAA+/gOACgDt/vNPwyoC4OU/AGgAcHG4AAKADgB+/gOAAgCO/gOAAACTo/8AkB8AV/8BID0Avv4DQHYAfB6AAUAFAG//ASA3AO7+A0BqAJx+AAIAEQAC/AeAzAC4/QAAAD4ATB+S8h8AzACYLhcDP4IegAHAGoAvdT2p+A8AJgB8X2sPp0CQ/wBgAcCPa/0xX6Yg/wHAAIDJ3pkw/wHAAICLuTdx/gPA4wBczN3xfwAGADsAJvPzGek/APygk91cn7L7/3YCgMciYLLu6IgfABoDYLMAnKwCYAUBsf7fD4DNArAkAi7GOz3kB4DGANguAAsiwPimFuv/TAAUBuB4/4O/mi62ycH/XzY/OM18Dce6AIxGHTCZmhXt/0wDjIUBsOqAyTKuo/33boDMAFhFwGRY2FO0/94BkBoAqwiwm2zh/rsHQGoA5mbg2ba25wmI9//sPAGTAzDaRMDF6NoW+wDcEgBjcQAGm5vgZHNx7+D/3B1wKA6A1Qw0ebrp4b/7BMwOgNEMtPAu+AeAoAmYHYDwCLjpXhf/AwIgOwBWN8GHCQj+ASAsALIDYHUTbC+Bnwno4r//HVAAgDHyPfgmAeEPwEF3QAEAhsjfBG8R0Mf/gDugAABmvwk+QEAn/yMmoAAAdn8vZC0BUx//QyagAAB2EbCSgF7+xwSAAAB2EbCKgF7+BwWAAABWN8F1BPR4AI67A2oAMNpFwGICuvkfcwfUAMDsJricgH7+x9wBNQAwnIELCejyA0DoBNQAwHAGLiSgm/9RE1ADANsIWEJAhx8AggNAAwDbCDAnwN7/uADQAMDyJuhAgL3/UXdAGQBG2wiwJcDe/7A7oAwApjdBYwIc/A+7A8oAYDwDLQnw8D9uAsoAYDwDF/3GG+5/4ASUAcA+AmwIcPE/MgBkALCPAAsCLm/qASADgPVN0IQAH/8D74BKAIz2EfAoAT7+R94BlQAwvwk+TICT/5F3QCUAHGbgYwR4+R86AZUAcJiBjxDg5X/sBFQCwCcC1hJwmWoEgBIAPhGwkoCpSAAoAeBxE1xLgJv/sXdAMQBGnwhYQYCb/8F3QDEAXG6Cawjw8z/4DigGgNMMXEyAo//RE1AMAKcZuJAAR//DJ6AYAH4RYPCfyGgGgBgAfhHQ/p8JvpUKADEAvG6Cb83/C5Sr/+F3QD0ARr8IaCLA1f/4O6AeAG43wTYCfP2PvwPqAeA4AxsIcPa/wwTUA8BxBs4ScJne3opNQD0AXCNghoCpYADoAeAaAXcJcPa/TwDoAeB4E7z/D0a8/e9xB5QEYHSNgJsEePvf5Q4oCYDnTfA2Ae7+d7kDSgLgOwNv7AB///tMQEkAfGfgT78LXPz97zQBJQFwj4AvIRBhf7cAkATAPwI+GPijKcL+fgEgCYDzTbCHOt0BVQEYqxEw5/8IAItugicxAs6n114NoAnAbASctAA49QsAUQDmIkCLgDn/PQNAFIDZCFCaAXMDwDUAVAGYjQAdAmb9dw0AVQCOr1UImPf/9QgAKzpAZQbMDgDfBpAFYL4DNAiY99+3AWQBaIgABQIa/PcNAF0AGiIg/wxoGADOAaALQEsEZCegxX/nABAGoCUCcr8Jn0/9A0AYgKYIOIkPAPcAUAagJQIyE9Div3sAKAPQFAF5Z0DLAPAPAGkApAlI4r82AIMuAW3+DwBQdQbkGADyAMgSkMZ/dQDaZsBJ0v/xCABFh+A5j//6AAgSkMn/AgC0zYBEBJzzDIASAMgNwVT+VwBAjIBc/pcAQGoGpBoAVQAQIiCb/0UAkHkTTvMCXAwAmRmQbADUAUCEgHz+lwFA4k34lG0AVAJAYAieE/pfCID0BKT0vxIAyd+EzwkHQC0Akg/BnP6XAiA1AUn9rwVA4hmQcwCUAyAtAWn9rwZA0jfhfC/AVQFIOgOyDoCCAKQkILH/9QBI+CZ8SjsASgKQbgieM/tfEYBkBOT2vyQAqd6Ez5kHQFEAUg3B5P7XBCARAdn9LwpAmhmQfADUBSAJAfn9LwtAijfhxC/A5QFIMQPSD4DKAPS/DJ4V/C8MQNsM8AuBJvs7D4DaALQScO53/Pv7XxqARgIcEGi0P4H/tQEYXht17rD+MwyA6gC0E2AZAq3HP4X/ngC8KBFgFwLNxz+F/y/FAWidAWYh0H78MwyADQCwgACLG2G7/Tn83wAAwxICzmHHv/cLsB8AT8kAWDADHkRgif05BsAnAJ6qArCMgPVj8Pwq6P8mAFgyA1aHwLLjn2QA+ACw//snHo6aBKwJgWXHP4//x8Nft/aVAVhKwNIQWHj8E/m/FQCWzYClN8LT0j99AID8BJy9jn8q/z0ASPVjwHoCGhFYbn8q/+1/Csj3ErRuBjSOwfPyP3XM9K28bAeANQTMhcCK45/L/00BMKwg4H4IrDj+WV6APQH49xJ0OOoTcDsE1hz/bP7/24B270BJrwFrW+DmjXCN/cny3+cScAXAc7aPaxcCJY7/9SXAEoCsI+CBEDgb2J/v+DtNgNwArAuBz2Pw/Frj+HsBkHYFrn4T+hQC647/kPKrcNmAqUfA4yFQ5/h7TYBrAF6Ox1ohUOn4XzeALQC79ACsDIHTqdLxd5sAVwAcjsdaCFSy/3oC2AIg0AGrb4QF7n7uDaACQEAIZD7+ngBIdMDqMag//rwb4Ool4PmYnIBxq8f/+hL4bO2/Sge4hkB2+x0bQKgD3EIg/fF3bYArAPJHgAcCAvZfBYADAEod4HAjHBU+s2cDaHWAdQgoHH/nBlDrANMxqGG/cwNcd4BGBFiFgMjxvw4AjwZQjACTEFCx3z0Art+CVCLg8RCQOf7XAfDs4/9VB+hEwGMICNl/HQB7JwB2ihHwyI1wVPqUB/cG+BQBSl/NyhBQOv6ffgbwCgDdCFg1BrXsDwkA1RWwJgTEjn/EAtCOgIUhMKh9upgAUI6AJSEwyvkfFADaEdCKgJ79cQGgHQFtN8JR8GOFBYB6BMyHgOLxjwyATxEgScD9MShp/7X/3gHwKQIkS+BeCGge/+sC8A+AAhFwMwQG0Y8TGgAVIuDnEBhV/Q8OgE8RIEvANwRk7f/kf0QA1CiBrz0w6H6OQ7j/n0pAmIDfKfARA+MobP+1/zEFUKYEaqhDAXyJAAjI4n9cANQpAXkd+vj/uQQgIIX/+6cnCMB/ZgADAALwP7wEIKCz//unJwjA/54lAAEd/e9RABCA/xCwdf+/zAAI6OP//ukJAvAfAvA/AwG8Coe+/ybwHwK27v83AqgBz/hP6P9XAhgCUfWfxf9vBFADIfGfx//vBBAC/vGfyf9vBFAD7vGfy/+vr8KEgPfx7/n+20YAS8Cx/RP6/5uAPSEQdfz3Cf3/YQiAgI/92er/Tg2AgIP9z7untPpWA0wB6/LPGv83a4AUMD39eeP/dg2AgJ39z7un9PqhBkDAyP69gP+3EYCBdveV7b+xBIiBxw6/QPvPhgA5sPbsax3/+wjAwAr39ey/iwAQLDJf1P4ZBH5D8JsCMPiw/uVwuPNFydo/i8AfDD5AeNkYDP995PdPP/MFSdvfhACqbD8IbN5+GNi8+38QgIFl7teyHwY27/7/uwAI7pu/r2v+vyAAglvml3cfCvD+moJ3DrZMwvunf/8Wnjav3QaF6wghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYTu6n8EP2i96ve7cwAAAABJRU5ErkJggg=="
)


def _reset_delayed_action_state(action, target=None):
    global _self_restart_last_ts, _sys_reboot_last_ts
    H._set_shutdown_scheduled(False)
    if action == "reboot":
        _sys_reboot_last_ts = 0.0
    elif action == "restart" and target == "pi-dash":
        _self_restart_last_ts = 0.0


def _schedule_delayed_systemctl(action, target=None, delay=_DELAYED_ACTION_SEC):
    """Отложенно запускает systemctl restart pi-dash или systemctl reboot через threading.Timer."""
    if action == "reboot":
        cmd = ["systemctl", "reboot"]
    elif action == "restart" and target == "pi-dash":
        cmd = ["systemctl", "restart", "pi-dash"]
    else:
        raise ValueError(f"Unsupported delayed systemctl action: {action}/{target}")

    def _fire():
        try:
            proc = sp.Popen(
                cmd,
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
            try:
                rc = proc.wait(timeout=10)
            except sp.TimeoutExpired:
                return
            except Exception as e:
                _log_err_throttled(f"delayed_systemctl.{action}.wait", e)
                return
            eff_rc = proc.returncode if isinstance(proc.returncode, int) else rc
            if isinstance(eff_rc, int) and eff_rc != 0:
                _log_err_throttled(f"delayed_systemctl.{action}.rc", RuntimeError(f"systemctl rc={eff_rc}"))
                _reset_delayed_action_state(action, target)
        except Exception as e:
            _log_err_throttled(f"delayed_systemctl.{action}", e)
            _reset_delayed_action_state(action, target)

    timer = threading.Timer(float(delay), _fire)
    timer.daemon = True
    timer.start()
    return timer


def _sanitize_project_update_payload(proj):
    """Санитизирует ответ bot_ext.check_project_update() для отдачи в веб-дашборд (read-only)."""
    raw = proj if isinstance(proj, dict) else {}
    configured = bool(raw.get("configured"))
    mode = str(raw.get("mode") or "releases")
    if mode not in ("releases", "branch"):
        mode = "releases"
    repo = bot_ext._validate_project_repo(raw.get("repo") or "")
    st_val = str(raw.get("status") or ("unconfigured" if not configured else "unknown"))
    if st_val not in ("up_to_date", "update_available", "unknown", "unconfigured"):
        st_val = "unknown"
    raw_url = str(raw.get("url") or "").strip()
    safe_url = bot_ext._validate_project_github_url(raw_url, repo) if (raw_url and repo) else ""
    return {
        "configured": configured and bool(repo),
        "mode": mode,
        "repo": repo,
        "ref": str(raw.get("ref") or "")[:64],
        "installed_version": str(raw["installed_version"])[:64] if raw.get("installed_version") else None,
        "installed_sha": str(raw["installed_sha"])[:12] if raw.get("installed_sha") else None,
        "latest_version": str(raw["latest_version"])[:64] if raw.get("latest_version") else None,
        "latest_sha": str(raw["latest_sha"])[:12] if raw.get("latest_sha") else None,
        "status": st_val,
        "url": safe_url,
        "published_at": str(raw.get("published_at") or "")[:32],
        "error": str(raw.get("error") or "")[:240],
    }


def _sanitize_updates_payload(res, demo=False, project=None):
    """Санитизирует ответ bot_ext.check_bin_updates() для отдачи в веб-дашборд."""
    data = res if isinstance(res, dict) else {}
    proj_src = project if project is not None else data.get("project")
    proj_cooldown = bool(isinstance(proj_src, dict) and proj_src.get("cooldown"))
    out = {
        "ok": True,
        "demo": bool(demo),
        "cached": bool(data.get("cached")),
        "never_checked": False,
        "cooldown": bool(data.get("cooldown")) or proj_cooldown,
        "checked_at": int(data.get("checked_at") or 0),
    }
    for key, default_name in (("adguard", "AdGuard Home"), ("xray", "Xray-core")):
        raw = data.get(key) if isinstance(data.get(key), dict) else {}
        st_val = str(raw.get("status") or "unknown")
        if st_val not in ("up_to_date", "update_available", "unknown"):
            st_val = "unknown"
        raw_url = str(raw.get("url") or "").strip()
        prefix = _UPDATE_URL_PREFIXES.get(key, "")
        safe_url = bot_ext._validate_github_release_url(raw_url, prefix) if (raw_url and prefix) else ""
        out[key] = {
            "name": str(raw.get("name") or default_name),
            "installed": str(raw["installed"]) if raw.get("installed") else None,
            "latest": str(raw["latest"]) if raw.get("latest") else None,
            "status": st_val,
            "url": safe_url,
            "published_at": str(raw.get("published_at") or "")[:32],
            "error": str(raw.get("error") or "")[:240],
        }
    out["project"] = _sanitize_project_update_payload(proj_src)
    return out


def _empty_updates_payload():
    """Лёгкая заглушка для GET /api/updates до первой ручной проверки (без сетевых запросов)."""
    msg = "Не проверялось. Нажмите «Проверить обновления»."
    return {
        "ok": True,
        "demo": False,
        "cached": False,
        "never_checked": True,
        "cooldown": False,
        "checked_at": 0,
        "project": {
            "configured": False,
            "mode": "releases",
            "repo": "",
            "ref": "",
            "installed_version": None,
            "installed_sha": None,
            "latest_version": None,
            "latest_sha": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": msg,
        },
        "adguard": {
            "name": "AdGuard Home",
            "installed": None,
            "latest": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": msg,
        },
        "xray": {
            "name": "Xray-core",
            "installed": None,
            "latest": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": msg,
        },
    }


def _read_cached_updates_payload():
    """Читает последний результат проверки обновлений только из памяти (без curl/I/O)."""
    with _updates_cache_lock:
        if _updates_cache is None:
            return _empty_updates_payload()
        snap = dict(_updates_cache)
        snap["project"] = dict(_updates_cache.get("project") or {})
        snap["adguard"] = dict(_updates_cache.get("adguard") or {})
        snap["xray"] = dict(_updates_cache.get("xray") or {})
        age = time.monotonic() - _updates_cache_ts
    snap["cached"] = True
    snap["never_checked"] = False
    snap["cooldown"] = False
    snap["stale"] = bool(age >= _UPDATES_CACHE_TTL)
    return snap


def _store_updates_cache(payload):
    """Сохраняет санитизированный результат проверки обновлений в память."""
    global _updates_cache, _updates_cache_ts
    with _updates_cache_lock:
        snap = dict(payload)
        snap["project"] = dict(payload.get("project") or {})
        snap["adguard"] = dict(payload.get("adguard") or {})
        snap["xray"] = dict(payload.get("xray") or {})
        _updates_cache = snap
        _updates_cache_ts = time.monotonic()


def _demo_updates_payload():
    """Безопасная заглушка обновлений для demo-режима без сетевых запросов."""
    return {
        "ok": True,
        "demo": True,
        "cached": True,
        "cooldown": False,
        "checked_at": 0,
        "project": {
            "configured": False,
            "mode": "releases",
            "repo": "",
            "ref": "",
            "installed_version": None,
            "installed_sha": None,
            "latest_version": None,
            "latest_sha": None,
            "status": "unconfigured",
            "url": "",
            "published_at": "",
            "error": "Проверка обновлений отключена в демо-режиме.",
        },
        "adguard": {
            "name": "AdGuard Home",
            "installed": None,
            "latest": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": "Проверка обновлений отключена в демо-режиме.",
        },
        "xray": {
            "name": "Xray-core",
            "installed": None,
            "latest": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": "Проверка обновлений отключена в демо-режиме.",
        },
    }


def _pin_retry_after(client_ip):
    now = time.monotonic()
    with _pin_fail_lock:
        rec = _pin_fails.get(client_ip)
        if not rec:
            return 0
        rem = rec.get("blocked_until", 0.0) - now
        if rem > 0:
            return max(1, int(rem + 0.999))
        if rec.get("blocked_until", 0.0) > 0.0:
            _pin_fails.pop(client_ip, None)
        elif now - rec.get("last_ts", 0.0) > _PIN_BLOCK_SEC:
            _pin_fails.pop(client_ip, None)
        return 0


def _record_pin_failure(client_ip):
    now = time.monotonic()
    with _pin_fail_lock:
        if client_ip not in _pin_fails and len(_pin_fails) >= 256:
            expired = [
                k for k, v in _pin_fails.items()
                if (v.get("blocked_until", 0.0) and v["blocked_until"] <= now)
                or (not v.get("blocked_until", 0.0) and now - v.get("last_ts", 0.0) > _PIN_BLOCK_SEC)
            ]
            for k in expired:
                _pin_fails.pop(k, None)
            if len(_pin_fails) >= 256:
                unblocked = sorted(
                    ((v.get("last_ts", 0.0), k) for k, v in _pin_fails.items() if not v.get("blocked_until", 0.0)),
                )
                for _, k in unblocked[:max(1, len(_pin_fails) - 255)]:
                    _pin_fails.pop(k, None)
            if len(_pin_fails) >= 256:
                oldest_k = min(_pin_fails, key=lambda k: (_pin_fails[k].get("blocked_until", 0.0), _pin_fails[k].get("last_ts", 0.0)))
                _pin_fails.pop(oldest_k, None)
        rec = _pin_fails.setdefault(client_ip, {"count": 0, "blocked_until": 0.0, "last_ts": now})
        if rec["blocked_until"] and rec["blocked_until"] <= now:
            rec["count"] = 0
            rec["blocked_until"] = 0.0
        elif not rec["blocked_until"] and now - rec.get("last_ts", 0.0) > _PIN_BLOCK_SEC:
            rec["count"] = 0
        rec["last_ts"] = now
        rec["count"] += 1
        if rec["count"] >= _PIN_MAX_FAILS:
            rec["blocked_until"] = now + _PIN_BLOCK_SEC
            rec["count"] = 0


def _clear_pin_failures(client_ip):
    with _pin_fail_lock:
        _pin_fails.pop(client_ip, None)


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
)


_TS_NET_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ts\.net$")


def _is_allowed_host(host_header, is_tls=None):
    """Защита от DNS rebinding: localhost, 127.0.0.1, [::1], RFC1918, CGNAT 100.64.0.0/10 и *.ts.net.

    При is_tls=True разрешены дефолтный порт или :443 (отклоняется :8888).
    При is_tls=False разрешены дефолтный порт или :8888 (отклоняется :443).
    """
    if not isinstance(host_header, str):
        return False
    raw = host_header.strip()
    if not raw or any(ch in raw for ch in ("/", "@", "\\", " ", "\t", "\r", "\n")):
        return False
    port = None
    if raw.startswith("["):
        end_br = raw.find("]")
        if end_br <= 1:
            return False
        host = raw[1:end_br]
        rest = raw[end_br + 1:]
        if rest:
            if not rest.startswith(":"):
                return False
            port = rest[1:]
    elif raw.count(":") == 1:
        host, port = raw.split(":", 1)
    elif ":" in raw:
        return False
    else:
        host = raw
    host_low = host.lower()
    is_ts = len(host_low) <= 253 and bool(_TS_NET_HOST_RE.match(host_low))
    if is_tls is True:
        if port not in (None, "443"):
            return False
    elif is_tls is False:
        if port not in (None, "8888"):
            return False
    else:
        if is_ts:
            if port not in (None, "443", "8888"):
                return False
        elif port not in (None, "8888"):
            return False
    if is_ts:
        return True
    if host_low in ("localhost", "::1"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host_low)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _RFC1918_NETS)
    return False


def _get_gateway_mac(refresh=False):
    """Определяет MAC-адрес шлюза по умолчанию (для запрета обхода на бэкенде)."""
    try:
        lan_if, gw_ip = bot_ext._lan_default_route()
        gw_ip = str(gw_ip or "").strip()
    except Exception:
        lan_if, gw_ip = "eth0", ""
    for attempt in range(2 if (refresh and gw_ip) else 1):
        if attempt == 1:
            try:
                sp.run(["ping", "-n", "-c", "1", "-W", "1", gw_ip], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=2)
            except Exception:
                pass
        if gw_ip:
            try:
                for row in bot_ext.read_ip_neigh(include_gateway=True, lan_if=lan_if, gw_ip=gw_ip):
                    if str(row.get("ip") or "").strip() == gw_ip:
                        m = bot_ext.norm_mac(row.get("mac") or "")
                        if m:
                            return m
            except Exception:
                pass
    with _cache_lock:
        for dev in _cache.get("devices", []):
            if dev.get("is_gw"):
                m = bot_ext.norm_mac(dev.get("mac") or "")
                if m:
                    return m
    return ""


class _PrefixReader:
    """Буферизует остаток тела запроса, прочитанный вместе с заголовками."""

    def __init__(self, prefix, base):
        self._buf = prefix
        self._base = base

    def read(self, size=-1):
        if not self._buf:
            return self._base.read(size)
        if size is None or size < 0:
            data = self._buf + self._base.read()
            self._buf = b""
            return data
        if len(self._buf) >= size:
            data, self._buf = self._buf[:size], self._buf[size:]
            return data
        data = self._buf + self._base.read(size - len(self._buf))
        self._buf = b""
        return data

    def read1(self, size=-1):
        if self._buf:
            if size is None or size < 0 or len(self._buf) <= size:
                data, self._buf = self._buf, b""
                return data
            data, self._buf = self._buf[:size], self._buf[size:]
            return data
        return self._base.read1(size)

    def readline(self, size=-1):
        if not self._buf:
            return self._base.readline(size)
        nl = self._buf.find(b"\n")
        if nl != -1:
            end = nl + 1 if (size is None or size < 0) else min(nl + 1, size)
            data, self._buf = self._buf[:end], self._buf[end:]
            return data
        if size is not None and size >= 0 and len(self._buf) >= size:
            data, self._buf = self._buf[:size], self._buf[size:]
            return data
        need = -1 if (size is None or size < 0) else size - len(self._buf)
        data = self._buf + self._base.readline(need)
        self._buf = b""
        return data

    def close(self):
        self._buf = b""
        close_fn = getattr(self._base, "close", None)
        if callable(close_fn):
            close_fn()


def _read_request_head(sock, rfile, deadline, max_lines=_HDR_MAX_LINES, max_bytes=_HDR_MAX_BYTES):
    """Читает request-line и заголовки с жёстким суммарным дедлайном и лимитами (против Slowloris)."""
    buf = bytearray()
    if isinstance(rfile, _PrefixReader) and rfile._buf:
        buf.extend(rfile._buf)
        rfile._buf = b""
    sep_idx = -1
    sep_len = 0
    while True:
        idx_rn = buf.find(b"\r\n\r\n")
        idx_nn = buf.find(b"\n\n")
        if idx_rn != -1 and (idx_nn == -1 or idx_rn <= idx_nn):
            sep_idx, sep_len = idx_rn, 4
            break
        if idx_nn != -1:
            sep_idx, sep_len = idx_nn, 2
            break
        if len(buf) >= max_bytes:
            return None, b"", "too_large"
        if buf.count(b"\n") > max_lines + 2:
            return None, b"", "too_many_headers"
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None, b"", "timeout"
        if sock is not None:
            sock.settimeout(max(0.001, rem))
        chunk_max = min(1024, max_bytes + 1 - len(buf))
        try:
            chunk = sock.recv(chunk_max) if sock is not None else rfile.read1(chunk_max)
        except (TimeoutError, socket.timeout):
            return None, b"", "timeout"
        except OSError:
            return None, b"", "closed"
        if not chunk:
            return None, b"", "eof" if not buf else "closed"
        buf.extend(chunk)
    head_raw = bytes(buf[:sep_idx])
    leftover = bytes(buf[sep_idx + sep_len:])
    if len(head_raw) > max_bytes:
        return None, b"", "too_large"
    raw_lines = head_raw.split(b"\n")
    if not raw_lines[0].strip():
        return None, b"", "eof"
    if len(raw_lines) - 1 > max_lines:
        return None, b"", "too_many_headers"
    req_line = raw_lines[0].rstrip(b"\r") + b"\r\n"
    hdr_bytes = (b"\n".join(raw_lines[1:]) + b"\r\n\r\n") if len(raw_lines) > 1 else b"\r\n"
    return (req_line, hdr_bytes), leftover, ""


class H(http.server.BaseHTTPRequestHandler):
    def version_string(s):
        return "pi-dash"

    def setup(s):
        super().setup()
        s.request.settimeout(5.0)

    def log_message(s, *a):
        pass

    def _add_sec_headers(s, no_store=True):
        s._sec_headers_added = True
        s.send_header("X-Frame-Options", "DENY")
        s.send_header("X-Content-Type-Options", "nosniff")
        s.send_header("Referrer-Policy", "no-referrer")
        s.send_header("Content-Security-Policy", _CSP_HEADER)
        if no_store:
            s.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            s.send_header("Pragma", "no-cache")

    def send_response(s, code, message=None):
        s._sec_headers_added = False
        super().send_response(code, message)

    def end_headers(s):
        if not getattr(s, "_sec_headers_added", False):
            s._add_sec_headers(no_store=True)
        super().end_headers()

    def _write_body(s, data):
        try:
            s.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            s.close_connection = True

    def _check_host(s):
        is_tls = s._is_tls_request()
        get_all = getattr(s.headers, "get_all", None)
        if callable(get_all):
            hosts = get_all("Host") or []
            if len(hosts) != 1 or not _is_allowed_host(hosts[0], is_tls=is_tls):
                s._send_json({"error": "Forbidden"}, status=403)
                return False
            return True
        host_hdr = s.headers.get("Host", "")
        if not _is_allowed_host(host_hdr, is_tls=is_tls):
            s._send_json({"error": "Forbidden"}, status=403)
            return False
        return True

    def _check_same_origin(s):
        get_all = getattr(s.headers, "get_all", None)
        if callable(get_all):
            sfs_vals = get_all("Sec-Fetch-Site") or []
            origin_vals = get_all("Origin") or []
            if len(sfs_vals) > 1 or len(origin_vals) > 1:
                s._send_json({"error": "Forbidden"}, status=403)
                return False
            sfs = (sfs_vals[0] if sfs_vals else "").strip().lower()
            origin = (origin_vals[0] if origin_vals else "").strip()
        else:
            sfs = (s.headers.get("Sec-Fetch-Site") or "").strip().lower()
            origin = (s.headers.get("Origin") or "").strip()
        if sfs and sfs not in ("same-origin", "none"):
            s._send_json({"error": "Forbidden"}, status=403)
            return False
        if origin:
            try:
                parsed = urllib.parse.urlparse(origin)
                o_scheme = (parsed.scheme or "").lower()
                o_host = (parsed.netloc or "").lower()
            except Exception:
                s._send_json({"error": "Forbidden"}, status=403)
                return False
            expected_scheme = "https" if s._is_tls_request() else "http"
            req_host = (s.headers.get("Host") or "").strip().lower()
            if o_scheme == "https":
                o_base = o_host[:-4] if o_host.endswith(":443") else o_host
                r_base = req_host[:-4] if req_host.endswith(":443") else req_host
                host_ok = bool(o_base) and (o_base == r_base)
            else:
                o_base = o_host[:-3] if o_host.endswith(":80") else o_host
                r_base = req_host[:-3] if req_host.endswith(":80") else req_host
                host_ok = bool(o_base) and (o_base == r_base)
            if o_scheme != expected_scheme or not o_host or not host_ok:
                s._send_json({"error": "Forbidden"}, status=403)
                return False
        return True

    def _extract_auth_token(s):
        get_all = getattr(s.headers, "get_all", None)
        if callable(get_all):
            tok_vals = get_all("X-Auth-Token") or []
            if len(tok_vals) > 1:
                sys.stderr.write("[dash] 400 duplicate X-Auth-Token header\n")
                return "", 400, "Некорректный заголовок авторизации."
            return (tok_vals[0] if tok_vals else "").strip(), 0, ""
        return (s.headers.get("X-Auth-Token", "") or "").strip(), 0, ""

    def _check_get_auth(s):
        """Проверяет X-Auth-Token для защищённых GET при DASH_REQUIRE_AUTH_GET=1 (fail-closed)."""
        if not DASH_REQUIRE_AUTH_GET:
            return True
        dash_pin = _get_dash_pin()
        if not dash_pin:
            s._send_json(
                {"ok": False, "error": "Auth Misconfigured", "info": "DASH_PIN не задан."},
                status=503,
            )
            return False
        token, tok_err, tok_msg = s._extract_auth_token()
        if tok_err:
            s._send_json({"ok": False, "error": "Bad Request", "info": tok_msg}, status=tok_err)
            return False
        client_ip = s.client_address[0]
        retry_after = _pin_retry_after(client_ip)
        if retry_after > 0:
            sys.stderr.write(f"[dash] 429 rate-limit PIN (GET) from {client_ip} (retry_after={retry_after}s)\n")
            s._send_json(
                {"ok": False, "error": "Too Many Requests", "info": "Слишком много неверных попыток PIN. Повторите через 5 мин."},
                status=429,
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        if not token:
            hmac.compare_digest(b"", dash_pin.encode("utf-8"))
            s._send_json({"ok": False, "error": "PIN required", "auth_required": True}, status=401)
            return False
        if not hmac.compare_digest(token.encode("utf-8"), dash_pin.encode("utf-8")):
            _record_pin_failure(client_ip)
            sys.stderr.write(f"[dash] 401 unauthorized PIN (GET) from {client_ip}\n")
            s._send_json({"ok": False, "error": "PIN required", "auth_required": True}, status=401)
            return False
        _clear_pin_failures(client_ip)
        return True

    def _acquire_mut_slot(s):
        with _mut_exclusive_lock:
            if _shutdown_scheduled:
                s._send_json(
                    {"ok": False, "error": "Shutting Down", "info": "Идёт перезапуск веб-панели или перезагрузка шлюза. Повторите позже."},
                    status=503,
                )
                return False
            ok = _mut_sem.acquire(blocking=False)
        if not ok:
            s._send_json(
                {"ok": False, "error": "Server Busy", "info": "Сервер занят другой операцией. Повторите через пару секунд."},
                status=503,
            )
            return False
        return True

    @staticmethod
    def _try_acquire_exclusive_mut():
        """Атомарно занимает все слоты _mut_sem, если нет ни одной активной мутации."""
        acquired = 0
        with _mut_exclusive_lock:
            if _shutdown_scheduled:
                return False
            while acquired < _MUT_MAX_CONCURRENCY:
                if not _mut_sem.acquire(blocking=False):
                    for _ in range(acquired):
                        _mut_sem.release()
                    return False
                acquired += 1
        return True

    @staticmethod
    def _set_shutdown_scheduled(val=True):
        global _shutdown_scheduled
        with _mut_exclusive_lock:
            _shutdown_scheduled = bool(val)

    def _restore_sock_timeout(s, timeout=5.0):
        req = getattr(s, "request", None)
        if req is not None:
            try:
                req.settimeout(timeout)
            except Exception:
                pass

    def _call_ctl(s, payload, ctl_timeout, sock_timeout, label):
        s._restore_sock_timeout(sock_timeout)
        try:
            st_c, body_c = bot_ext.ctl_request(payload, timeout=ctl_timeout)
            s._restore_sock_timeout(5.0)
            _invalidate_cache()
            if label == "xray_all" and isinstance(body_c, dict) and isinstance(body_c.get("info"), str):
                body_c = dict(body_c)
                body_c["info"] = _strip_ui_emoji(body_c["info"])
            s._send_json(body_c, status=st_c)
            return
        except TimeoutError as e:
            s._restore_sock_timeout(5.0)
            _invalidate_cache()
            sys.stderr.write(f"[dash] ctl_sock {label} timeout: {e}\n")
            s._send_json({"ok": False, "info": "Превышено время ожидания ответа от службы управления."}, status=504)
            return
        except (FileNotFoundError, ConnectionRefusedError, PermissionError) as e:
            s._restore_sock_timeout(5.0)
            sys.stderr.write(f"[dash] ctl_sock {label} unavailable: {type(e).__name__}: {e}\n")
            s._send_json({"ok": False, "info": "Фоновый сервис управления (tg-bot) сейчас недоступен."}, status=503)
            return
        except Exception as e:
            s._restore_sock_timeout(5.0)
            sys.stderr.write(f"[dash] ctl_sock {label} error ({type(e).__name__}: {e}) — без повтора\n")
            s._send_json({"ok": False, "info": "Ошибка связи со службой управления."}, status=502)
            return

    @staticmethod
    def _release_exclusive_mut():
        for _ in range(_MUT_MAX_CONCURRENCY):
            _mut_sem.release()

    def _acquire_read_slot(s):
        if not _read_sem.acquire(blocking=False):
            s._send_json(
                {"ok": False, "error": "Server Busy", "info": "Сервер занят чтением данных. Повторите через пару секунд."},
                status=503,
            )
            return False
        return True

    def _send_json(s, payload, status=200, extra_headers=None):
        try:
            body_bytes = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
            s.send_response(status)
            s.send_header("Content-type", "application/json; charset=utf-8")
            s._add_sec_headers(no_store=True)
            for k, v in (extra_headers or {}).items():
                s.send_header(k, v)
            s.end_headers()
            s._write_body(body_bytes)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            s.close_connection = True

    def handle_one_request(s):
        try:
            sock = getattr(s, "connection", None) or getattr(s, "request", None)
            head, leftover, err = _read_request_head(sock, s.rfile, time.monotonic() + _HDR_DEADLINE_SEC)
            if err:
                s.close_connection = True
                if err in ("too_large", "too_many_headers"):
                    if sock is not None:
                        try:
                            sock.settimeout(5.0)
                        except OSError:
                            pass
                    s.requestline = ""
                    s.request_version = s.protocol_version
                    s.command = ""
                    s._send_json({"error": "Request Header Fields Too Large"}, status=431)
                return
            if sock is not None:
                try:
                    sock.settimeout(5.0)
                except OSError:
                    pass
            req_line, hdr_bytes = head
            s.raw_requestline = req_line
            orig_rfile = s.rfile
            s.rfile = io.BytesIO(hdr_bytes)
            try:
                parsed_ok = s.parse_request()
            finally:
                if isinstance(orig_rfile, _PrefixReader):
                    orig_rfile._buf = leftover
                    s.rfile = orig_rfile
                elif leftover:
                    s.rfile = _PrefixReader(leftover, orig_rfile)
                else:
                    s.rfile = orig_rfile
            if not parsed_ok:
                return
            mname = "do_" + s.command
            if not hasattr(s, mname):
                s.send_error(501, "Unsupported method")
                return
            getattr(s, mname)()
            s.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError):
            s.close_connection = True

    def _parse_content_length(s, max_bytes=4096):
        get_all = getattr(s.headers, "get_all", None)
        te_vals = get_all("Transfer-Encoding") if callable(get_all) else (
            [s.headers.get("Transfer-Encoding")] if s.headers.get("Transfer-Encoding") else []
        )
        if any(str(v or "").strip() for v in (te_vals or [])):
            return None, 400, "Transfer-Encoding не поддерживается."
        cl_vals = get_all("Content-Length") if callable(get_all) else (
            [s.headers.get("Content-Length")] if s.headers.get("Content-Length") is not None else []
        )
        if not cl_vals:
            return 0, 200, ""
        if len(cl_vals) > 1:
            return None, 400, "Дублирующийся заголовок Content-Length."
        raw = str(cl_vals[0] or "").strip()
        if not raw.isascii() or not raw.isdigit():
            return None, 400, "Некорректный Content-Length."
        clen = int(raw)
        if clen > max_bytes:
            return None, 413, f"Тело запроса превышает лимит {max_bytes} байт."
        return clen, 200, ""

    def _read_json_body(s, max_bytes=4096, timeout=_BODY_DEADLINE_SEC):
        clen, _st, _err = s._parse_content_length(max_bytes=max_bytes)
        if clen is None or clen <= 0 or getattr(s, "rfile", None) is None:
            return None
        sock = getattr(s, "connection", None) or getattr(s, "request", None)
        deadline = time.monotonic() + max(0.05, float(timeout))
        buf = bytearray()
        read_fn = getattr(s.rfile, "read1", None) or s.rfile.read
        while len(buf) < clen:
            rem = deadline - time.monotonic()
            if rem <= 0:
                s.close_connection = True
                raise TimeoutError("Таймаут чтения тела запроса.")
            if sock is not None and hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(max(0.001, rem))
                except OSError:
                    pass
            try:
                chunk = read_fn(min(1024, clen - len(buf)))
            except (TimeoutError, socket.timeout):
                s.close_connection = True
                raise TimeoutError("Таймаут чтения тела запроса.")
            if not chunk:
                return None
            buf.extend(chunk)
        try:
            obj = json.loads(buf.decode("utf-8"))
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None

    def _read_json_body_or_reply(s, bad_msg, max_bytes=4096):
        try:
            body_obj = s._read_json_body(max_bytes=max_bytes)
        except TimeoutError:
            s.close_connection = True
            s._send_json({"ok": False, "info": "Таймаут чтения тела запроса."}, status=408)
            return None, False
        if body_obj is None:
            s._send_json({"ok": False, "info": bad_msg}, status=400)
            return None, False
        return body_obj, True

    def _is_tls_request(s):
        srv = getattr(s, "server", None)
        if srv is not None and isinstance(srv, ThreadedTLSServer):
            return True
        conn = getattr(s, "connection", None)
        return conn is not None and isinstance(conn, ssl.SSLSocket)

    def _is_demo_request(s):
        """Единый предикат demo-режима (не зависит от _tls_active)."""
        return bool(DASH_HTTP_DEMO and not s._is_tls_request())

    def _handle_probe(s, is_demo=False):
        global _demo_probe_last_ts
        clen, cl_st, cl_err = s._parse_content_length()
        if clen is None:
            s._send_json({"ok": False, "info": cl_err}, status=cl_st)
            return
        prev_demo_ts = None
        if is_demo:
            now_m = time.monotonic()
            with _demo_probe_lock:
                elapsed = now_m - _demo_probe_last_ts
                if elapsed < _DEMO_PROBE_COOLDOWN_SEC:
                    wait_s = max(1, int(math.ceil(_DEMO_PROBE_COOLDOWN_SEC - elapsed)))
                    s._send_json(
                        {
                            "ok": False,
                            "error": "Too Many Requests",
                            "info": f"В режиме витрины проверка связи доступна раз в 10 с. Повторите через {wait_s} с.",
                        },
                        status=429,
                        extra_headers={"Retry-After": str(wait_s)},
                    )
                    return
                prev_demo_ts = _demo_probe_last_ts
                _demo_probe_last_ts = now_m
        if not _probe_lock.acquire(blocking=False):
            if prev_demo_ts is not None:
                with _demo_probe_lock:
                    _demo_probe_last_ts = prev_demo_ts
            s._send_json({"ok": False, "info": "Проверка уже выполняется..."}, status=409)
            return
        lock_state = {"handed_off": False}
        try:
            if not s._acquire_read_slot():
                return
            try:
                if getattr(s, "request", None) is not None:
                    try:
                        s.request.settimeout(10.0)
                    except Exception:
                        pass
                res = run_smoke_probe(release_lock=_probe_lock, lock_state=lock_state)
                s._send_json(res, status=200)
            finally:
                if getattr(s, "request", None) is not None:
                    try:
                        s.request.settimeout(5.0)
                    except Exception:
                        pass
                _read_sem.release()
        finally:
            if not lock_state["handed_off"]:
                if prev_demo_ts is not None:
                    with _demo_probe_lock:
                        _demo_probe_last_ts = prev_demo_ts
                _probe_lock.release()

    def do_POST(s):
        if not s._check_host():
            return
        if not s._check_same_origin():
            return
        path = s.path.split("?", 1)[0]
        if s._is_demo_request():
            if path == "/probe":
                s._handle_probe(is_demo=True)
                return
            s._send_json(
                {
                    "ok": False,
                    "error": "Demo Mode",
                    "info": "В режиме витрины управление отключено.",
                },
                status=403,
            )
            return
        if _tls_active and not s._is_tls_request():
            s._send_json(
                {
                    "ok": False,
                    "error": "HTTPS Required",
                    "info": "При активном HTTPS (:443) управление по HTTP (:8888) отключено. Откройте панель по HTTPS.",
                },
                status=403,
            )
            return
        token, tok_err, tok_msg = s._extract_auth_token()
        if tok_err:
            s._send_json({"error": "Bad Request", "info": tok_msg}, status=tok_err)
            return
        client_ip = s.client_address[0]
        retry_after = _pin_retry_after(client_ip)
        if retry_after > 0:
            sys.stderr.write(f"[dash] 429 rate-limit PIN from {client_ip} (retry_after={retry_after}s)\n")
            s._send_json(
                {"error": "Too Many Requests", "info": "Слишком много неверных попыток PIN. Повторите через 5 мин."},
                status=429,
                extra_headers={"Retry-After": str(retry_after)},
            )
            return

        if not hmac.compare_digest(token.encode("utf-8"), _get_dash_pin().encode("utf-8")):
            _record_pin_failure(client_ip)
            sys.stderr.write(f"[dash] 401 unauthorized PIN from {client_ip}\n")
            s._send_json({"error": "Unauthorized"}, status=401)
            return

        if path != "/change_pin":
            _clear_pin_failures(client_ip)
        if path == "/api/service/restart":
            global _self_restart_last_ts
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается service).")
            if not ok_body:
                return
            svc_raw = body_obj.get("service")
            if not isinstance(svc_raw, str) or svc_raw.strip() not in _DASH_RESTART_SERVICES_SET:
                s._send_json({"ok": False, "info": "Недопустимая служба для перезапуска."}, status=400)
                return
            svc_name = svc_raw.strip()
            if not _svc_restart_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезапуск службы уже выполняется..."}, status=409)
                return
            try:
                if svc_name == "pi-dash":
                    if _sys_reboot_lock.locked():
                        s._send_json({"ok": False, "info": "Перезагрузка уже запланирована..."}, status=409)
                        return
                    now_m = time.monotonic()
                    if _self_restart_last_ts > 0.0 and (now_m - _self_restart_last_ts) < _SELF_RESTART_COOLDOWN_SEC:
                        s._send_json({"ok": False, "info": "Перезапуск веб-панели уже запланирован..."}, status=409)
                        return
                    if not s._try_acquire_exclusive_mut():
                        s._send_json({"ok": False, "info": "Выполняется другая операция — повторите через пару секунд."}, status=409)
                        return
                    try:
                        prev_ts = _self_restart_last_ts
                        _self_restart_last_ts = now_m
                        s._set_shutdown_scheduled(True)
                        try:
                            _schedule_delayed_systemctl("restart", target="pi-dash", delay=_DELAYED_ACTION_SEC)
                        except Exception as e:
                            s._set_shutdown_scheduled(False)
                            _self_restart_last_ts = prev_ts
                            _log_err_throttled("service_restart.pi_dash_timer", e)
                            s._send_json({"ok": False, "info": "Не удалось запланировать перезапуск веб-панели."}, status=500)
                            return
                        s._send_json(
                            {
                                "ok": True,
                                "service": "pi-dash",
                                "delayed": True,
                                "info": "Веб-панель перезапускается (через ~1.5 с)...",
                            },
                            status=200,
                        )
                        return
                    finally:
                        s._release_exclusive_mut()
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl(
                        {"action": "service_restart", "service": svc_name},
                        ctl_timeout=45.0,
                        sock_timeout=50.0,
                        label=f"service_restart {svc_name}",
                    )
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _svc_restart_lock.release()
        if path == "/api/system/reboot":
            global _sys_reboot_last_ts
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if clen > 0:
                _, ok_body = s._read_json_body_or_reply("Некорректный JSON.")
                if not ok_body:
                    return
            if not _sys_reboot_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезагрузка уже запланирована..."}, status=409)
                return
            try:
                if not _svc_restart_lock.acquire(blocking=False):
                    s._send_json({"ok": False, "info": "Перезапуск службы уже выполняется..."}, status=409)
                    return
                try:
                    now_m = time.monotonic()
                    if _sys_reboot_last_ts > 0.0 and (now_m - _sys_reboot_last_ts) < _REBOOT_COOLDOWN_SEC:
                        s._send_json({"ok": False, "info": "Перезагрузка уже запланирована..."}, status=409)
                        return
                    if not s._try_acquire_exclusive_mut():
                        s._send_json({"ok": False, "info": "Выполняется другая операция — повторите через пару секунд."}, status=409)
                        return
                    try:
                        prev_ts = _sys_reboot_last_ts
                        _sys_reboot_last_ts = now_m
                        s._set_shutdown_scheduled(True)
                        try:
                            _schedule_delayed_systemctl("reboot", delay=_DELAYED_ACTION_SEC)
                        except Exception as e:
                            s._set_shutdown_scheduled(False)
                            _sys_reboot_last_ts = prev_ts
                            _log_err_throttled("system_reboot.timer", e)
                            s._send_json({"ok": False, "info": "Не удалось запланировать перезагрузку шлюза."}, status=500)
                            return
                        s._send_json(
                            {
                                "ok": True,
                                "delayed": True,
                                "info": "Шлюз перезагружается (через ~1.5 с). Связь вернётся через 1–2 минуты.",
                            },
                            status=200,
                        )
                        return
                    finally:
                        s._release_exclusive_mut()
                finally:
                    _svc_restart_lock.release()
            finally:
                _sys_reboot_lock.release()
        if path == "/api/updates/check":
            global _updates_last_attempt_ts
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if clen > 0:
                _, ok_body = s._read_json_body_or_reply("Некорректный JSON.")
                if not ok_body:
                    return
            if not _updates_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Проверка обновлений уже выполняется..."}, status=409)
                return
            handed_off = False
            try:
                now_m = time.monotonic()
                if _updates_last_attempt_ts > 0.0 and (now_m - _updates_last_attempt_ts) < _UPDATES_COOLDOWN_SEC:
                    cached = _read_cached_updates_payload()
                    if not cached.get("never_checked"):
                        cached["cooldown"] = True
                        s._send_json(cached, status=200)
                        return
                _updates_last_attempt_ts = now_m
                s._restore_sock_timeout(_UPDATES_CHECK_TIMEOUT_SEC + 5.0)
                box = {}

                def _do_check():
                    try:
                        res_local = bot_ext.check_bin_updates(force=True)
                    except Exception as exc_bin:
                        box["err"] = exc_bin
                        return
                    try:
                        proj_local = bot_ext.check_project_update(force=True)
                    except Exception as e_proj:
                        _log_err_throttled("updates_check.project", e_proj)
                        proj_local = {
                            "configured": False,
                            "mode": "releases",
                            "repo": "",
                            "ref": "",
                            "installed_version": None,
                            "installed_sha": None,
                            "latest_version": None,
                            "latest_sha": None,
                            "status": "unknown",
                            "url": "",
                            "published_at": "",
                            "error": "Не удалось проверить обновление проекта.",
                            "cooldown": False,
                        }
                    box["res"] = res_local
                    box["proj"] = proj_local

                worker = threading.Thread(target=_do_check, name="upd-check", daemon=True)
                worker.start()
                worker.join(timeout=_UPDATES_CHECK_TIMEOUT_SEC)
                s._restore_sock_timeout(5.0)
                if worker.is_alive():
                    def _reap_upd():
                        try:
                            worker.join()
                        finally:
                            _updates_lock.release()
                    try:
                        threading.Thread(target=_reap_upd, name="upd-reaper", daemon=True).start()
                        handed_off = True
                    except Exception as e_r:
                        _log_err_throttled("updates_check.reaper", e_r)
                    s._send_json({"ok": False, "info": "Превышено время ожидания проверки обновлений."}, status=504)
                    return
                if "err" in box:
                    _log_err_throttled("updates_check", box["err"])
                    s._send_json({"ok": False, "info": "Не удалось проверить обновления."}, status=500)
                    return
                payload = _sanitize_updates_payload(box.get("res"), demo=False, project=box.get("proj"))
                _store_updates_cache(payload)
                s._send_json(payload, status=200)
                return
            finally:
                s._restore_sock_timeout(5.0)
                if not handed_off:
                    _updates_lock.release()
        if path == "/api/net_top":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if clen > 0:
                _, ok_body = s._read_json_body_or_reply("Некорректный JSON.")
                if not ok_body:
                    return
            now_m = time.monotonic()
            with _net_top_cache_lock:
                if now_m - _net_top_cache["ts"] < _NET_TOP_CACHE_TTL:
                    s._send_json({"ok": True, "items": list(_net_top_cache["items"])}, status=200)
                    return
            if not _net_top_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Топ активных устройств уже загружается..."}, status=409)
                return
            try:
                if not s._acquire_read_slot():
                    return
                try:
                    items = bot_ext.get_net_top(limit=10)
                    with _net_top_cache_lock:
                        _net_top_cache["ts"] = time.monotonic()
                        _net_top_cache["items"] = list(items)
                    s._send_json({"ok": True, "items": items}, status=200)
                except Exception as e:
                    _log_err_throttled("net_top", e)
                    s._send_json({"ok": False, "items": [], "info": "Не удалось получить список активных устройств."}, status=500)
                finally:
                    _read_sem.release()
            finally:
                _net_top_lock.release()
            return
        if path == "/wg_profile":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается name).")
            if not ok_body:
                return
            prof_name = body_obj.get("name")
            if not isinstance(prof_name, str) or not bot_ext._is_valid_wg_profile_name(prof_name):
                s._send_json({"ok": False, "info": "Некорректное имя профиля WireGuard."}, status=400)
                return
            if not _wg_profile_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Переключение профиля уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl({"action": "wg_switch", "name": prof_name}, ctl_timeout=85.0, sock_timeout=90.0, label="wg_switch")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _wg_profile_lock.release()
            return
        if path == "/p2p_block":
            clen_val, cl_st, cl_err = s._parse_content_length()
            if clen_val is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if clen_val > 0:
                body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается enable: bool).")
                if not ok_body:
                    return
                if "enable" in body_obj and not isinstance(body_obj["enable"], bool):
                    s._send_json({"ok": False, "info": "Некорректное поле enable (ожидается bool)."}, status=400)
                    return
            else:
                body_obj = None
            if not _p2p_block_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление P2P-правила уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    has_explicit = (body_obj is not None and "enable" in body_obj)
                    ipc_payload = {"action": "p2p_block", "enable": body_obj["enable"]} if has_explicit else {"action": "p2p_block"}
                    s._call_ctl(ipc_payload, ctl_timeout=50.0, sock_timeout=55.0, label="p2p_block")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _p2p_block_lock.release()
            return
        if path == "/api/logs":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if clen > 0:
                body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается unit, level, limit).")
                if not ok_body:
                    return
            else:
                body_obj = {}
            unit = body_obj.get("unit", "all")
            level = body_obj.get("level", "warn")
            limit = body_obj.get("limit", 60)
            if not isinstance(unit, str) or unit.strip() not in _ALLOWED_LOG_UNITS:
                s._send_json({"ok": False, "info": "Некорректный параметр unit."}, status=400)
                return
            if not isinstance(level, str) or level.strip().lower() not in _ALLOWED_LOG_LEVELS:
                s._send_json({"ok": False, "info": "Некорректный параметр level (ожидается warn или info)."}, status=400)
                return
            if not isinstance(limit, int) or isinstance(limit, bool):
                s._send_json({"ok": False, "info": "Некорректный параметр limit (ожидается целое число)."}, status=400)
                return
            unit_s = unit.strip()
            level_s = level.strip().lower()
            limit_n = max(10, min(100, limit))
            cache_key = (unit_s, level_s, limit_n)
            now_m = time.monotonic()
            with _logs_cache_lock:
                cached = _logs_cache.get(cache_key)
                if cached and (now_m - cached[0]) < _LOGS_CACHE_TTL:
                    s._send_json({"ok": True, "unit": unit_s, "level": level_s, "entries": list(cached[1])}, status=200)
                    return
            if not _logs_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Логи уже загружаются..."}, status=409)
                return
            try:
                if not s._acquire_read_slot():
                    return
                try:
                    if getattr(s, "request", None) is not None:
                        try:
                            s.request.settimeout(12.0)
                        except Exception:
                            pass
                    ok_l, entries, err_l = bot_ext.get_journal_entries(
                        unit=unit_s,
                        level=level_s,
                        limit=limit_n,
                        extra_secrets=(_get_dash_pin(),),
                    )
                finally:
                    if getattr(s, "request", None) is not None:
                        try:
                            s.request.settimeout(5.0)
                        except Exception:
                            pass
                    _read_sem.release()
            finally:
                _logs_lock.release()
            if ok_l:
                with _logs_cache_lock:
                    now_c = time.monotonic()
                    if len(_logs_cache) >= 16:
                        expired = [k for k, v in _logs_cache.items() if (now_c - v[0]) >= _LOGS_CACHE_TTL]
                        for k in expired:
                            _logs_cache.pop(k, None)
                        if len(_logs_cache) >= 16:
                            oldest = min(_logs_cache, key=lambda k: _logs_cache[k][0])
                            _logs_cache.pop(oldest, None)
                    _logs_cache[cache_key] = (now_c, list(entries))
                s._send_json({"ok": True, "unit": unit_s, "level": level_s, "entries": entries}, status=200)
            else:
                s._send_json(
                    {"ok": False, "unit": unit_s, "level": level_s, "entries": [], "info": err_l or "Ошибка чтения журнала."},
                    status=500,
                )
            return
        if path == "/change_pin":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается current_pin и new_pin).")
            if not ok_body:
                return
            current_pin = body_obj.get("current_pin")
            new_pin = body_obj.get("new_pin")
            if not isinstance(current_pin, str) or not isinstance(new_pin, str):
                s._send_json({"ok": False, "info": "Поля current_pin и new_pin должны быть строками."}, status=400)
                return
            if not hmac.compare_digest(current_pin.encode("utf-8"), _get_dash_pin().encode("utf-8")):
                _record_pin_failure(client_ip)
                sys.stderr.write(f"[dash] 401 unauthorized current_pin on /change_pin from {client_ip}\n")
                s._send_json({"ok": False, "error": "Unauthorized", "info": "Неверный текущий PIN."}, status=401)
                return
            _clear_pin_failures(client_ip)
            ok_v, err_v = _validate_new_pin(new_pin)
            if not ok_v:
                s._send_json({"ok": False, "info": err_v}, status=400)
                return
            if not _pin_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Смена PIN уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    if not hmac.compare_digest(current_pin.encode("utf-8"), _get_dash_pin().encode("utf-8")):
                        _record_pin_failure(client_ip)
                        sys.stderr.write(f"[dash] 401 unauthorized current_pin on /change_pin from {client_ip}\n")
                        s._send_json({"ok": False, "error": "Unauthorized", "info": "Неверный текущий PIN."}, status=401)
                        return
                    try:
                        _update_dash_env_pin(DASH_ENV_FILE, new_pin)
                    except Exception as e:
                        sys.stderr.write(f"[dash] Ошибка записи {DASH_ENV_FILE}: {e}\n")
                        s._send_json({"ok": False, "info": "Не удалось сохранить PIN на диск."}, status=500)
                        return
                    _set_dash_pin(new_pin)
                    s._send_json({"ok": True}, status=200)
                finally:
                    _mut_sem.release()
            finally:
                _pin_lock.release()
            return
        if path == "/bypass":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается mac и enable).")
            if not ok_body:
                return
            raw_mac_val = body_obj.get("mac")
            enable = body_obj.get("enable")
            if not isinstance(raw_mac_val, str) or not isinstance(enable, bool):
                s._send_json({"ok": False, "info": "Некорректный MAC-адрес или параметр переключения."}, status=400)
                return
            raw_mac = raw_mac_val.strip().lower()
            if not _MAC_RE.match(raw_mac) or not bot_ext.is_valid_unicast_mac(raw_mac):
                s._send_json({"ok": False, "info": "Некорректный MAC-адрес."}, status=400)
                return
            if not _bypass_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление списка обхода уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    gw_mac = _get_gateway_mac(refresh=enable)
                    if enable and not gw_mac:
                        s._send_json({"ok": False, "info": "Не удалось определить MAC шлюза — обход временно недоступен."}, status=503)
                        return
                    if enable and raw_mac == gw_mac:
                        s._send_json({"ok": False, "info": "Нельзя включить обход для шлюза по умолчанию."}, status=400)
                        return
                    ok_b, cur_b, info_b = bot_ext.set_bypass_mac(raw_mac, enable)
                    _invalidate_cache()
                    s._send_json(
                        {"ok": bool(ok_b), "mac": raw_mac, "bypass": bool(cur_b), "info": info_b},
                        status=200 if ok_b else 500,
                    )
                finally:
                    _mut_sem.release()
            finally:
                _bypass_lock.release()
            return
        if path == "/ag_pause":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается minutes: 0, 15, 30 или 60).")
            if not ok_body:
                return
            minutes = body_obj.get("minutes")
            if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes not in _ALLOWED_AG_PAUSE_MINUTES:
                s._send_json({"ok": False, "info": "Некорректное поле minutes (ожидается 0, 15, 30 или 60)."}, status=400)
                return
            if not _ag_pause_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление паузы AdGuard уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl({"action": "ag_pause", "minutes": minutes}, ctl_timeout=35.0, sock_timeout=40.0, label="ag_pause")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _ag_pause_lock.release()
            return
        if path == "/probe":
            s._handle_probe(is_demo=False)
            return
        if path == "/restart":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if not _restart_wg_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезапуск VPN уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl({"action": "restart"}, ctl_timeout=40.0, sock_timeout=45.0, label="restart")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _restart_wg_lock.release()
        elif path == "/routes":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if not _routes_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление маршрутов уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl({"action": "routes"}, ctl_timeout=50.0, sock_timeout=55.0, label="routes")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _routes_lock.release()
        elif path == "/xray_all":
            clen_val, cl_st, cl_err = s._parse_content_length()
            if clen_val is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            has_body = (clen_val > 0)
            if has_body:
                body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается enable: bool).")
                if not ok_body:
                    return
                if "enable" in body_obj and not isinstance(body_obj["enable"], bool):
                    s._send_json({"ok": False, "info": "Некорректное поле enable (ожидается bool)."}, status=400)
                    return
            else:
                body_obj = None
            if not _xray_all_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Переключение режима уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    has_explicit_enable = (body_obj is not None and "enable" in body_obj)
                    ipc_payload = {"action": "xray_all", "enable": body_obj["enable"]} if has_explicit_enable else {"action": "xray_all"}
                    s._call_ctl(ipc_payload, ctl_timeout=65.0, sock_timeout=70.0, label="xray_all")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _xray_all_lock.release()
            return
        elif path == "/dns":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            if not _dns_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезапуск AdGuard уже выполняется..."}, status=409)
                return
            try:
                if not s._acquire_mut_slot():
                    return
                try:
                    s._call_ctl({"action": "dns"}, ctl_timeout=55.0, sock_timeout=60.0, label="dns")
                    return
                finally:
                    s._restore_sock_timeout(5.0)
                    _mut_sem.release()
            finally:
                _dns_lock.release()
        else:
            s._send_json({"error": "Not Found"}, status=404)
            return

    def do_GET(s):
        if not s._check_host():
            return
        path = s.path.split("?", 1)[0]
        is_demo = s._is_demo_request()
        if path == "/api":
            if is_demo:
                s._send_json(_sanitize_api_for_demo(dat()))
                return
            if not s._check_get_auth():
                return
            s._send_json(dat())
        elif path == "/api/updates":
            if is_demo:
                s._send_json(_demo_updates_payload(), status=200)
                return
            if not s._check_get_auth():
                return
            s._send_json(_read_cached_updates_payload(), status=200)
        elif path == "/api/history":
            qs_raw = s.path.split("?", 1)[1] if "?" in s.path else ""
            qs = urllib.parse.parse_qs(qs_raw, keep_blank_values=True)
            if not is_demo and not s._check_get_auth():
                return
            if "range" in qs:
                req_rng = (qs.get("range") or [""])[0]
                norm_rng, step_sec, pts = _history.query(req_rng)
                hist_resp = {
                    "range": norm_rng,
                    "step": step_sec,
                    "step_sec": step_sec,
                    "points": pts,
                }
            else:
                hist_resp = {"step": _HIST_STEP_SEC, "points": _history.snapshot()}
            if is_demo:
                hist_resp["http_demo"] = True
            s._send_json(hist_resp)
        elif path == "/manifest.webmanifest":
            try:
                s.send_response(200)
                s.send_header("Content-type", "application/manifest+json; charset=utf-8")
                s._add_sec_headers(no_store=False)
                s.send_header("Cache-Control", "public, max-age=3600")
                s.end_headers()
                s._write_body(_PWA_MANIFEST_BYTES)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True
        elif path == "/icon-192.png":
            try:
                s.send_response(200)
                s.send_header("Content-type", "image/png")
                s._add_sec_headers(no_store=False)
                s.send_header("Cache-Control", "public, max-age=86400")
                s.end_headers()
                s._write_body(_ICON_192_PNG)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True
        elif path == "/icon-512.png":
            try:
                s.send_response(200)
                s.send_header("Content-type", "image/png")
                s._add_sec_headers(no_store=False)
                s.send_header("Cache-Control", "public, max-age=86400")
                s.end_headers()
                s._write_body(_ICON_512_PNG)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True
        elif path == "/sw.js":
            try:
                s.send_response(200)
                s.send_header("Content-type", "application/javascript; charset=utf-8")
                s._add_sec_headers(no_store=False)
                s.send_header("Cache-Control", "no-cache")
                s.end_headers()
                s._write_body(_SW_JS_BYTES)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True
        elif path == "/":
            try:
                s.send_response(200)
                s.send_header("Content-type", "text/html; charset=utf-8")
                s._add_sec_headers(no_store=True)
                s.end_headers()
                s._write_body(P_DEMO_BYTES if is_demo else P_BYTES)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True
        else:
            try:
                s.send_response(404)
                s.send_header("Content-type", "text/plain; charset=utf-8")
                s._add_sec_headers(no_store=True)
                s.end_headers()
                s._write_body(b"Not Found")
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                s.close_connection = True


class ThreadedDashServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16
    _req_sem = threading.BoundedSemaphore(8)

    def process_request(self, request, client_address):
        if not self._req_sem.acquire(blocking=False):
            try:
                request.settimeout(0.1)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"X-Frame-Options: DENY\r\n"
                    b"X-Content-Type-Options: nosniff\r\n"
                    b"Referrer-Policy: no-referrer\r\n"
                    + f"Content-Security-Policy: {_CSP_HEADER}\r\n".encode("ascii")
                    + b"Cache-Control: no-store\r\n"
                    b"Pragma: no-cache\r\n"
                    b"Connection: close\r\n\r\n"
                    b"Server busy"
                )
            except (OSError, TimeoutError):
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._req_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._req_sem.release()


class ThreadedTLSServer(ThreadedDashServer):
    """Опциональный HTTPS-сервер: неблокирующий accept с TLS-рукопожатием в рабочем потоке под отдельным _req_sem."""

    _req_sem = threading.BoundedSemaphore(6)

    def __init__(self, server_address, RequestHandlerClass, cert_file=None, key_file=None, bind_and_activate=True):
        cert_path = DASH_TLS_CERT if cert_file is None else cert_file
        key_path = DASH_TLS_KEY if key_file is None else key_file
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self._ssl_ctx = ctx
        super().__init__(server_address, RequestHandlerClass, bind_and_activate=bind_and_activate)

    def process_request(self, request, client_address):
        if not self._req_sem.acquire(blocking=False):
            # До TLS handshake нельзя слать plaintext HTTP 503 и звать unwrap() на accept-потоке.
            self.shutdown_request(request)
            return
        try:
            http.server.ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self._req_sem.release()
            raise

    def get_request(self):
        conn, client_addr = super().get_request()
        try:
            ssl_conn = self._ssl_ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
            return ssl_conn, client_addr
        except Exception:
            try:
                conn.close()
            except OSError:
                pass
            raise

    def process_request_thread(self, request, client_address):
        try:
            deadline = time.monotonic() + 5.0
            try:
                request.setblocking(False)
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("TLS handshake deadline exceeded")
                    try:
                        request.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        r_ready, _, _ = select.select([request], [], [], rem)
                        if not r_ready:
                            raise TimeoutError("TLS handshake read timeout")
                    except ssl.SSLWantWriteError:
                        _, w_ready, _ = select.select([], [request], [], rem)
                        if not w_ready:
                            raise TimeoutError("TLS handshake write timeout")
                request.setblocking(True)
                request.settimeout(5.0)
                request._vpnpi_tls_ok = True
            except (ssl.SSLError, TimeoutError, socket.timeout, OSError, ValueError):
                self.shutdown_request(request)
                return
            http.server.ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self._req_sem.release()

    def shutdown_request(self, request):
        if isinstance(request, ssl.SSLSocket) and getattr(request, "_vpnpi_tls_ok", False):
            try:
                request.settimeout(0.5)
                raw = request.unwrap()
                if raw is not None:
                    request = raw
            except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
                pass
        super().shutdown_request(request)


def _tls_files_readable(cert_file=None, key_file=None):
    cert_path = DASH_TLS_CERT if cert_file is None else cert_file
    key_path = DASH_TLS_KEY if key_file is None else key_file
    if not cert_path or not key_path:
        return False
    return (
        os.path.isfile(cert_path)
        and os.path.isfile(key_path)
        and os.access(cert_path, os.R_OK)
        and os.access(key_path, os.R_OK)
    )


def _start_tls_server_if_configured(cert_file=None, key_file=None, port=None, bind_host="0.0.0.0"):
    global _tls_active
    cert_path = DASH_TLS_CERT if cert_file is None else cert_file
    key_path = DASH_TLS_KEY if key_file is None else key_file
    tls_port = DASH_TLS_PORT if port is None else int(port)
    if not _tls_files_readable(cert_path, key_path):
        sys.stderr.write(
            f"[dash] Предупреждение: TLS-файлы недоступны для чтения "
            f"({cert_path}, {key_path}) — HTTPS :{tls_port} не запущен.\n"
        )
        return None
    try:
        srv = ThreadedTLSServer((bind_host, tls_port), H, cert_file=cert_path, key_file=key_path)
    except Exception as e:
        sys.stderr.write(f"[dash] Ошибка запуска HTTPS :{tls_port}: {type(e).__name__}: {e}\n")
        return None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _tls_active = True
    return srv


def _wait_for_shutdown(tls_srv=None, http_srv=None, stop_event=None):
    """Ожидает SIGTERM/SIGINT и корректно останавливает TLS- и HTTP-серверы."""
    ev = threading.Event() if stop_event is None else stop_event
    prev_handlers = {}

    def _on_signal(_signum, _frame):
        ev.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass
    try:
        while not ev.is_set():
            ev.wait(timeout=0.5)
    except KeyboardInterrupt:
        ev.set()
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass
    for label, srv in (("tls", tls_srv), ("http", http_srv)):
        if srv is None:
            continue
        try:
            srv.shutdown()
        except Exception as e:
            _log_err_throttled(f"shutdown.{label}_shutdown", e)
        try:
            srv.server_close()
        except Exception as e:
            _log_err_throttled(f"shutdown.{label}_close", e)
    return ev


if __name__ == "__main__":
    _cache_delay = _cold_boot_delay(0.0, _CACHE_BOOT_DELAY_SEC)
    if _cache_delay > 0:
        _cache_timer = threading.Timer(_cache_delay, _trigger_cache_refresh_bg)
        _cache_timer.daemon = True
        _cache_timer.start()
    else:
        _trigger_cache_refresh_bg()
    _ping_delay = _cold_boot_delay(0.0, _PING_BOOT_DELAY_SEC)
    threading.Thread(target=ping_loop, kwargs={"initial_delay": _ping_delay}, daemon=True).start()
    threading.Thread(target=mon, daemon=True).start()
    _tls_srv = _start_tls_server_if_configured()
    _http_srv = None
    if _should_start_http_server():
        _http_srv = ThreadedDashServer(("0.0.0.0", 8888), H)
        threading.Thread(target=_http_srv.serve_forever, daemon=True).start()
    else:
        sys.stderr.write("[dash] HTTPS активен и DASH_HTTP_DEMO=0 — HTTP :8888 отключён.\n")
    _wait_for_shutdown(_tls_srv, _http_srv)
