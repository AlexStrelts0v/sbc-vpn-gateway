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
_ALLOWED_LOG_SINCE = frozenset(("24h", "boot", "all", "12h", "1h"))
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
    cmd.extend(["--", str(target)])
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

_STATIC_DIR = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pi_dash_static"))
_STATIC_ALLOWLIST = frozenset((
    "index.html",
    "theme.js",
    "style.css",
    "app.js",
    "sw.js",
    "manifest.webmanifest",
    "icon-192.png",
    "icon-512.png",
))


def _load_static_bytes(name):
    """Загружает разрешённый статический файл из opt/pi_dash_static/ с защитой от symlink и path traversal."""
    if name not in _STATIC_ALLOWLIST:
        raise ValueError(f"Disallowed static asset: {name!r}")
    path = os.path.join(_STATIC_DIR, name)
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink static asset: {name!r}")
    real_path = os.path.realpath(path)
    if not real_path.startswith(_STATIC_DIR + os.sep):
        raise ValueError(f"Static asset escapes static dir: {name!r}")
    with open(real_path, "rb") as f:
        return f.read()


def _build_csp_header(html_doc):
    """Формирует строгий CSP для внешних скриптов ('self') и SHA-256 хэшей любых inline <script>-блоков."""
    script_tokens = ["'self'"]
    for body in re.findall(r"<script>(.*?)</script>", html_doc, re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
        script_tokens.append(f"'sha256-{digest}'")
    script_src = " ".join(script_tokens)
    return (
        f"default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )


_THEME_JS_BYTES = _load_static_bytes("theme.js")
_STYLE_CSS_BYTES = _load_static_bytes("style.css")
_APP_JS_BYTES = _load_static_bytes("app.js")
_SW_JS_BYTES = _load_static_bytes("sw.js")
_PWA_MANIFEST_BYTES = _load_static_bytes("manifest.webmanifest")
_ICON_192_PNG = _load_static_bytes("icon-192.png")
_ICON_512_PNG = _load_static_bytes("icon-512.png")
_INDEX_HTML_TEMPLATE = _load_static_bytes("index.html").decode("utf-8")

_THEME_VER = hashlib.sha256(_THEME_JS_BYTES).hexdigest()[:8]
_CSS_VER = hashlib.sha256(_STYLE_CSS_BYTES).hexdigest()[:8]
_APP_VER = hashlib.sha256(_APP_JS_BYTES).hexdigest()[:8]

_HTML_WITH_ASSETS = (
    _INDEX_HTML_TEMPLATE
    .replace("__VPNPI_THEME_VER__", _THEME_VER, 1)
    .replace("__VPNPI_CSS_VER__", _CSS_VER, 1)
    .replace("__VPNPI_APP_VER__", _APP_VER, 1)
)

_STATIC_ROUTES = {
    "/style.css": (_STYLE_CSS_BYTES, "text/css; charset=utf-8", "public, max-age=31536000, immutable"),
    "/theme.js": (_THEME_JS_BYTES, "application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "/app.js": (_APP_JS_BYTES, "application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
    "/sw.js": (_SW_JS_BYTES, "application/javascript; charset=utf-8", "no-cache"),
    "/manifest.webmanifest": (_PWA_MANIFEST_BYTES, "application/manifest+json; charset=utf-8", "public, max-age=3600"),
    "/icon-192.png": (_ICON_192_PNG, "image/png", "public, max-age=86400"),
    "/icon-512.png": (_ICON_512_PNG, "image/png", "public, max-age=86400"),
}

_DEVICE_MODEL = _safe_device_model()
_NORMAL_TITLE = f"NetGate · {html.escape(_DEVICE_MODEL, quote=True)}" if _DEVICE_MODEL else "NetGate"
P_DEMO = _HTML_WITH_ASSETS.replace("__VPNPI_TITLE__", "NetGate", 1).replace("__VPNPI_BODY_ATTR__", ' data-http-demo="1"', 1)
P = _HTML_WITH_ASSETS.replace("__VPNPI_TITLE__", _NORMAL_TITLE, 1).replace("__VPNPI_BODY_ATTR__", "", 1)
_CSP_HEADER = _build_csp_header(P)
P_BYTES = P.encode("utf-8")
P_DEMO_BYTES = P_DEMO.encode("utf-8")

def _reset_delayed_action_state(action, target=None, scheduled_ts=None):
    global _self_restart_last_ts, _sys_reboot_last_ts
    if action == "reboot":
        with _sys_reboot_lock:
            with _svc_restart_lock:
                if scheduled_ts is None or _sys_reboot_last_ts == scheduled_ts:
                    _sys_reboot_last_ts = 0.0
                    H._set_shutdown_scheduled(False)
    elif action == "restart" and target == "pi-dash":
        with _svc_restart_lock:
            if scheduled_ts is None or _self_restart_last_ts == scheduled_ts:
                _self_restart_last_ts = 0.0
                H._set_shutdown_scheduled(False)
    else:
        H._set_shutdown_scheduled(False)


def _schedule_delayed_systemctl(action, target=None, delay=_DELAYED_ACTION_SEC):
    """Отложенно запускает systemctl restart pi-dash или systemctl reboot через threading.Timer."""
    if action == "reboot":
        cmd = ["systemctl", "reboot"]
        scheduled_ts = _sys_reboot_last_ts
    elif action == "restart" and target == "pi-dash":
        cmd = ["systemctl", "restart", "pi-dash"]
        scheduled_ts = _self_restart_last_ts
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
                _reset_delayed_action_state(action, target, scheduled_ts=scheduled_ts)
        except Exception as e:
            _log_err_throttled(f"delayed_systemctl.{action}", e)
            _reset_delayed_action_state(action, target, scheduled_ts=scheduled_ts)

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
                sp.run(["ping", "-n", "-c", "1", "-W", "1", "--", gw_ip], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=2)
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
        timed_out = False
        try:
            while len(buf) < clen:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    timed_out = True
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
                    timed_out = True
                    s.close_connection = True
                    raise TimeoutError("Таймаут чтения тела запроса.")
                if not chunk:
                    return None
                buf.extend(chunk)
        finally:
            if not timed_out:
                s._restore_sock_timeout(5.0)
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
                s._restore_sock_timeout(10.0)
                res = run_smoke_probe(release_lock=_probe_lock, lock_state=lock_state)
                s._send_json(res, status=200)
            finally:
                s._restore_sock_timeout(5.0)
                _read_sem.release()
        finally:
            if not lock_state["handed_off"]:
                if prev_demo_ts is not None:
                    with _demo_probe_lock:
                        _demo_probe_last_ts = prev_demo_ts
                _probe_lock.release()

    _SIMPLE_CTL_ROUTES = {
        "/restart": {
            "action": "restart",
            "lock_name": "_restart_wg_lock",
            "busy_msg": "Перезапуск VPN уже выполняется...",
            "ctl_timeout": 40.0,
            "sock_timeout": 45.0,
            "label": "restart",
        },
        "/routes": {
            "action": "routes",
            "lock_name": "_routes_lock",
            "busy_msg": "Обновление маршрутов уже выполняется...",
            "ctl_timeout": 50.0,
            "sock_timeout": 55.0,
            "label": "routes",
        },
        "/dns": {
            "action": "dns",
            "lock_name": "_dns_lock",
            "busy_msg": "Перезапуск AdGuard уже выполняется...",
            "ctl_timeout": 55.0,
            "sock_timeout": 60.0,
            "label": "dns",
        },
    }

    _POST_ROUTES = {
        "/api/service/restart": "_post_service_restart",
        "/api/system/reboot": "_post_system_reboot",
        "/api/updates/check": "_post_updates_check",
        "/api/net_top": "_post_net_top",
        "/wg_profile": "_post_wg_profile",
        "/p2p_block": "_post_p2p_block",
        "/api/logs": "_post_api_logs",
        "/change_pin": "_post_change_pin",
        "/bypass": "_post_bypass",
        "/ag_pause": "_post_ag_pause",
        "/probe": "_post_probe",
        "/restart": "_post_restart",
        "/routes": "_post_routes",
        "/xray_all": "_post_xray_all",
        "/dns": "_post_dns",
    }

    def _handle_simple_ctl(s, spec):
        clen, cl_st, cl_err = s._parse_content_length()
        if clen is None:
            s._send_json({"ok": False, "info": cl_err}, status=cl_st)
            return
        lock = globals()[spec["lock_name"]]
        if not lock.acquire(blocking=False):
            s._send_json({"ok": False, "info": spec["busy_msg"]}, status=409)
            return
        try:
            if not s._acquire_mut_slot():
                return
            try:
                s._call_ctl(
                    {"action": spec["action"]},
                    ctl_timeout=spec["ctl_timeout"],
                    sock_timeout=spec["sock_timeout"],
                    label=spec["label"],
                )
                return
            finally:
                s._restore_sock_timeout(5.0)
                _mut_sem.release()
        finally:
            lock.release()

    def _post_service_restart(s, _client_ip):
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
                    ctl_timeout=55.0,
                    sock_timeout=60.0,
                    label=f"service_restart {svc_name}",
                )
                return
            finally:
                s._restore_sock_timeout(5.0)
                _mut_sem.release()
        finally:
            _svc_restart_lock.release()

    def _post_system_reboot(s, _client_ip):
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

    def _post_updates_check(s, _client_ip):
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
                bin_box = {}
                proj_box = {}

                def _run_bin():
                    try:
                        bin_box["res"] = bot_ext.check_bin_updates(force=True)
                    except Exception as exc_bin:
                        bin_box["err"] = exc_bin

                def _run_proj():
                    try:
                        proj_box["proj"] = bot_ext.check_project_update(force=True)
                    except Exception as e_proj:
                        _log_err_throttled("updates_check.project", e_proj)
                        proj_box["proj"] = {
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

                t_bin = threading.Thread(target=_run_bin, name="upd-bin", daemon=True)
                t_proj = threading.Thread(target=_run_proj, name="upd-proj", daemon=True)
                t_bin.start()
                t_proj.start()
                t_bin.join()
                t_proj.join()
                if "err" in bin_box:
                    box["err"] = bin_box["err"]
                    return
                res_local = bin_box.get("res")
                proj_local = proj_box.get("proj")
                payload_local = _sanitize_updates_payload(res_local, demo=False, project=proj_local)
                _store_updates_cache(payload_local)
                box["payload"] = payload_local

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
            s._send_json(box["payload"], status=200)
            return
        finally:
            s._restore_sock_timeout(5.0)
            if not handed_off:
                _updates_lock.release()

    def _post_net_top(s, _client_ip):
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

    def _post_wg_profile(s, _client_ip):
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
                s._call_ctl({"action": "wg_switch", "name": prof_name}, ctl_timeout=120.0, sock_timeout=125.0, label="wg_switch")
                return
            finally:
                s._restore_sock_timeout(5.0)
                _mut_sem.release()
        finally:
            _wg_profile_lock.release()

    def _post_p2p_block(s, _client_ip):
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

    def _post_api_logs(s, _client_ip):
        clen, cl_st, cl_err = s._parse_content_length()
        if clen is None:
            s._send_json({"ok": False, "info": cl_err}, status=cl_st)
            return
        if clen > 0:
            body_obj, ok_body = s._read_json_body_or_reply("Некорректный JSON (ожидается unit, level, limit, since).")
            if not ok_body:
                return
        else:
            body_obj = {}
        unit = body_obj.get("unit", "all")
        level = body_obj.get("level", "warn")
        limit = body_obj.get("limit", 60)
        since = body_obj.get("since")
        if not isinstance(unit, str) or unit.strip() not in _ALLOWED_LOG_UNITS:
            s._send_json({"ok": False, "info": "Некорректный параметр unit."}, status=400)
            return
        if not isinstance(level, str) or level.strip().lower() not in _ALLOWED_LOG_LEVELS:
            s._send_json({"ok": False, "info": "Некорректный параметр level (ожидается warn или info)."}, status=400)
            return
        if not isinstance(limit, int) or isinstance(limit, bool):
            s._send_json({"ok": False, "info": "Некорректный параметр limit (ожидается целое число)."}, status=400)
            return
        if since is not None and (not isinstance(since, str) or since.strip().lower() not in _ALLOWED_LOG_SINCE):
            s._send_json({"ok": False, "info": "Некорректный параметр since (ожидается 1h, 12h, 24h, boot или all)."}, status=400)
            return
        unit_s = unit.strip()
        level_s = level.strip().lower()
        limit_n = max(10, min(100, limit))
        since_s = since.strip().lower() if since is not None else ("24h" if level_s == "warn" else "all")
        cache_key = (unit_s, level_s, limit_n, since_s)
        now_m = time.monotonic()
        with _logs_cache_lock:
            cached = _logs_cache.get(cache_key)
            if cached and (now_m - cached[0]) < _LOGS_CACHE_TTL:
                s._send_json({"ok": True, "unit": unit_s, "level": level_s, "since": since_s, "entries": list(cached[1])}, status=200)
                return
        if not _logs_lock.acquire(blocking=False):
            s._send_json({"ok": False, "info": "Логи уже загружаются..."}, status=409)
            return
        try:
            if not s._acquire_read_slot():
                return
            try:
                s._restore_sock_timeout(12.0)
                ok_l, entries, err_l = bot_ext.get_journal_entries(
                    unit=unit_s,
                    level=level_s,
                    limit=limit_n,
                    extra_secrets=(_get_dash_pin(),),
                    since=since_s,
                )
            finally:
                s._restore_sock_timeout(5.0)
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
            s._send_json({"ok": True, "unit": unit_s, "level": level_s, "since": since_s, "entries": entries}, status=200)
        else:
            s._send_json(
                {"ok": False, "unit": unit_s, "level": level_s, "since": since_s, "entries": [], "info": err_l or "Ошибка чтения журнала."},
                status=500,
            )

    def _post_change_pin(s, client_ip):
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

    def _post_bypass(s, _client_ip):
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

    def _post_ag_pause(s, _client_ip):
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

    def _post_probe(s, _client_ip):
        s._handle_probe(is_demo=False)

    def _post_restart(s, _client_ip):
        s._handle_simple_ctl(s._SIMPLE_CTL_ROUTES["/restart"])

    def _post_routes(s, _client_ip):
        s._handle_simple_ctl(s._SIMPLE_CTL_ROUTES["/routes"])

    def _post_xray_all(s, _client_ip):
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
                s._call_ctl(ipc_payload, ctl_timeout=85.0, sock_timeout=90.0, label="xray_all")
                return
            finally:
                s._restore_sock_timeout(5.0)
                _mut_sem.release()
        finally:
            _xray_all_lock.release()

    def _post_dns(s, _client_ip):
        s._handle_simple_ctl(s._SIMPLE_CTL_ROUTES["/dns"])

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
        handler_name = s._POST_ROUTES.get(path)
        if handler_name is None:
            s._send_json({"error": "Not Found"}, status=404)
            return
        getattr(s, handler_name)(client_ip)

    def _send_static(s, data, content_type, cache_control):
        try:
            s.send_response(200)
            s.send_header("Content-type", content_type)
            s.send_header("Content-Length", str(len(data)))
            s._add_sec_headers(no_store=False)
            s.send_header("Cache-Control", cache_control)
            s.end_headers()
            s._write_body(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            s.close_connection = True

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
        elif path in _STATIC_ROUTES:
            data, ctype, cc = _STATIC_ROUTES[path]
            s._send_static(data, ctype, cc)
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
