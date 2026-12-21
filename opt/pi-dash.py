import hmac
import http.server
import io
import ipaddress
import json
import math
import os
import re
import socket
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
}
_st_lock = threading.Lock()
_cache_lock = threading.Lock()
_cache_refresh_lock = threading.Lock()
_cache_bg_lock = threading.Lock()
_cache_bg_running = False
_restart_wg_lock = threading.Lock()
_routes_lock = threading.Lock()
_xray_all_lock = threading.Lock()
_dns_lock = threading.Lock()
_bypass_lock = threading.Lock()
_pin_lock = threading.Lock()
_dash_pin_lock = threading.Lock()
_PIN_MAX_FAILS = 5
_PIN_BLOCK_SEC = 300.0
_PIN_FORBIDDEN_CHARS = frozenset("'\"$`\\")
DASH_ENV_FILE = "/etc/default/pi-dash"
_pin_fail_lock = threading.Lock()
_pin_fails = {}

_HIST_STEP_SEC = 30
_HIST_WINDOW_TICKS = 15
_HIST_MAXLEN = 120
_PING_INTERVAL_SEC = 30.0
_ICMP_FAIL_THRESHOLD = 2
_ICMP_SKIP_SEC = 600.0
_icmp_fail_streak = 0
_icmp_skip_until = 0.0
_icmp_state_lock = threading.Lock()
_HDR_DEADLINE_SEC = 5.0
_HDR_MAX_LINES = 64
_HDR_MAX_BYTES = 8192
_CSP_HEADER = (
    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
)
_MAX_VALID_MBPS = 1000.0
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_PING_TIME_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.I)

_SERVICES = (
    ("wg-quick@wg0", "wg0"),
    ("AdGuardHome", "AdGuard"),
    ("xray-ai", "xray-ai"),
    ("tg-bot", "tg-bot"),
    ("pi-dash", "pi-dash"),
    ("tailscaled", "tailscaled"),
)


class HistoryCollector:
    """Хранит 1-часовую историю CPU, RAM, температуры, скоростей и пингов с агрегацией по 30-с окну."""

    def __init__(self, window_ticks=_HIST_WINDOW_TICKS, maxlen=_HIST_MAXLEN):
        self.window_ticks = max(1, int(window_ticks))
        self._lock = threading.Lock()
        self._points = deque(maxlen=maxlen)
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
                self._points.append(pt)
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
                self._points.append(pt)
                self._clear_bufs()
                return pt
            return None

    def snapshot(self):
        with self._lock:
            return list(self._points)


_history = HistoryCollector()


def get_temp(default=0.0):
    """Читает температуру CPU из sysfs thermal_zone0 в градусах Цельсия."""
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return round(int(f.read().strip()) / 1000.0, 1)
    except Exception:
        return default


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


def _tcp_rtt_ms(host="1.1.1.1", port=443, timeout=1.5, iface=None):
    t0 = time.monotonic()
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if iface and hasattr(socket, "SO_BINDTODEVICE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode("ascii"))
        sock.connect((host, port))
        return round((time.monotonic() - t0) * 1000.0, 1)
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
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
        reply = _recv_exact(sock, 5, deadline)
        if not reply.startswith(b"HTTP/"):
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


def probe_pings():
    """Лёгкий замер RTT до LAN-шлюза и внешнего хоста (для фонового 30-с цикла)."""
    global _icmp_fail_streak, _icmp_skip_until
    try:
        gw = bot_ext._lan_gateway_ip()
    except Exception:
        gw = "192.168.0.1"
    pgw = _ping_once(gw, timeout_w=1, proc_timeout=2) if gw else None

    try:
        xall = bool(bot_ext.xray_all_get_mode())
    except Exception:
        xall = False

    if xall:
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
                        _icmp_skip_until = now_m + _ICMP_SKIP_SEC
                        _icmp_fail_streak = 0
        if pext is None:
            pext = _tcp_rtt_ms("1.1.1.1", 443, timeout=2.0, iface="wg0")
        if pext is None:
            pext = _tcp_rtt_ms("8.8.8.8", 443, timeout=2.0, iface="wg0")
    else:
        pext = None
    return pgw, pext


def ping_loop():
    """Отдельный поток замера пингов раз в 30 с — не блокирует mon() и HTTP."""
    while True:
        try:
            pgw, pext = probe_pings()
            with _st_lock:
                st["pgw"] = pgw
                st["pext"] = pext
        except Exception:
            pass
        time.sleep(_PING_INTERVAL_SEC)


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
                n = {p[0].strip(":"): (int(p[1]), int(p[9])) for l in f.readlines()[2:] for p in [l.split()]}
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
    try:
        with open("/proc/uptime") as f:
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


def _read_mem_metrics():
    """Читает /proc/meminfo и вычисляет показатели памяти в MiB и процент занятой RAM."""
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            p = line.split(":")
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
        mem_str = (
            f"              total        used        free      buff/cache   available\n"
            f"Mem:       {mt:>8}    {mu:>8}    {mf:>8}    {bc:>10}    {ma:>10} MB\n"
            f"Swap:      {stot:>8}    {sused:>8}    {sfree:>8} MB"
        )
        return mem_str, str(mu), str(mt), mp
    except Exception:
        return "--", "0", "0", 0.0


def get_conntrack():
    """Читает текущее количество записей nf_conntrack."""
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
            return f.read().strip()
    except Exception:
        return "0"


def parse_wg_summary(wg_out):
    """Извлекает из `wg show` только статус активности, давность handshake и объём трафика (без ключей и IP)."""
    summary = {"active": False, "handshake": "нет", "rx_total": "0 B", "tx_total": "0 B"}
    if not wg_out:
        return summary
    lines = wg_out.splitlines()
    if not any(line.strip().lower().startswith("interface:") for line in lines):
        return summary
    summary["active"] = True
    for raw in lines:
        line = raw.strip()
        low = line.lower()
        if low.startswith("latest handshake:"):
            val = line.split(":", 1)[1].strip()
            if val and val.lower() not in ("(none)", "none"):
                summary["handshake"] = val
        elif low.startswith("transfer:"):
            m = re.match(r"transfer:\s*(.+?)\s+received,\s*(.+?)\s+sent\s*$", line, re.I)
            if m:
                summary["rx_total"] = m.group(1).strip()
                summary["tx_total"] = m.group(2).strip()
    return summary


def _collect_fast_meta():
    """Безопасно читает метаданные слота fast (без URL/IP/UUID)."""
    try:
        if not bot_ext.ai_fast_exists():
            return None
        meta = bot_ext.ai_fast_meta() or {}
        return {
            "exists": True,
            "remark": str(meta.get("remark") or "fast").strip(),
            "country": str(meta.get("country") or "").strip(),
            "limited": bool(meta.get("limited")),
            "no_yt_ads": bool(meta.get("no_yt_ads")),
            "ms": int(meta["ms"]) if meta.get("ms") else None,
            "mbps": round(float(meta["mbps"]), 2) if meta.get("mbps") else None,
        }
    except Exception:
        return None


def _collect_ai_tg_status():
    """Читает статус ИИ, слота fast, Telegram и режима xray-all через read-only функции bot_ext."""
    try:
        ai_mode = bot_ext.ai_get_mode()
    except Exception:
        ai_mode = "unknown"
    try:
        best_meta = bot_ext.ai_best_meta()
    except Exception:
        best_meta = {}
    ai_node = str(best_meta.get("remark") or "").strip() if isinstance(best_meta, dict) else ""
    ai_limited = bool(best_meta.get("limited")) if isinstance(best_meta, dict) else False

    try:
        tg_mode = bot_ext.tg_get_mode()
    except Exception:
        tg_mode = "xray"
    try:
        tg_meta = bot_ext.ai_tg_meta()
    except Exception:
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
    except Exception:
        xall = False
    try:
        xall_auto = bool(bot_ext.xray_all_is_auto()) if xall else False
    except Exception:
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
    except Exception:
        bypass_macs = set()
    try:
        lan_if, gw_ip = bot_ext._lan_default_route()
        gw_ip = str(gw_ip or "").strip()
    except Exception:
        lan_if, gw_ip = "eth0", ""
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
        name = bot_ext.get_device_display_name(dv, mac=mac, ip=ip, default="Устройство")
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
    # Устройства из bypass-macs.txt, временно отсутствующие в neigh, оставляем видимыми для снятия обхода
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
    "services": {u: False for u, _ in _SERVICES},
    "ru": "0",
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
        "services": dict(src["services"]),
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

        ai_tg = _collect_ai_tg_status()
        snap["ai"] = ai_tg["ai"]
        snap["tg"] = ai_tg["tg"]
        snap["fast"] = ai_tg["fast"]
        snap["xray_all"] = bool(ai_tg.get("xray_all"))
        snap["xray_all_auto"] = bool(ai_tg.get("xray_all_auto"))

        ipset_out = bot_ext._run_out(["ipset", "-t", "list", "ru_ips"], timeout=5)
        for line in ipset_out.splitlines():
            if line.startswith("Number of entries:"):
                snap["ru"] = line.split(":", 1)[1].strip()
                break

        try:
            thr = sp.run(["vcgencmd", "get_throttled"], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=3).stdout
            m_thr = re.search(r"0x([0-9a-fA-F]+)", thr)
            if m_thr:
                snap["pw"] = "ОК" if int(m_thr.group(1), 16) == 0 else "СБОЙ"
            else:
                snap["pw"] = "Н/Д"
        except Exception:
            snap["pw"] = "Н/Д"

        services, has_svc_out = _collect_services_status()
        snap["services"] = services

        nat_out = bot_ext._run_out(["iptables", "-w", "5", "-t", "nat", "-S", "PREROUTING"], timeout=5)
        if nat_out or has_svc_out:
            ag_active = services.get("AdGuardHome", False)
            snap["ag"] = "Пауза" if ("8.8.8.8:53" in nat_out or not ag_active) else "Активен"

        try:
            devices, dl = _collect_devices()
            snap["devices"] = devices
            snap["dl"] = dl
        except Exception:
            pass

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

    threading.Thread(target=_worker, name="dash-cache", daemon=True).start()
    return True


def dat():
    """Мгновенно собирает JSON-снимок телеметрии дашборда из RAM и при устаревании запускает фоновое обновление кэша."""
    now = time.monotonic()
    with _cache_lock:
        c = _clone_cache_snap(_cache)
        stale = (now - _cache["ts"] >= 12.0)
    if stale:
        _trigger_cache_refresh_bg()
    t = get_temp(default=0.0)
    up = get_uptime()
    try:
        mt_i, mf_i, ma_i, bc_i, mu_i, st_i, su_i, sf_i, mp = _read_mem_metrics()
        mem_str = (
            f"              total        used        free      buff/cache   available\n"
            f"Mem:       {mt_i:>8}    {mu_i:>8}    {mf_i:>8}    {bc_i:>10}    {ma_i:>10} MB\n"
            f"Swap:      {st_i:>8}    {su_i:>8}    {sf_i:>8} MB"
        )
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
        "net_mode": "Xray-All" if c.get("xray_all") else "WG",
        "ru": c["ru"], "cn": cn, "pw": c["pw"], "ag": c["ag"],
        "dl": c["dl"], "devices": c["devices"],
        **cur_st,
    }


DASH_PIN = os.environ.get("DASH_PIN", "").strip()
if not DASH_PIN:
    try:
        DASH_PIN = bot_ext.load_env_file(DASH_ENV_FILE).get("DASH_PIN", "").strip()
    except Exception as e:
        sys.stderr.write(f"[init] Ошибка чтения {DASH_ENV_FILE}: {e}\n")
if not DASH_PIN:
    sys.stderr.write("[init] Критическая ошибка: не задан непустой DASH_PIN\n")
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


def _validate_new_pin(pin):
    """Проверяет безопасность и длину нового PIN для EnvironmentFile systemd."""
    if not isinstance(pin, str):
        return False, "Новый PIN должен быть строкой."
    if not (4 <= len(pin) <= 32):
        return False, "Длина нового PIN должна быть от 4 до 32 символов."
    for ch in pin:
        code = ord(ch)
        if code < 0x21 or code > 0x7E or ch in _PIN_FORBIDDEN_CHARS:
            return False, "Допустимы только печатные ASCII без пробелов, переносов, кавычек, $, ` и \\."
    return True, ""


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
            key = stripped.split("=", 1)[0].strip()
            if key == "DASH_PIN":
                if not replaced:
                    new_lines.append(f"DASH_PIN={new_pin}")
                    replaced = True
                continue
        new_lines.append(line)
    if not replaced:
        new_lines.append(f"DASH_PIN={new_pin}")
    bot_ext._atomic_write(env_path, "\n".join(new_lines) + "\n", mode=0o600, root_own=True)

P = """<!DOCTYPE html><html lang=ru><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Pi Zero 2W Pro</title><style>
*{box-sizing:border-box}
html,body{margin:0;padding:0;overflow-x:hidden;background:#0e1014;color:#edf0f4;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
body{max-width:720px;margin:0 auto;padding:12px 10px 28px}
.hdr{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px;padding:0 2px}
.hdr h1{margin:0;font-size:18px;color:#90caf9;display:flex;align-items:center;gap:6px}
.mode-pill{font-size:11px;font-weight:700;letter-spacing:.4px;padding:4px 10px;border-radius:999px;border:1px solid #2e7d3266;background:#102514;color:#81c784;white-space:nowrap}
.mode-pill.xall{border-color:#ff980088;background:#2f1900;color:#ffb74d}
.card{background:#181c22;border:1px solid #252b35;border-radius:14px;padding:13px;margin-bottom:12px;box-shadow:0 4px 14px #0005}
h2{margin:0 0 10px;font-size:15px;font-weight:600;color:#90caf9}
.btn-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:10px}
button.actbtn{background:#1976d2;color:#fff;border:none;min-height:44px;padding:9px 8px;border-radius:10px;font-size:13px;font-weight:600;cursor:pointer;line-height:1.2;width:100%}
button.actbtn.wide{grid-column:1/-1}
button.actbtn.xall-off{background:#232934;color:#d8dee9;border:1px solid #3c4657}
button.actbtn.xall-on{background:#b71c1c;color:#fff;border:1px solid #ef535066}
button.actbtn:active{filter:brightness(1.12)}
button.actbtn:disabled{cursor:not-allowed;opacity:.45}
.bar{background:#2a303a;border-radius:6px;height:8px;overflow:hidden;margin-top:6px}
.fill{background:#29b6f6;height:100%;transition:width .4s}
.fill.swap{background:#ab47bc}
.mem-rows{display:flex;flex-direction:column;gap:8px}
.mem-item{background:#111419;border:1px solid #222731;border-radius:10px;padding:9px 10px}
.mem-top{display:flex;justify-content:space-between;align-items:baseline;gap:8px;font-size:13px;color:#edf0f4}
.mem-top span{font-size:12px;color:#b0bac9;white-space:nowrap}
.mem-sub{font-size:11px;color:#8e98a8;margin-top:5px}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.grid-gw{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.box{background:#111419;border:1px solid #222731;padding:10px;border-radius:10px;font-size:13px;min-width:0;overflow-wrap:anywhere}
.box-lbl{font-size:11px;color:#8e98a8;margin-bottom:3px}
.sub{font-size:12px;color:#a6b0bf;margin-top:3px;line-height:1.38}
.badge{display:inline-block;background:#3a2800;color:#ffb74d;border:1px solid #ff980055;border-radius:6px;padding:1px 6px;font-size:10px;margin-left:4px;vertical-align:middle}
.badge.ok{background:#102514;color:#81c784;border-color:#4caf5055}
.badge.gw{background:#1b2029;color:#98a4b5;border-color:#323b4a;margin-left:0;font-size:11px;padding:3px 9px;border-radius:999px;flex-shrink:0}
.svcs{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.svc{background:#111419;border:1px solid #262d38;border-radius:999px;padding:4px 9px;font-size:11px;display:inline-flex;align-items:center;gap:5px;color:#d6dce6}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot.on{background:#4caf50;box-shadow:0 0 6px #4caf5088}
.dot.off{background:#f44336;box-shadow:0 0 6px #f4433688}
.dot.stale{background:#6d7685}
.chart-wrap{background:#111419;border:1px solid #222731;border-radius:10px;padding:8px 6px 6px;margin-top:8px}
.chart-wrap svg{width:100%;height:auto;display:block;touch-action:pan-y;cursor:crosshair}
.chart-leg{display:flex;flex-direction:column;gap:4px;font-size:11px;color:#b0bac9;margin-top:6px;padding:0 4px}
.leg-row{display:flex;flex-wrap:wrap;gap:4px 10px}
.chart-tip{font-size:12px;color:#90caf9;min-height:16px}
.live-strip{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin-bottom:4px}
.kpi{background:#111419;border:1px solid #222731;border-radius:9px;padding:7px 8px;font-size:11px;color:#96a0b0;min-width:0}
.kpi b{font-size:13px;color:#edf0f4;white-space:nowrap}
.dev-list{display:flex;flex-direction:column;gap:7px}
.dev-row{background:#111419;border:1px solid #222731;border-radius:10px;padding:8px 10px;display:flex;align-items:center;justify-content:space-between;gap:8px;min-height:50px}
.dev-main{display:flex;align-items:center;gap:8px;min-width:0;flex:1}
.dev-txt{min-width:0;flex:1}
.dev-name{font-size:13px;font-weight:600;color:#edf0f4;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dev-meta{font-size:11px;color:#8993a4;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere;margin-top:2px}
.sw-wrap{display:flex;flex-direction:column;align-items:flex-end;gap:2px;flex-shrink:0}
.sw-lbl{font-size:10px;color:#8e98a8;white-space:nowrap}
.sw{position:relative;display:inline-flex;align-items:center;width:46px;height:28px;border-radius:999px;border:1px solid #394252;background:#262d38;cursor:pointer;padding:2px;transition:background .2s,border-color .2s}
.sw::after{content:"";width:22px;height:22px;border-radius:50%;background:#cfd6e0;transition:transform .2s,background .2s}
.sw[aria-checked="true"]{background:#b85a00;border-color:#ff9800}
.sw[aria-checked="true"]::after{transform:translateX(18px);background:#fff}
.sw:disabled{opacity:.5;cursor:not-allowed}
.pin-actions{display:flex;flex-wrap:wrap;align-items:center;gap:14px;margin-top:8px}
.pin-link{background:none;border:none;padding:6px 0;min-height:36px;cursor:pointer;color:#8e98a8;font-size:12px;font-family:inherit;display:inline-flex;align-items:center;gap:4px}
.pin-link:hover,.pin-link:active{color:#90caf9}
.modal-bg{position:fixed;inset:0;background:#000a;display:none;align-items:center;justify-content:center;padding:12px;z-index:50}
.modal-bg.open{display:flex}
.modal{background:#181c22;border:1px solid #303846;border-radius:14px;padding:16px;width:100%;max-width:380px;box-shadow:0 12px 32px #000b}
.modal h3{margin:0 0 12px;font-size:15px;color:#90caf9}
.mfld{display:flex;flex-direction:column;gap:4px;margin-bottom:10px}
.mfld label{font-size:12px;color:#b0bac9}
.mfld input{background:#111419;color:#edf0f4;border:1px solid #303846;border-radius:9px;padding:10px 11px;font-size:14px;min-height:42px;width:100%;outline:none}
.mfld input:focus{border-color:#29b6f6}
.merr{font-size:12px;color:#ef5350;min-height:16px;margin:2px 0 8px}
.mbtns{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.mbtn{border:none;border-radius:10px;min-height:42px;font-size:13px;font-weight:600;cursor:pointer;color:#fff;background:#1976d2}
.mbtn.sec{background:#232934;color:#d8dee9;border:1px solid #3c4657}
.mbtn:disabled{opacity:.5;cursor:not-allowed}
@media (min-width:560px){
  body{padding:16px 14px 32px}
  .grid2{grid-template-columns:repeat(4,minmax(0,1fr))}
  .grid-gw{grid-template-columns:repeat(2,minmax(0,1fr))}
  .chart-leg{flex-direction:row;justify-content:space-between;align-items:center}
}
@media (max-width:420px){
  .btn-grid{gap:6px}
  button.actbtn{padding:8px 4px;font-size:12px}
}
@media (max-width:390px){
  .live-strip{grid-template-columns:repeat(2,minmax(0,1fr))}
}
</style></head><body>
<div class=hdr>
<h1>&#x1f353; Pi Zero 2W Pro</h1>
<span id=modepill class=mode-pill>WG</span>
</div>

<div class=card>
<h2>&#x1f321; Система и Контуры</h2>
<div class=grid2>
<div class=box><div class=box-lbl>CPU</div><b id=t>--</b> °C · <b id=cpu>0</b>%<div class=bar><div id=cb class=fill></div></div></div>
<div class=box><div class=box-lbl>RAM</div><b id=mu>0</b>/<b id=mt>0</b> МБ (<b id=mp>0</b>%)<div class=bar><div id=mb class=fill></div></div></div>
<div class=box><div class=box-lbl>AdGuard / Питание</div><b id=ag>--</b><div class=sub>Питание: <b id=pw>--</b></div></div>
<div class=box><div class=box-lbl>NAT / База РФ</div><b id=cn>0</b> сессий<div class=sub>РФ: <b id=ru>0</b></div></div>
</div>
<div class=sub style="margin-top:8px">&#x23f1; В работе: <span id=up>--</span></div>
</div>

<div class=card>
<h2>&#x1f680; Скорость (1 ч, Мбит/с)</h2>
<div class=live-strip>
<div class=kpi>VPN wg0<br><b id=vrx style=color:#4caf50>0</b>↓ <b id=vtx style=color:#ffb74d>0</b>↑</div>
<div class=kpi>Кабель LAN<br><b id=rx style=color:#4caf50>0</b>↓ <b id=tx style=color:#29b6f6>0</b>↑</div>
<div class=kpi>Пинг (live)<br><b id=pgwl>--</b> / <b id=pextl>--</b> мс</div>
</div>
<div class=chart-wrap>
<svg id=schart viewBox="0 0 600 180"></svg>
<div class=chart-leg>
<div class=leg-row><span style="color:#4caf50">&#9679; LAN ↓</span><span style="color:#29b6f6">&#9679; LAN ↑</span><span style="color:#81c784">- - WG ↓</span><span style="color:#ffb74d">- - WG ↑</span></div>
<div id=stip class=chart-tip>Нажмите на график</div>
</div>
</div>
</div>

<div class=card>
<h2>&#x1f4e1; Пинг (1 ч, мс)</h2>
<div id=ps class=sub style="margin-top:0">Ожидание замеров...</div>
<div class=chart-wrap>
<svg id=pchart viewBox="0 0 600 180"></svg>
<div class=chart-leg>
<div class=leg-row><span style="color:#4caf50">&#9679; Шлюз</span><span style="color:#ab47bc">&#9679; Туннель / Внешний</span></div>
<div id=ptip class=chart-tip>Нажмите на график</div>
</div>
</div>
</div>

<div class=card>
<h2>&#x1f4c8; Нагрузка, RAM и температура (1 ч)</h2>
<div id=hs class=sub style="margin-top:0">Загрузка истории...</div>
<div class=chart-wrap>
<svg id=hchart viewBox="0 0 600 180"></svg>
<div class=chart-leg>
<div class=leg-row><span style="color:#ff7043">&#9679; Temp (°C, 30–80)</span><span style="color:#29b6f6">&#9679; CPU (%, 0–100)</span><span style="color:#c084fc">&#9679; RAM (%, 0–100)</span><span style="color:#ff9800">- - 60 °C</span></div>
<div id=htip class=chart-tip>Нажмите на график</div>
</div>
</div>
</div>

<div class=card>
<h2>&#x1f6e1; Состояние шлюза и управление</h2>
<div class=grid-gw>
<div class=box><b>WireGuard (wg0)</b><div id=wgs class=sub>--</div><div id=wgh class=sub></div><div id=wgt class=sub></div><div id=netmode class=sub style="margin-top:4px;font-weight:700"></div></div>
<div class=box><b>ИИ-шлюз (best)</b><div id=aim class=sub>--</div><div id=ain class=sub></div></div>
<div class=box><b>Слот fast (Xray-All)</b><div id=fastn class=sub>--</div><div id=fasts class=sub></div></div>
<div class=box><b>Telegram</b><div id=tgm class=sub>--</div><div id=tgn class=sub></div></div>
</div>
<div id=svcs class=svcs></div>
<div class=btn-grid>
<button id=xallbtn class="actbtn wide xall-off" onclick=act("/xray_all",this) title="Аварийный режим маршрутизации зарубежного TCP через Xray (слот fast)">&#x1f6a8; Всё через Xray: ВЫКЛ</button>
<button class=actbtn onclick=act("/restart",this)>&#x1f504; Рестарт VPN</button>
<button class=actbtn onclick=act("/dns",this) style="background:#388e3c">&#x1f9f9; Сброс DNS</button>
<button class=actbtn onclick=act("/routes",this) style="background:#e65100">&#x26a1; Маршруты</button>
</div>
<div id=actmsg style="margin-top:8px;font-size:13px;color:#90caf9"></div>
<div class=pin-actions>
<button type=button class=pin-link onclick=openPinModal()>&#x1f511; Сменить PIN</button>
<button type=button class=pin-link onclick=logoutPin()>&#x1f6aa; Выйти</button>
</div>
</div>

<div class=card>
<h2>&#x1f575; Устройства в сети</h2>
<div id=devmsg class=sub style="margin:0 0 6px;color:#90caf9"></div>
<div id=devlist class=dev-list><div class=sub>Загрузка...</div></div>
</div>

<div class=card>
<h2>&#x1f9e0; Память (RAM + ZRAM)</h2>
<div class=mem-rows>
<div class=mem-item>
<div class=mem-top><b>RAM</b><span id=memr>-- / -- МБ</span></div>
<div class=bar><div id=memrb class=fill></div></div>
<div class=mem-sub id=memrs>Доступно: -- МБ</div>
</div>
<div class=mem-item>
<div class=mem-top><b>ZRAM / Swap</b><span id=mems>-- / -- МБ</span></div>
<div class=bar><div id=memsb class="fill swap"></div></div>
<div class=mem-sub id=memss>Использовано: --%</div>
</div>
</div>
</div>

<div id=pinmodal class=modal-bg role=dialog aria-modal=true aria-labelledby=pintitle onclick="if(event.target===this)closePinModal()">
<form class=modal onsubmit="submitPin(event)">
<h3 id=pintitle>&#x1f511; Смена PIN</h3>
<div class=mfld><label for=pincur>Текущий PIN</label><input id=pincur type=password autocomplete=current-password required></div>
<div class=mfld><label for=pinnew>Новый PIN (4–32 символа)</label><input id=pinnew type=password autocomplete=new-password minlength=4 maxlength=32 required></div>
<div class=mfld><label for=pinrep>Повтори новый PIN</label><input id=pinrep type=password autocomplete=new-password minlength=4 maxlength=32 required></div>
<div id=pinerr class=merr></div>
<div class=mbtns>
<button id=pinsave type=submit class=mbtn>Сохранить</button>
<button type=button class="mbtn sec" onclick=closePinModal()>Отмена</button>
</div>
</form>
</div>

<script>
function logoutPin(){
  localStorage.removeItem("dash_pin");
  let m=document.getElementById("actmsg");
  if(m){m.style.color="#90caf9";m.innerText="PIN удалён из браузера";setTimeout(()=>{if(m.innerText==="PIN удалён из браузера")m.innerText=""},3500)}
}
function openPinModal(){
  let el=document.getElementById("pinmodal"),err=document.getElementById("pinerr");
  if(!el)return;
  if(err)err.textContent="";
  document.getElementById("pincur").value="";
  document.getElementById("pinnew").value="";
  document.getElementById("pinrep").value="";
  el.classList.add("open");
  setTimeout(()=>{let c=document.getElementById("pincur");if(c)c.focus()},30);
}
function closePinModal(){
  let el=document.getElementById("pinmodal");
  if(el)el.classList.remove("open");
  for(let id of ["pincur","pinnew","pinrep"]){let x=document.getElementById(id);if(x)x.value=""}
  let err=document.getElementById("pinerr");if(err)err.textContent="";
}
function validatePinClient(v){
  if(typeof v!=="string"||v.length<4||v.length>32)return "Длина нового PIN должна быть от 4 до 32 символов.";
  if(!/^[\\x21-\\x7e]{4,32}$/.test(v)||/['"$`\\\\]/.test(v))return "Допустимы только печатные ASCII без пробелов, переносов, кавычек, $, ` и \\\\.";
  return "";
}
function submitPin(ev){
  ev.preventDefault();
  let cur=document.getElementById("pincur").value;
  let nw=document.getElementById("pinnew").value;
  let rep=document.getElementById("pinrep").value;
  let err=document.getElementById("pinerr"),btn=document.getElementById("pinsave"),m=document.getElementById("actmsg");
  if(!cur){err.textContent="Введи текущий PIN.";return}
  let vErr=validatePinClient(nw);
  if(vErr){err.textContent=vErr;return}
  if(nw!==rep){err.textContent="Новые PIN не совпадают.";return}
  err.textContent="";btn.disabled=true;btn.textContent="Сохранение...";
  fetch("/change_pin",{
    method:"POST",
    headers:{"X-Auth-Token":cur,"Content-Type":"application/json"},
    body:JSON.stringify({current_pin:cur,new_pin:nw})
  }).then(async r=>{
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d&&d.ok){
      localStorage.setItem("dash_pin",nw);
      closePinModal();
      if(m){m.style.color="#81c784";m.innerText="PIN обновлён";setTimeout(()=>{if(m.innerText==="PIN обновлён"){m.innerText="";m.style.color="#90caf9"}},4000)}
    }else{
      err.textContent=(d&&d.info)?d.info:(r.status===401?"Неверный текущий PIN.":"Ошибка смены PIN ("+r.status+")");
    }
  }).catch(()=>{err.textContent="Сбой сети"}).finally(()=>{btn.disabled=false;btn.textContent="Сохранить"});
}
document.addEventListener("keydown",e=>{if(e.key==="Escape")closePinModal()});

function getPin(){
  let p=localStorage.getItem("dash_pin");
  if(!p){p=prompt("Введите PIN для управления:");if(!p)return null;localStorage.setItem("dash_pin",p)}
  return p;
}
function act(u_url,b){
  let p=getPin();if(!p)return;
  let o=b.innerText,m=document.getElementById("actmsg");
  b.innerText="...";if(m)m.innerText="";
  fetch(u_url,{method:"POST",headers:{"X-Auth-Token":p}}).then(async r=>{
    if(r.status===401){localStorage.removeItem("dash_pin");alert("Неверный PIN!");b.innerText=o;return}
    let d=null;try{d=await r.json()}catch(_){}
    let keep=(b.id==="xallbtn"&&r.ok);
    if(r.ok){if(!keep)b.innerText="OK!";if(m&&d&&d.info)m.innerText=d.info;u()}
    else{b.innerText="Сбой!";if(m&&d&&d.info)m.innerText=d.info}
    if(!keep)setTimeout(()=>b.innerText=o,1500);
  }).catch(()=>{b.innerText="Сбой!";setTimeout(()=>b.innerText=o,1500)});
}

function toggleBypass(mac,btn,nextVal){
  let p=getPin();if(!p)return;
  let dm=document.getElementById("devmsg");
  btn.disabled=true;if(dm)dm.textContent="";
  fetch("/bypass",{
    method:"POST",
    headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
    body:JSON.stringify({mac:mac,enable:nextVal})
  }).then(async r=>{
    if(r.status===401){localStorage.removeItem("dash_pin");alert("Неверный PIN!");return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d){
      btn.setAttribute("aria-checked",d.bypass?"true":"false");
      if(dm)dm.textContent=(d.bypass?"Мимо VPN: ":"Через VPN: ")+mac;
      u();
    }else{
      if(dm)dm.textContent=(d&&d.info)?d.info:"Ошибка переключения";
    }
  }).catch(()=>{if(dm)dm.textContent="Сбой сети"}).finally(()=>{btn.disabled=false});
}

const SVC_LIST=[
  ["wg-quick@wg0","wg0"],
  ["AdGuardHome","AdGuard"],
  ["xray-ai","xray-ai"],
  ["tg-bot","tg-bot"],
  ["pi-dash","pi-dash"],
  ["tailscaled","tailscaled"]
];

function setLimBadge(el,txt,limited,okTxt){
  el.textContent="";
  el.appendChild(document.createTextNode(txt));
  if(limited){
    let b=document.createElement("span");
    b.className="badge";
    b.textContent="⚠ лимит";
    el.appendChild(b);
  }else if(okTxt){
    let b=document.createElement("span");
    b.className="badge ok";
    b.textContent=okTxt;
    el.appendChild(b);
  }
}

function renderDevices(devs){
  let box=document.getElementById("devlist");
  if(!box)return;
  box.textContent="";
  if(!Array.isArray(devs)||!devs.length){
    let empty=document.createElement("div");empty.className="sub";empty.textContent="Устройств нет";
    box.appendChild(empty);return;
  }
  for(let d of devs){
    let row=document.createElement("div");row.className="dev-row";
    let main=document.createElement("div");main.className="dev-main";
    let dot=document.createElement("span");dot.className="dot "+(d.online?"on":"stale");
    let txt=document.createElement("div");txt.className="dev-txt";
    let nm=document.createElement("div");nm.className="dev-name";nm.textContent=d.name||"Устройство";
    let meta=document.createElement("div");meta.className="dev-meta";
    meta.textContent=(d.ip||"—")+(d.mac?(" · "+d.mac):"");
    txt.appendChild(nm);txt.appendChild(meta);
    main.appendChild(dot);main.appendChild(txt);
    row.appendChild(main);
    if(d.is_gw){
      let gwB=document.createElement("span");gwB.className="badge gw";gwB.textContent="Шлюз";
      row.appendChild(gwB);
    }else if(d.mac){
      let swWrap=document.createElement("div");swWrap.className="sw-wrap";
      let lbl=document.createElement("span");lbl.className="sw-lbl";lbl.textContent="Мимо VPN";
      let sw=document.createElement("button");
      sw.type="button";sw.className="sw";sw.setAttribute("role","switch");
      sw.setAttribute("aria-checked",d.bypass?"true":"false");
      sw.setAttribute("aria-label","Мимо VPN для "+(d.name||d.mac));
      sw.onclick=()=>toggleBypass(d.mac,sw,sw.getAttribute("aria-checked")!=="true");
      swWrap.appendChild(lbl);swWrap.appendChild(sw);
      row.appendChild(swWrap);
    }
    box.appendChild(row);
  }
}

function renderGateway(d){
  let wg=d.wg_info||{};
  let wgs=document.getElementById("wgs");
  wgs.textContent=wg.active?"🟢 Активен":"🔴 Остановлен";
  wgs.style.color=wg.active?"#81c784":"#e57373";
  document.getElementById("wgh").textContent="Handshake: "+(wg.handshake||"нет");
  document.getElementById("wgt").textContent="↓ "+(wg.rx_total||"0 B")+" · ↑ "+(wg.tx_total||"0 B");
  let xall=!!d.xray_all,xauto=!!d.xray_all_auto;
  let pill=document.getElementById("modepill");
  if(pill){
    pill.textContent=xall?(xauto?"XRAY-ALL · АВТО":"XRAY-ALL"):"WG";
    pill.className="mode-pill"+(xall?" xall":"");
  }
  let nm=document.getElementById("netmode");
  if(nm){
    nm.textContent=xall?(xauto?"Режим: Xray-All (АВТО)":"Режим: Xray-All (вручную)"):"Режим: WG (штатный)";
    nm.style.color=xall?"#ffb74d":"#81c784";
  }
  let xb=document.getElementById("xallbtn");
  if(xb){
    xb.className="actbtn wide "+(xall?"xall-on":"xall-off");
    xb.textContent=xall?(xauto?"🛡 Вернуть штатный WG (Xray-All АВТО)":"🛡 Вернуть штатный WG (Xray-All ВКЛ)"):"🚨 Всё через Xray: ВЫКЛ";
  }

  let ai=d.ai||{};
  let aiModeTxt=ai.mode==="best"?"⚡ Найденный":(ai.mode||"—");
  document.getElementById("aim").textContent="Режим: "+aiModeTxt;
  let ain=document.getElementById("ain");
  setLimBadge(ain,"Узел: "+(ai.node||"—"),!!ai.limited);

  let fast=d.fast;
  let fastn=document.getElementById("fastn"),fasts=document.getElementById("fasts");
  if(fast&&fast.remark){
    setLimBadge(fastn,fast.remark,!!fast.limited,fast.no_yt_ads?"без рекл. YT":"");
    let parts=[];
    if(isNumVal(fast.mbps))parts.push(Number(fast.mbps).toFixed(1)+" Мбит/с");
    if(isNumVal(fast.ms))parts.push(Math.round(Number(fast.ms))+" мс");
    fasts.textContent=parts.length?parts.join(" · "):"—";
  }else{
    fastn.textContent="не выбран (fallback на best)";
    fasts.textContent="—";
  }

  let tg=d.tg||{};
  let tgModeTxt=tg.mode==="wg0"?"🛡 Напрямую (wg0)":"✈️ Xray";
  document.getElementById("tgm").textContent="Режим: "+tgModeTxt;
  let tgn=document.getElementById("tgn");
  let tgList=(tg.nodes&&tg.nodes.length)?tg.nodes.join(", "):"—";
  if(tg.mode==="wg0"){
    setLimBadge(tgn,"Канал: wg0 напрямую",false);
  }else{
    setLimBadge(tgn,"Узлы: "+tgList,!!tg.limited);
  }

  let svcs=d.services||{};
  let sc=document.getElementById("svcs");
  sc.textContent="";
  for(let [unit,lbl] of SVC_LIST){
    let item=document.createElement("span");item.className="svc";
    let dot=document.createElement("span");dot.className="dot "+(svcs[unit]?"on":"off");
    item.appendChild(dot);item.appendChild(document.createTextNode(lbl));
    sc.appendChild(item);
  }
}

let histPts=[],histStep=30,selIdx={h:-1,s:-1,p:-1};
const NS="http://www.w3.org/2000/svg";
function svgEl(tag,attrs,text){
  let el=document.createElementNS(NS,tag);
  if(attrs)for(let k in attrs)el.setAttribute(k,attrs[k]);
  if(text!==undefined)el.textContent=text;
  return el;
}
function fmtTs(ts){
  let d=new Date(ts*1000);
  return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0");
}
function isNumVal(v){
  return v!==null&&v!==undefined&&v!==""&&typeof v!=="boolean"&&Number.isFinite(Number(v));
}
function drawSegs(svg,segs,color,w,dash){
  for(let seg of segs){
    if(seg.length>=2){
      let attrs={points:seg.join(" "),fill:"none",stroke:color,"stroke-width":w,"stroke-linejoin":"round","stroke-linecap":"round"};
      if(dash)attrs["stroke-dasharray"]=dash;
      svg.appendChild(svgEl("polyline",attrs));
    }else if(seg.length===1){
      let [cx,cy]=seg[0].split(",");
      svg.appendChild(svgEl("circle",{cx:cx,cy:cy,r:2.4,fill:color}));
    }
  }
}
function addTimeLabels(svg,xs,n){
  const idxs=[0,Math.floor((n-1)/2),n-1],anchors=["start","middle","end"];
  for(let k=0;k<3;k++){
    let idx=idxs[k];
    svg.appendChild(svgEl("text",{x:xs[idx],y:172,"text-anchor":anchors[k],fill:"#888","font-size":10},fmtTs(histPts[idx].ts)));
  }
}
function buildSeries(n,L,W,T,H,key,yMin,yMax){
  let arr=[],segs=[],cur=[],span=Math.max(1e-6,yMax-yMin);
  for(let i=0;i<n;i++){
    let x=L+(W*i)/(n-1),v=histPts[i][key];
    if(isNumVal(v)){
      let clamped=Math.min(yMax,Math.max(yMin,Number(v)));
      let y=T+H*(1-(clamped-yMin)/span);
      arr.push(y);cur.push(x.toFixed(1)+","+y.toFixed(1));
    }else{
      arr.push(null);if(cur.length){segs.push(cur);cur=[]}
    }
  }
  if(cur.length)segs.push(cur);
  return {ys:arr,segs:segs};
}

function updateChartTip(idx){
  let tip=document.getElementById("htip"),cur=document.getElementById("hcur");
  if(!histPts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=histPts.length)idx=histPts.length-1;
  selIdx.h=idx;
  let p=histPts[idx];
  tip.textContent=fmtTs(p.ts)+" · T: "+(isNumVal(p.temp)?Number(p.temp).toFixed(1)+"°C":"н/д")+" · CPU: "+(isNumVal(p.cpu)?Number(p.cpu).toFixed(1)+"%":"н/д")+" · RAM: "+(isNumVal(p.ram)?Number(p.ram).toFixed(1)+"%":"н/д");
  if(cur&&histPts.length>=2){
    let x=cur._xs[idx];cur.setAttribute("visibility","visible");
    cur.querySelector("line").setAttribute("x1",x);cur.querySelector("line").setAttribute("x2",x);
    for(let [id,arr] of [["hcdot",cur._yCpu],["hrdot",cur._yRam],["htdot",cur._yTmp]]){
      let dot=cur.querySelector("#"+id);
      if(dot&&arr&&arr[idx]!==null&&arr[idx]!==undefined){dot.setAttribute("visibility","visible");dot.setAttribute("cx",x);dot.setAttribute("cy",arr[idx])}
      else if(dot){dot.setAttribute("visibility","hidden")}
    }
  }
}

function renderHistory(){
  let svg=document.getElementById("hchart"),hs=document.getElementById("hs");
  svg.textContent="";
  let n=histPts.length,mins=Math.max(1,Math.round((n*histStep)/60));
  if(n===0){hs.textContent="Собираем историю... (точек: 0)"}
  else{
    let cpuPk=Math.max(...histPts.map(p=>Number(p.cpu)||0));
    let rams=histPts.map(p=>p.ram).filter(isNumVal).map(Number);
    let temps=histPts.map(p=>p.temp).filter(isNumVal).map(Number);
    hs.textContent=(n<2?"Собираем... · ":"")+"CPU пик: "+cpuPk.toFixed(0)+"% · RAM пик: "+(rams.length?Math.max(...rams).toFixed(1)+"%":"--")+" · Temp пик: "+(temps.length?Math.max(...temps).toFixed(1)+" °C":"--")+" · "+n+" ("+mins+" мин)";
  }
  const L=34,R=566,T=12,B=154,W=R-L,H=B-T;
  let tempsAll=histPts.map(p=>p.temp).filter(isNumVal).map(Number);
  let tMin=tempsAll.length?Math.min(30,Math.floor(Math.min(...tempsAll)/5)*5):30;
  let tMax=tempsAll.length?Math.max(80,Math.ceil(Math.max(...tempsAll)/5)*5):80;
  if(tMax<=tMin)tMax=tMin+50;
  for(let i=0;i<=4;i++){
    let y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:"#252b35","stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-4,y:y+4,"text-anchor":"end",fill:"#ff8a65","font-size":10},Math.round(tMax-(tMax-tMin)*i/4)+"°"));
    svg.appendChild(svgEl("text",{x:R+4,y:y+4,"text-anchor":"start",fill:"#b0bec5","font-size":10},Math.round(100-i*25)+"%"));
  }
  let y60=T+H*(1-(60-tMin)/(tMax-tMin));
  if(y60>=T&&y60<=B){
    svg.appendChild(svgEl("line",{x1:L,y1:y60,x2:R,y2:y60,stroke:"#ff9800","stroke-width":1,"stroke-dasharray":"4 3",opacity:0.65}));
    svg.appendChild(svgEl("text",{x:L+4,y:Math.max(T+10,y60-3),fill:"#ffb74d","font-size":10},"60°C"));
  }
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:86,"text-anchor":"middle",fill:"#888","font-size":13},"Собираем историю..."));if(n===1)updateChartTip(0);return}
  let xs=histPts.map((_,i)=>L+(W*i)/(n-1));
  let sCpu=buildSeries(n,L,W,T,H,"cpu",0,100);
  let sRam=buildSeries(n,L,W,T,H,"ram",0,100);
  let sTmp=buildSeries(n,L,W,T,H,"temp",tMin,tMax);
  if(sCpu.segs.length&&sCpu.segs[0].length>=2){
    svg.appendChild(svgEl("polygon",{points:L+","+B+" "+sCpu.segs[0].join(" ")+" "+R+","+B,fill:"#29b6f6",opacity:0.12}));
  }
  drawSegs(svg,sCpu.segs,"#29b6f6",2);
  drawSegs(svg,sRam.segs,"#c084fc",2);
  drawSegs(svg,sTmp.segs,"#ff7043",2.2);
  addTimeLabels(svg,xs,n);
  let g=svgEl("g",{id:"hcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:"#ffffff55","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"hcdot",cx:0,cy:0,r:3.5,fill:"#29b6f6",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"hrdot",cx:0,cy:0,r:3.6,fill:"#c084fc",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"htdot",cx:0,cy:0,r:3.8,fill:"#ff7043",stroke:"#111","stroke-width":1}));
  g._xs=xs;g._yCpu=sCpu.ys;g._yRam=sRam.ys;g._yTmp=sTmp.ys;
  svg.appendChild(g);
  updateChartTip(selIdx.h>=0&&selIdx.h<n?selIdx.h:n-1);
}

function updateSpeedTip(idx){
  let tip=document.getElementById("stip"),cur=document.getElementById("scur");
  if(!histPts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=histPts.length)idx=histPts.length-1;
  selIdx.s=idx;
  let p=histPts[idx];
  let fv=v=>isNumVal(v)?Number(v).toFixed(2):"н/д";
  tip.textContent=fmtTs(p.ts)+" · LAN "+fv(p.rx)+"↓/"+fv(p.tx)+"↑ · WG "+fv(p.vrx)+"↓/"+fv(p.vtx)+"↑";
  if(cur&&histPts.length>=2){
    let x=cur._xs[idx];cur.setAttribute("visibility","visible");
    cur.querySelector("line").setAttribute("x1",x);cur.querySelector("line").setAttribute("x2",x);
    for(let [id,arr] of [["srd",cur._rx],["std",cur._tx],["svrd",cur._vrx],["svtd",cur._vtx]]){
      let dot=cur.querySelector("#"+id);
      if(dot&&arr&&arr[idx]!==null&&arr[idx]!==undefined){dot.setAttribute("visibility","visible");dot.setAttribute("cx",x);dot.setAttribute("cy",arr[idx])}
      else if(dot){dot.setAttribute("visibility","hidden")}
    }
  }
}

function renderSpeedChart(){
  let svg=document.getElementById("schart");svg.textContent="";
  const L=40,R=586,T=12,B=154,W=R-L,H=B-T;
  let all=[];
  for(let p of histPts)for(let k of ["rx","tx","vrx","vtx"])if(isNumVal(p[k]))all.push(Number(p[k]));
  let rawMax=all.length?Math.max(...all):1;
  let yMax=Math.max(1,rawMax<=5?Math.ceil(rawMax):Math.ceil(rawMax/5)*5);
  for(let i=0;i<=4;i++){
    let y=T+H*i/4,val=yMax*(1-i/4);
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:"#252b35","stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-4,y:y+4,"text-anchor":"end",fill:"#96a0b0","font-size":10},val>=10?Math.round(val):val.toFixed(1)));
  }
  let n=histPts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:86,"text-anchor":"middle",fill:"#888","font-size":13},"Собираем скорость..."));if(n===1)updateSpeedTip(0);return}
  let xs=histPts.map((_,i)=>L+(W*i)/(n-1));
  let sRx=buildSeries(n,L,W,T,H,"rx",0,yMax);
  let sTx=buildSeries(n,L,W,T,H,"tx",0,yMax);
  let sVrx=buildSeries(n,L,W,T,H,"vrx",0,yMax);
  let sVtx=buildSeries(n,L,W,T,H,"vtx",0,yMax);
  drawSegs(svg,sRx.segs,"#4caf50",2);
  drawSegs(svg,sTx.segs,"#29b6f6",1.8);
  drawSegs(svg,sVrx.segs,"#81c784",1.8,"5 3");
  drawSegs(svg,sVtx.segs,"#ffb74d",1.8,"5 3");
  addTimeLabels(svg,xs,n);
  let g=svgEl("g",{id:"scur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:"#ffffff55","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"srd",cx:0,cy:0,r:3.4,fill:"#4caf50",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"std",cx:0,cy:0,r:3.2,fill:"#29b6f6",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"svrd",cx:0,cy:0,r:3.2,fill:"#81c784",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"svtd",cx:0,cy:0,r:3.2,fill:"#ffb74d",stroke:"#111","stroke-width":1}));
  g._xs=xs;g._rx=sRx.ys;g._tx=sTx.ys;g._vrx=sVrx.ys;g._vtx=sVtx.ys;
  svg.appendChild(g);
  updateSpeedTip(selIdx.s>=0&&selIdx.s<n?selIdx.s:n-1);
}

function updatePingTip(idx){
  let tip=document.getElementById("ptip"),cur=document.getElementById("pcur");
  if(!histPts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=histPts.length)idx=histPts.length-1;
  selIdx.p=idx;
  let p=histPts[idx];
  tip.textContent=fmtTs(p.ts)+" · Шлюз: "+(isNumVal(p.pgw)?Number(p.pgw).toFixed(1)+" мс":"потеря")+" · Внешний: "+(isNumVal(p.pext)?Number(p.pext).toFixed(1)+" мс":"потеря");
  if(cur&&histPts.length>=2){
    let x=cur._xs[idx];cur.setAttribute("visibility","visible");
    cur.querySelector("line").setAttribute("x1",x);cur.querySelector("line").setAttribute("x2",x);
    for(let [id,arr] of [["pgdot",cur._gw],["pedot",cur._ext]]){
      let dot=cur.querySelector("#"+id);
      if(dot&&arr&&arr[idx]!==null&&arr[idx]!==undefined){dot.setAttribute("visibility","visible");dot.setAttribute("cx",x);dot.setAttribute("cy",arr[idx])}
      else if(dot){dot.setAttribute("visibility","hidden")}
    }
  }
}

function renderPingChart(){
  let svg=document.getElementById("pchart"),ps=document.getElementById("ps");
  svg.textContent="";
  let gws=histPts.map(p=>p.pgw).filter(isNumVal).map(Number);
  let exts=histPts.map(p=>p.pext).filter(isNumVal).map(Number);
  if(!histPts.length){ps.textContent="Ожидание замеров..."}
  else{
    let avg=a=>a.length?(a.reduce((x,y)=>x+y,0)/a.length).toFixed(1)+" мс":"--";
    ps.textContent="Среднее: Шлюз "+avg(gws)+" · Внешний "+avg(exts)+" (макс "+((exts.length?Math.max(...exts):0).toFixed(0))+" мс)";
  }
  const L=40,R=586,T=12,B=154,W=R-L,H=B-T;
  let all=gws.concat(exts);
  let rawMax=all.length?Math.max(...all):20;
  let yMax=Math.max(10,Math.ceil(rawMax/10)*10);
  for(let i=0;i<=4;i++){
    let y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:"#252b35","stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-4,y:y+4,"text-anchor":"end",fill:"#96a0b0","font-size":10},Math.round(yMax*(1-i/4))));
  }
  let n=histPts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:86,"text-anchor":"middle",fill:"#888","font-size":13},"Собираем пинг..."));if(n===1)updatePingTip(0);return}
  let xs=histPts.map((_,i)=>L+(W*i)/(n-1));
  let sGw=buildSeries(n,L,W,T,H,"pgw",0,yMax);
  let sExt=buildSeries(n,L,W,T,H,"pext",0,yMax);
  drawSegs(svg,sGw.segs,"#4caf50",2);
  drawSegs(svg,sExt.segs,"#ab47bc",2.2);
  addTimeLabels(svg,xs,n);
  let g=svgEl("g",{id:"pcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:"#ffffff55","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"pgdot",cx:0,cy:0,r:3.5,fill:"#4caf50",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"pedot",cx:0,cy:0,r:3.6,fill:"#ab47bc",stroke:"#111","stroke-width":1}));
  g._xs=xs;g._gw=sGw.ys;g._ext=sExt.ys;
  svg.appendChild(g);
  updatePingTip(selIdx.p>=0&&selIdx.p<n?selIdx.p:n-1);
}

function bindChart(id,L,R,cb){
  let svg=document.getElementById(id);if(!svg)return;
  function pick(clientX){
    if(histPts.length<2)return;
    let rect=svg.getBoundingClientRect();if(!rect.width)return;
    let vx=((clientX-rect.left)/rect.width)*600;
    let frac=Math.min(1,Math.max(0,(vx-L)/(R-L)));
    cb(Math.round(frac*(histPts.length-1)));
  }
  svg.addEventListener("mousemove",e=>pick(e.clientX));
  svg.addEventListener("click",e=>pick(e.clientX));
  svg.addEventListener("touchstart",e=>{if(e.touches&&e.touches[0])pick(e.touches[0].clientX)},{passive:true});
}
bindChart("hchart",34,566,updateChartTip);
bindChart("schart",40,586,updateSpeedTip);
bindChart("pchart",40,586,updatePingTip);

let tm=null,htm=null;
async function u(){
  if(tm){clearTimeout(tm);tm=null}
  if(document.hidden===true)return;
  try{
    let d=await(await fetch("/api")).json();
    for(let k of["t","cpu","mu","mt","mp","ag","pw","cn","ru","up","vrx","vtx","rx","tx"]){
      let el=document.getElementById(k);if(el)el.innerText=d[k];
    }
    let mr=document.getElementById("memr"),mrb=document.getElementById("memrb"),mrs=document.getElementById("memrs");
    if(mr)mr.textContent=d.mu+" / "+d.mt+" МБ ("+Number(d.mp||0).toFixed(1)+"%)";
    if(mrb)mrb.style.width=Math.min(100,Math.max(0,Number(d.mp)||0))+"%";
    if(mrs)mrs.textContent="Доступно: "+(isNumVal(d.ma)?d.ma:"--")+" МБ";
    let ms=document.getElementById("mems"),msb=document.getElementById("memsb"),mss=document.getElementById("memss");
    if(ms)ms.textContent=(isNumVal(d.su)?d.su:"--")+" / "+(isNumVal(d.st)?d.st:"--")+" МБ";
    if(msb)msb.style.width=Math.min(100,Math.max(0,Number(d.sp)||0))+"%";
    if(mss)mss.textContent="Использовано: "+(isNumVal(d.sp)?Number(d.sp).toFixed(1):"--")+"%";
    let pg=document.getElementById("pgwl"),pe=document.getElementById("pextl");
    if(pg)pg.innerText=isNumVal(d.pgw)?Number(d.pgw).toFixed(0):"--";
    if(pe)pe.innerText=isNumVal(d.pext)?Number(d.pext).toFixed(0):"--";
    document.getElementById("cb").style.width=d.cpu+"%";
    document.getElementById("mb").style.width=d.mp+"%";
    document.getElementById("t").style.color=d.t<60?"#4caf50":(d.t<72?"#ff9800":"#f44336");
    renderGateway(d);
    renderDevices(d.devices||[]);
  }catch(e){}
  if(document.hidden!==true)tm=setTimeout(u,4000);
}

async function uh(){
  if(htm){clearTimeout(htm);htm=null}
  if(document.hidden===true)return;
  try{
    let r=await(await fetch("/api/history")).json();
    if(Array.isArray(r.points)){
      histStep=Number(r.step)||30;
      histPts=r.points;
      renderHistory();
      renderSpeedChart();
      renderPingChart();
    }
  }catch(e){}
  if(document.hidden!==true)htm=setTimeout(uh,30000);
}

document.addEventListener("visibilitychange",()=>{
  if(document.hidden===true){
    if(tm){clearTimeout(tm);tm=null}
    if(htm){clearTimeout(htm);htm=null}
  }else{
    u();uh();
  }
});
u();uh();
</script></body></html>"""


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
        rec["last_ts"] = now
        rec["count"] += 1
        if rec["count"] >= _PIN_MAX_FAILS:
            rec["blocked_until"] = now + _PIN_BLOCK_SEC
            rec["count"] = 0


def _clear_pin_failures(client_ip):
    with _pin_fail_lock:
        _pin_fails.pop(client_ip, None)


def _run_bg_action(cmd, use_agh_lock=False, use_wg_lock=False, timeout=35, release_lock=None, extra_env=None, wait_agh_53=False):
    def _worker():
        try:
            run_env = None
            if extra_env:
                run_env = dict(os.environ)
                run_env.update(extra_env)
            if use_agh_lock:
                with bot_ext.agh_file_lock():
                    res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout, env=run_env)
                    if wait_agh_53 and res.returncode == 0:
                        if not bot_ext._wait_agh_port_53(timeout=12.0):
                            sys.stderr.write("[dash] AdGuardHome не поднял порт 53 после перезапуска\n")
            elif use_wg_lock:
                with bot_ext._wg_file_lock():
                    sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout, env=run_env)
            else:
                sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout, env=run_env)
        except Exception as e:
            sys.stderr.write(f"[dash] Ошибка команды {cmd[0]}: {e}\n")
        finally:
            _invalidate_cache()
            if release_lock is not None:
                release_lock.release()

    try:
        threading.Thread(target=_worker, daemon=True).start()
    except Exception:
        if release_lock is not None:
            release_lock.release()
        raise


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _is_allowed_host(host_header):
    """Защита от DNS rebinding: разрешены localhost, 127.0.0.1, [::1], RFC1918 и CGNAT 100.64.0.0/10 (опц. :8888)."""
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
    if port is not None and port != "8888":
        return False
    host_low = host.lower()
    if host_low in ("localhost", "::1"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host_low)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _RFC1918_NETS)
    return False


def _get_gateway_mac():
    """Определяет MAC-адрес шлюза по умолчанию (для запрета обхода на бэкенде)."""
    try:
        lan_if, gw_ip = bot_ext._lan_default_route()
        gw_ip = str(gw_ip or "").strip()
    except Exception:
        lan_if, gw_ip = "eth0", ""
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
        get_all = getattr(s.headers, "get_all", None)
        if callable(get_all):
            hosts = get_all("Host") or []
            if len(hosts) != 1 or not _is_allowed_host(hosts[0]):
                s._send_json({"error": "Forbidden"}, status=403)
                return False
            return True
        host_hdr = s.headers.get("Host", "")
        if not _is_allowed_host(host_hdr):
            s._send_json({"error": "Forbidden"}, status=403)
            return False
        return True

    def _check_same_origin(s):
        sfs = (s.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            s._send_json({"error": "Forbidden"}, status=403)
            return False
        origin = (s.headers.get("Origin") or "").strip()
        if origin:
            try:
                parsed = urllib.parse.urlparse(origin)
                o_scheme = (parsed.scheme or "").lower()
                o_host = (parsed.netloc or "").lower()
            except Exception:
                s._send_json({"error": "Forbidden"}, status=403)
                return False
            req_host = (s.headers.get("Host") or "").strip().lower()
            if o_scheme not in ("http", "https") or not o_host or o_host != req_host:
                s._send_json({"error": "Forbidden"}, status=403)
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
                s.send_error(501, f"Unsupported method ({s.command!r})")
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

    def _read_json_body(s, max_bytes=4096):
        clen, _st, _err = s._parse_content_length(max_bytes=max_bytes)
        if clen is None or clen <= 0 or getattr(s, "rfile", None) is None:
            return None
        try:
            obj = json.loads(s.rfile.read(clen).decode("utf-8"))
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None

    def do_POST(s):
        if not s._check_host():
            return
        if not s._check_same_origin():
            return
        client_ip = s.client_address[0]
        retry_after = _pin_retry_after(client_ip)
        if retry_after > 0:
            sys.stderr.write(f"[dash] 429 rate-limit PIN from {client_ip} (retry_after={retry_after}s)\n")
            s._send_json(
                {"error": "Too Many Requests", "info": "Слишком много неверных попыток PIN. Повтори через 5 мин."},
                status=429,
                extra_headers={"Retry-After": str(retry_after)},
            )
            return

        token = s.headers.get("X-Auth-Token", "").strip()
        if not hmac.compare_digest(token.encode("utf-8"), _get_dash_pin().encode("utf-8")):
            _record_pin_failure(client_ip)
            sys.stderr.write(f"[dash] 401 unauthorized PIN from {client_ip}\n")
            s._send_json({"error": "Unauthorized"}, status=401)
            return

        path = s.path.split("?", 1)[0]
        if path != "/change_pin":
            _clear_pin_failures(client_ip)
        if path == "/change_pin":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj = s._read_json_body()
            if body_obj is None:
                s._send_json({"ok": False, "info": "Некорректный JSON (ожидается current_pin и new_pin)."}, status=400)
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
                _pin_lock.release()
            return
        if path == "/bypass":
            clen, cl_st, cl_err = s._parse_content_length()
            if clen is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            body_obj = s._read_json_body()
            if body_obj is None:
                s._send_json({"ok": False, "info": "Некорректный JSON (ожидается mac и enable)."}, status=400)
                return
            raw_mac_val = body_obj.get("mac")
            enable = body_obj.get("enable")
            if not isinstance(raw_mac_val, str) or not isinstance(enable, bool):
                s._send_json({"ok": False, "info": "Некорректный MAC или enable (ожидается строка и bool)."}, status=400)
                return
            raw_mac = raw_mac_val.strip().lower()
            if not _MAC_RE.match(raw_mac) or not bot_ext.is_valid_unicast_mac(raw_mac):
                s._send_json({"ok": False, "info": "Некорректный MAC или enable (ожидается bool)."}, status=400)
                return
            gw_mac = _get_gateway_mac()
            if gw_mac and raw_mac == gw_mac:
                s._send_json({"ok": False, "info": "Нельзя включить обход для шлюза по умолчанию."}, status=400)
                return
            if not _bypass_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление списка обхода уже выполняется..."}, status=409)
                return
            try:
                ok_b, cur_b, info_b = bot_ext.set_bypass_mac(raw_mac, enable)
                _invalidate_cache()
                s._send_json(
                    {"ok": bool(ok_b), "mac": raw_mac, "bypass": bool(cur_b), "info": info_b},
                    status=200 if ok_b else 500,
                )
            finally:
                _bypass_lock.release()
            return
        if path == "/restart":
            if not _restart_wg_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезапуск VPN уже выполняется..."}, status=409)
                return
            handed_off = False
            try:
                try:
                    st_c, body_c = bot_ext.ctl_request({"action": "restart"}, timeout=40.0)
                    _invalidate_cache()
                    s._send_json(body_c, status=st_c)
                    return
                except TimeoutError:
                    s._send_json({"ok": False, "info": "Таймаут ожидания tg-bot (restart)."}, status=504)
                    return
                except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                    sys.stderr.write("[dash] ctl_sock недоступен — fallback локального restart\n")
                except Exception as e:
                    sys.stderr.write(f"[dash] ctl_sock restart error ({type(e).__name__}: {e}) — без повтора\n")
                    s._send_json({"ok": False, "info": f"Ошибка IPC при restart ({type(e).__name__})."}, status=502)
                    return
                _invalidate_cache()
                handed_off = True
                _run_bg_action(["systemctl", "restart", "wg-quick@wg0"], use_wg_lock=True, timeout=35, release_lock=_restart_wg_lock)
            finally:
                if not handed_off:
                    _restart_wg_lock.release()
        elif path == "/routes":
            if not _routes_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Обновление маршрутов уже выполняется..."}, status=409)
                return
            handed_off = False
            try:
                try:
                    st_c, body_c = bot_ext.ctl_request({"action": "routes"}, timeout=50.0)
                    _invalidate_cache()
                    s._send_json(body_c, status=st_c)
                    return
                except TimeoutError:
                    s._send_json({"ok": False, "info": "Таймаут ожидания tg-bot (routes)."}, status=504)
                    return
                except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                    sys.stderr.write("[dash] ctl_sock недоступен — fallback локального routes\n")
                except Exception as e:
                    sys.stderr.write(f"[dash] ctl_sock routes error ({type(e).__name__}: {e}) — без повтора\n")
                    s._send_json({"ok": False, "info": f"Ошибка IPC при routes ({type(e).__name__})."}, status=502)
                    return
                _invalidate_cache()
                handed_off = True
                _run_bg_action(["/etc/wireguard/vpn-route.sh"], timeout=45, release_lock=_routes_lock, extra_env={"SKIP_RU_DOWNLOAD": "1"})
            finally:
                if not handed_off:
                    _routes_lock.release()
        elif path == "/xray_all":
            clen_val, cl_st, cl_err = s._parse_content_length()
            if clen_val is None:
                s._send_json({"ok": False, "info": cl_err}, status=cl_st)
                return
            has_body = (clen_val > 0)
            if has_body:
                body_obj = s._read_json_body()
                if body_obj is None:
                    s._send_json({"ok": False, "info": "Некорректный JSON (ожидается enable: bool)."}, status=400)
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
                if getattr(s, "request", None) is not None:
                    try:
                        s.request.settimeout(70.0)
                    except Exception:
                        pass
                target = body_obj["enable"] if (body_obj is not None and "enable" in body_obj) else (not bot_ext.xray_all_get_mode())
                try:
                    st_c, body_c = bot_ext.ctl_request({"action": "xray_all", "enable": target}, timeout=65.0)
                    _invalidate_cache()
                    s._send_json(body_c, status=st_c)
                    return
                except TimeoutError:
                    s._send_json({"ok": False, "info": "Таймаут ожидания tg-bot (xray_all)."}, status=504)
                    return
                except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                    sys.stderr.write("[dash] ctl_sock недоступен — fallback локального xray_all\n")
                except Exception as e:
                    sys.stderr.write(f"[dash] ctl_sock xray_all error ({type(e).__name__}: {e}) — без повтора\n")
                    s._send_json({"ok": False, "info": f"Ошибка IPC при xray_all ({type(e).__name__})."}, status=502)
                    return
                ok_x, info_x = bot_ext.xray_all_set_mode(target)
                cur_x = bool(bot_ext.xray_all_get_mode())
                _invalidate_cache()
                s._send_json(
                    {"ok": bool(ok_x), "xray_all": cur_x, "net_mode": "Xray-All" if cur_x else "WG", "info": info_x},
                    status=200 if ok_x else 500,
                )
            finally:
                if getattr(s, "request", None) is not None:
                    try:
                        s.request.settimeout(5.0)
                    except Exception:
                        pass
                _xray_all_lock.release()
            return
        elif path == "/dns":
            if not _dns_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Перезапуск AdGuard уже выполняется..."}, status=409)
                return
            handed_off = False
            try:
                try:
                    st_c, body_c = bot_ext.ctl_request({"action": "dns"}, timeout=55.0)
                    _invalidate_cache()
                    s._send_json(body_c, status=st_c)
                    return
                except TimeoutError:
                    s._send_json({"ok": False, "info": "Таймаут ожидания tg-bot (dns)."}, status=504)
                    return
                except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                    sys.stderr.write("[dash] ctl_sock недоступен — fallback локального dns\n")
                except Exception as e:
                    sys.stderr.write(f"[dash] ctl_sock dns error ({type(e).__name__}: {e}) — без повтора\n")
                    s._send_json({"ok": False, "info": f"Ошибка IPC при dns ({type(e).__name__})."}, status=502)
                    return
                _invalidate_cache()
                handed_off = True
                _run_bg_action(["systemctl", "restart", "AdGuardHome"], use_agh_lock=True, timeout=35, release_lock=_dns_lock, wait_agh_53=True)
            finally:
                if not handed_off:
                    _dns_lock.release()
        else:
            s._send_json({"error": "Not Found"}, status=404)
            return
        s.send_response(204)
        s._add_sec_headers(no_store=True)
        s.end_headers()

    def do_GET(s):
        if not s._check_host():
            return
        path = s.path.split("?", 1)[0]
        if path == "/api":
            s._send_json(dat())
        elif path == "/api/history":
            s._send_json({"step": _HIST_STEP_SEC, "points": _history.snapshot()})
        elif path == "/":
            try:
                s.send_response(200)
                s.send_header("Content-type", "text/html; charset=utf-8")
                s._add_sec_headers(no_store=True)
                s.end_headers()
                s._write_body(P.encode())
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


if __name__ == "__main__":
    _trigger_cache_refresh_bg()
    threading.Thread(target=ping_loop, daemon=True).start()
    threading.Thread(target=mon, daemon=True).start()
    ThreadedDashServer(("0.0.0.0", 8888), H).serve_forever()
