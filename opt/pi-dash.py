import hmac
import http.server
import json
import os
import re
import subprocess as sp
import sys
import threading
import time
from collections import deque

import bot_ext

st = dict.fromkeys(["cpu", "rx", "tx", "vrx", "vtx"], 0.0)
_st_lock = threading.Lock()
_cache_lock = threading.Lock()
_cache_refresh_lock = threading.Lock()
_switch_wg_lock = threading.Lock()
_restart_wg_lock = threading.Lock()
_routes_lock = threading.Lock()
_xray_all_lock = threading.Lock()
_PIN_MAX_FAILS = 5
_PIN_BLOCK_SEC = 300.0
_pin_fail_lock = threading.Lock()
_pin_fails = {}

_HIST_STEP_SEC = 30
_HIST_WINDOW_TICKS = 15
_HIST_MAXLEN = 120
_SERVICES = (
    ("wg-quick@wg0", "wg0"),
    ("AdGuardHome", "AdGuard"),
    ("xray-ai", "xray-ai"),
    ("tg-bot", "tg-bot"),
    ("pi-dash", "pi-dash"),
    ("tailscaled", "tailscaled"),
)


class HistoryCollector:
    """Хранит 1-часовую историю CPU, RAM и температуры в RAM с агрегацией по 30-с окну."""

    def __init__(self, window_ticks=_HIST_WINDOW_TICKS, maxlen=_HIST_MAXLEN):
        self.window_ticks = max(1, int(window_ticks))
        self._lock = threading.Lock()
        self._points = deque(maxlen=maxlen)
        self._cpus = []
        self._temps = []
        self._rams = []
        self._first_done = False

    def push(self, cpu, temp, ram=None, ts=None):
        now_ts = int(time.time() if ts is None else ts)
        cpu_val = round(min(100.0, max(0.0, float(cpu))), 1)
        temp_val = round(float(temp), 1) if temp is not None else None
        ram_val = round(min(100.0, max(0.0, float(ram))), 1) if ram is not None else None
        with self._lock:
            self._cpus.append(cpu_val)
            if temp_val is not None:
                self._temps.append(temp_val)
            if ram_val is not None:
                self._rams.append(ram_val)
            if not self._first_done:
                self._first_done = True
                pt = {"ts": now_ts, "cpu": cpu_val, "temp": temp_val, "ram": ram_val}
                self._points.append(pt)
                self._cpus.clear()
                self._temps.clear()
                self._rams.clear()
                return pt
            if len(self._cpus) >= self.window_ticks:
                avg_cpu = round(sum(self._cpus) / len(self._cpus), 1)
                max_temp = round(max(self._temps), 1) if self._temps else None
                max_ram = round(max(self._rams), 1) if self._rams else None
                pt = {"ts": now_ts, "cpu": avg_cpu, "temp": max_temp, "ram": max_ram}
                self._points.append(pt)
                self._cpus.clear()
                self._temps.clear()
                self._rams.clear()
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

    c1, n1 = rd()
    t1 = time.monotonic()
    first_tick = True
    while 1:
        time.sleep(0.5 if first_tick else 2.0)
        first_tick = False
        t2 = time.monotonic()
        c2, n2 = rd()
        dt_sec = max(0.1, t2 - t1)
        if c1 and c2:
            dt = sum(c2) - sum(c1)
            di = max(0, (c2[3] + c2[4]) - (c1[3] + c1[4]))
            cpu_val = round(min(100.0, max(0.0, (1 - di / dt) * 100)), 1) if dt > 0 else 0.0
            vals = {"cpu": cpu_val}
            for k, r, t in [("eth0", "rx", "tx"), ("wg0", "vrx", "vtx")]:
                if k in n1 and k in n2:
                    drx = max(0, n2[k][0] - n1[k][0])
                    dtx = max(0, n2[k][1] - n1[k][1])
                    vals[r] = round(drx * 8 / (dt_sec * 1e6), 2)
                    vals[t] = round(dtx * 8 / (dt_sec * 1e6), 2)
                else:
                    vals[r] = 0.0
                    vals[t] = 0.0
            with _st_lock:
                st.update(vals)
            _history.push(cpu_val, get_temp(default=None), get_ram_pct(default=None))
        c1, n1, t1 = c2, n2, t2

# Поток мониторинга запускается в __main__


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


def _collect_ai_tg_status():
    """Читает статус ИИ и Telegram через read-only функции bot_ext."""
    try:
        ai_mode = bot_ext.ai_get_mode()
    except Exception:
        ai_mode = "unknown"
    try:
        best_meta = bot_ext.ai_best_meta()
    except Exception:
        best_meta = {}
    if ai_mode == "dns":
        ai_node = ""
        ai_limited = False
    else:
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
    return {
        "ai": {"mode": ai_mode, "node": ai_node, "limited": ai_limited},
        "tg": {"mode": tg_mode, "nodes": tg_nodes, "limited": tg_limited},
        "xray_all": bool(bot_ext.xray_all_get_mode()),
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


# Кэш для относительно медленных shell-команд (обновляется раз в 12 секунд)
_cache = {
    "ts": -999.0,
    "wg_info": {"active": False, "handshake": "нет", "rx_total": "0 B", "tx_total": "0 B"},
    "ai": {"mode": "unknown", "node": "", "limited": False},
    "tg": {"mode": "xray", "nodes": [], "limited": False},
    "xray_all": False,
    "services": {u: False for u, _ in _SERVICES},
    "ru": "0",
    "pw": "ОК",
    "ag": "Активен",
    "dl": [],
}


def _clone_cache_snap(src):
    return {
        **src,
        "wg_info": dict(src["wg_info"]),
        "ai": dict(src["ai"]),
        "tg": {**src["tg"], "nodes": list(src["tg"]["nodes"])},
        "services": dict(src["services"]),
        "dl": list(src["dl"]),
    }


def _invalidate_cache():
    """Сбрасывает метку времени кэша для немедленного обновления при следующем запросе."""
    with _cache_lock:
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
            snap = _clone_cache_snap(_cache)

        wg_val = bot_ext._run_out(["wg", "show", "wg0"], timeout=5)
        snap["wg_info"] = parse_wg_summary(wg_val)

        ai_tg = _collect_ai_tg_status()
        snap["ai"] = ai_tg["ai"]
        snap["tg"] = ai_tg["tg"]
        snap["xray_all"] = bool(ai_tg.get("xray_all"))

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
            pass

        services, has_svc_out = _collect_services_status()
        snap["services"] = services

        nat_out = bot_ext._run_out(["iptables", "-t", "nat", "-S", "PREROUTING"], timeout=5)
        if nat_out or has_svc_out:
            ag_active = services.get("AdGuardHome", False)
            snap["ag"] = "Пауза" if ("8.8.8.8:53" in nat_out or not ag_active) else "Активен"

        try:
            dv = bot_ext.load_devices()
            dl = []
            for n in bot_ext.read_ip_neigh(include_gateway=True, states=("REACHABLE", "STALE", "DELAY")):
                name = bot_ext.get_device_display_name(dv, mac=n["mac"], ip=n["ip"], default="Устройство")
                icon = chr(0x1f7e2) if n["state"] == "REACHABLE" else chr(0x26aa)
                dl.append(f"{icon} {name} ({n['ip']})")
            snap["dl"] = sorted(dl, key=lambda s: (s[0] != chr(0x1f7e2), s))
        except Exception:
            pass

        with _cache_lock:
            _cache.update(snap)
            _cache["ts"] = time.monotonic()
            return _clone_cache_snap(_cache)


def dat():
    """Собирает полный JSON-снимок телеметрии дашборда для GET /api."""
    c = refresh_cache()
    t = get_temp(default=0.0)
    up = get_uptime()
    mem_str, mu, mt, mp = get_mem()
    cn = get_conntrack()
    with _st_lock:
        cur_st = dict(st)
    return {
        "t": t, "up": up, "mem": mem_str, "mu": mu, "mt": mt, "mp": mp,
        "wg_info": c["wg_info"], "ai": c["ai"], "tg": c["tg"], "services": c["services"],
        "xray_all": bool(c.get("xray_all")),
        "net_mode": "Xray-All" if c.get("xray_all") else "WG",
        "ru": c["ru"], "cn": cn, "pw": c["pw"], "ag": c["ag"], "dl": c["dl"],
        "wb": os.path.exists(bot_ext.WG_BACKUP_CONF),
        **cur_st
    }


DASH_PIN = os.environ.get("DASH_PIN", "").strip()
if not DASH_PIN:
    try:
        DASH_PIN = bot_ext.load_env_file("/etc/default/pi-dash").get("DASH_PIN", "").strip()
    except Exception as e:
        sys.stderr.write(f"[init] Ошибка чтения /etc/default/pi-dash: {e}\n")
if not DASH_PIN:
    sys.stderr.write("[init] Критическая ошибка: не задан непустой DASH_PIN\n")
    sys.exit(1)

P = """<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Pi Zero 2W Pro</title><style>
*{box-sizing:border-box}
body{background:#121212;color:#eee;font-family:sans-serif;max-width:680px;margin:15px auto;padding:0 12px;overflow-x:hidden}
.card{background:#1e1e1e;border-radius:12px;padding:15px;margin-bottom:14px;box-shadow:0 4px 10px #0006}
h2{margin:0 0 10px;font-size:17px;color:#90caf9}
pre{background:#111;padding:10px;border-radius:8px;overflow-x:auto;color:#a5d6a7;margin:8px 0;font-size:13px}
button{background:#1976d2;color:#fff;border:none;padding:9px 14px;border-radius:8px;font-size:14px;cursor:pointer;margin:4px 4px 0 0}
button:disabled{cursor:not-allowed}
.bar{background:#333;border-radius:6px;height:10px;overflow:hidden;margin:6px 0}
.fill{background:#29b6f6;height:100%;transition:width .4s}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px}
.box{background:#111;padding:10px;border-radius:8px;font-size:14px;min-width:0;overflow-wrap:anywhere}
.sub{font-size:12px;color:#aaa;margin-top:4px;line-height:1.4}
.badge{display:inline-block;background:#3a2800;color:#ffb74d;border:1px solid #ff980055;border-radius:6px;padding:1px 6px;font-size:11px;margin-left:4px;vertical-align:middle}
.svcs{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 6px}
.svc{background:#111;border:1px solid #2a2a2a;border-radius:999px;padding:4px 9px;font-size:12px;display:inline-flex;align-items:center;gap:5px;color:#ddd}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.dot.on{background:#4caf50;box-shadow:0 0 6px #4caf5088}
.dot.off{background:#f44336;box-shadow:0 0 6px #f4433688}
.chart-wrap{background:#111;border-radius:8px;padding:8px 8px 6px;margin-top:8px}
.chart-leg{display:flex;flex-wrap:wrap;gap:6px 12px;justify-content:space-between;align-items:center;font-size:12px;color:#bbb;margin-top:6px}
.chart-tip{font-size:12px;color:#90caf9;min-height:16px}
</style></head><body>
<h2>&#x1f353; Raspberry Pi Zero 2W — Pro</h2>

<div class=card>
<h2>&#x1f321; Система и Контуры</h2>
<div class=grid>
<div class=box>CPU: <b id=t>--</b> °C | <b id=cpu>0</b>%<div class=bar><div id=cb class=fill></div></div></div>
<div class=box>RAM: <b id=mu>0</b>/<b id=mt>0</b> МБ (<b id=mp>0</b>%)<div class=bar><div id=mb class=fill></div></div></div>
<div class=box>AdGuard: <b id=ag>--</b><br>Питание: <b id=pw>--</b></div>
<div class=box>Сессий NAT: <b id=cn>0</b><br>База РФ: <b id=ru>0</b></div>
</div>
<p style="margin:8px 0 0;font-size:13px;color:#aaa">&#x23f1; В работе: <span id=up>--</span></p>
</div>

<div class=card>
<h2>&#x1f4c8; Нагрузка, RAM и температура (1 ч)</h2>
<div id=hs class=sub style="margin-top:0">Загрузка истории...</div>
<div class=chart-wrap>
<svg id=hchart viewBox="0 0 600 180" style="width:100%;height:auto;display:block;touch-action:pan-y;cursor:crosshair"></svg>
<div class=chart-leg>
<div style="display:flex;flex-wrap:wrap;gap:6px 10px"><span style="color:#ff7043">&#9679; Temp (°C, 30–80)</span><span style="color:#29b6f6">&#9679; CPU (%, 0–100)</span><span style="color:#c084fc">&#9679; RAM (%, 0–100)</span><span style="color:#ff9800">- - 60 °C</span></div>
<div id=htip class=chart-tip>Наведите или нажмите на график</div>
</div>
</div>
</div>

<div class=card>
<h2>&#x1f680; Скорость (Live)</h2>
<div class=grid>
<div class=box><b>&#x1f6e1; Внутри VPN (wg0)</b><br>&#x2b07; <b id=vrx style=color:#4caf50>0</b> Мбит/с<br>&#x2b06; <b id=vtx style=color:#29b6f6>0</b> Мбит/с</div>
<div class=box><b>&#x1f310; По кабелю (eth0)</b><br>&#x2b07; <b id=rx style=color:#4caf50>0</b> Мбит/с<br>&#x2b06; <b id=tx style=color:#29b6f6>0</b> Мбит/с</div>
</div>
</div>

<div class=card>
<h2>&#x1f6e1; Состояние шлюза и управление</h2>
<div class=grid3>
<div class=box><b>WireGuard (wg0)</b><div id=wgs class=sub>--</div><div id=wgh class=sub></div><div id=wgt class=sub></div><div id=netmode class=sub style="margin-top:4px;font-weight:bold"></div></div>
<div class=box><b>ИИ-шлюз (Xray)</b><div id=aim class=sub>--</div><div id=ain class=sub></div></div>
<div class=box><b>Telegram</b><div id=tgm class=sub>--</div><div id=tgn class=sub></div></div>
</div>
<div id=svcs class=svcs></div>
<button onclick=act("/restart",this)>&#x1f504; Рестарт VPN</button>
<button id=swbtn onclick=act("/switch_wg",this) style="background:#7b1fa2;opacity:.45" disabled title="Резервный конфиг wg0-backup.conf не найден">&#x1f500; Сменить сервер VPN</button>
<button id=xallbtn onclick=act("/xray_all",this) style="background:#b71c1c" title="Аварийный режим маршрутизации всего зарубежного TCP через Xray (без wg0)">&#x1f6a8; Всё через Xray: ВЫКЛ</button>
<button onclick=act("/dns",this) style="background:#388e3c">&#x1f9f9; Сброс DNS</button>
<button onclick=act("/routes",this) style="background:#f57c00">&#x26a1; Маршруты</button>
<div id=actmsg style="margin-top:8px;font-size:13px;color:#90caf9"></div>
<div style="margin-top:10px"><span style="cursor:pointer;color:#888;font-size:12px" onclick="localStorage.removeItem('dash_pin');alert('PIN удален из браузера');">&#x1f512; Сменить PIN</span></div>
</div>

<div class=card><h2>&#x1f575; Устройства в сети</h2><pre id=dl>...</pre></div>
<div class=card><h2>&#x1f9e0; Память (RAM + ZRAM)</h2><pre id=mem>...</pre></div>

<script>
function act(u_url,b){
  let p=localStorage.getItem("dash_pin");
  if(!p){p=prompt("Введите PIN для управления:");if(!p)return;localStorage.setItem("dash_pin",p)}
  let o=b.innerText,m=document.getElementById("actmsg");
  b.innerText="...";if(m)m.innerText="";
  fetch(u_url,{method:"POST",headers:{"X-Auth-Token":p}}).then(async r=>{
    if(r.status===401){localStorage.removeItem("dash_pin");alert("❌ Неверный PIN!");b.innerText=o;return}
    let d=null;try{d=await r.json()}catch(_){}
    let keep=(b.id==="xallbtn"&&r.ok);
    if(r.ok){if(!keep)b.innerText="OK!";if(m&&d&&d.info)m.innerText=d.info;u()}
    else{b.innerText="Сбой!";if(m&&d&&d.info)m.innerText=d.info}
    if(!keep)setTimeout(()=>b.innerText=o,1500);
  }).catch(()=>{b.innerText="Сбой!";setTimeout(()=>b.innerText=o,1500)});
}

const SVC_LIST=[
  ["wg-quick@wg0","wg0"],
  ["AdGuardHome","AdGuard"],
  ["xray-ai","xray-ai"],
  ["tg-bot","tg-bot"],
  ["pi-dash","pi-dash"],
  ["tailscaled","tailscaled"]
];

function setLimBadge(el,txt,limited){
  el.textContent="";
  el.appendChild(document.createTextNode(txt));
  if(limited){
    let b=document.createElement("span");
    b.className="badge";
    b.textContent="⚠ лимит";
    el.appendChild(b);
  }
}

function renderGateway(d){
  let wg=d.wg_info||{};
  let wgs=document.getElementById("wgs");
  wgs.textContent=wg.active?"🟢 Активен":"🔴 Остановлен";
  wgs.style.color=wg.active?"#81c784":"#e57373";
  document.getElementById("wgh").textContent="Handshake: "+(wg.handshake||"нет");
  document.getElementById("wgt").textContent="↓ "+(wg.rx_total||"0 B")+" · ↑ "+(wg.tx_total||"0 B");
  let xall=!!d.xray_all;
  let nm=document.getElementById("netmode");
  if(nm){
    nm.textContent=xall?"Режим сети: 🚨 Xray-All (аварийный)":"Режим сети: 🛡 WG (штатный)";
    nm.style.color=xall?"#ffb74d":"#81c784";
  }
  let xb=document.getElementById("xallbtn");
  if(xb){
    xb.textContent=xall?"🛡 Вернуть штатный WG (Xray-All ВКЛ)":"🚨 Всё через Xray: ВЫКЛ";
    xb.style.background=xall?"#e65100":"#b71c1c";
  }

  let ai=d.ai||{};
  let aiModeTxt=ai.mode==="best"?"⚡ Найденный":(ai.mode==="dns"?"🌐 DNS (malw.link)":(ai.mode||"—"));
  document.getElementById("aim").textContent="Режим: "+aiModeTxt;
  let ain=document.getElementById("ain");
  if(ai.mode==="dns"){
    setLimBadge(ain,"Узел: через DoH malw.link",false);
  }else{
    setLimBadge(ain,"Узел: "+(ai.node||"—"),!!ai.limited);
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
    let item=document.createElement("span");
    item.className="svc";
    let dot=document.createElement("span");
    dot.className="dot "+(svcs[unit]?"on":"off");
    item.appendChild(dot);
    item.appendChild(document.createTextNode(lbl));
    sc.appendChild(item);
  }
}

let histPts=[],histStep=30,selIdx=-1;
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
function drawSegs(svg,segs,color,w){
  for(let seg of segs){
    if(seg.length>=2){
      svg.appendChild(svgEl("polyline",{points:seg.join(" "),fill:"none",stroke:color,"stroke-width":w,"stroke-linejoin":"round","stroke-linecap":"round"}));
    }else if(seg.length===1){
      let [cx,cy]=seg[0].split(",");
      svg.appendChild(svgEl("circle",{cx:cx,cy:cy,r:2.5,fill:color}));
    }
  }
}

function updateChartTip(idx){
  let tip=document.getElementById("htip");
  let cur=document.getElementById("hcur");
  if(!histPts.length){tip.textContent="Нет данных";return}
  if(idx<0||idx>=histPts.length)idx=histPts.length-1;
  selIdx=idx;
  let p=histPts[idx];
  let tStr=isNumVal(p.temp)?(Number(p.temp).toFixed(1)+" °C"):"н/д";
  let cStr=isNumVal(p.cpu)?(Number(p.cpu).toFixed(1)+"%"):"н/д";
  let rStr=isNumVal(p.ram)?(Number(p.ram).toFixed(1)+"%"):"н/д";
  tip.textContent=fmtTs(p.ts)+" · Temp: "+tStr+" · CPU: "+cStr+" · RAM: "+rStr;
  if(cur&&histPts.length>=2){
    let x=cur._xs[idx];
    cur.setAttribute("visibility","visible");
    cur.querySelector("line").setAttribute("x1",x);
    cur.querySelector("line").setAttribute("x2",x);
    let cdot=cur.querySelector("#hcdot"),rdot=cur.querySelector("#hrdot"),tdot=cur.querySelector("#htdot");
    cdot.setAttribute("cx",x);cdot.setAttribute("cy",cur._yCpu[idx]);
    if(rdot){
      if(cur._yRam&&cur._yRam[idx]!==null&&cur._yRam[idx]!==undefined){
        rdot.setAttribute("visibility","visible");
        rdot.setAttribute("cx",x);rdot.setAttribute("cy",cur._yRam[idx]);
      }else{
        rdot.setAttribute("visibility","hidden");
      }
    }
    if(cur._yTmp[idx]!==null){
      tdot.setAttribute("visibility","visible");
      tdot.setAttribute("cx",x);tdot.setAttribute("cy",cur._yTmp[idx]);
    }else{
      tdot.setAttribute("visibility","hidden");
    }
  }
}

function renderHistory(){
  let svg=document.getElementById("hchart");
  let hs=document.getElementById("hs");
  svg.textContent="";
  let n=histPts.length;
  let mins=Math.max(1,Math.round((n*histStep)/60));
  if(n===0){
    hs.textContent="Собираем историю... (точек: 0)";
  }else{
    let cpuPk=Math.max(...histPts.map(p=>Number(p.cpu)||0));
    let rams=histPts.map(p=>p.ram).filter(isNumVal).map(Number);
    let ramPk=rams.length?Math.max(...rams).toFixed(1)+"%":"--";
    let temps=histPts.map(p=>p.temp).filter(isNumVal).map(Number);
    let tmpPk=temps.length?Math.max(...temps).toFixed(1)+" °C":"--";
    let pref=n<2?"Собираем историю... · ":"";
    hs.textContent=pref+"CPU пик: "+cpuPk.toFixed(0)+"% · RAM пик: "+ramPk+" · Temp пик: "+tmpPk+" · точек: "+n+" ("+mins+" мин)";
  }

  const L=34,R=566,T=12,B=154,W=R-L,H=B-T;
  let tempsAll=histPts.map(p=>p.temp).filter(isNumVal).map(Number);
  let tMin=tempsAll.length?Math.min(30,Math.floor(Math.min(...tempsAll)/5)*5):30;
  let tMax=tempsAll.length?Math.max(80,Math.ceil(Math.max(...tempsAll)/5)*5):80;
  if(tMax<=tMin)tMax=tMin+50;

  for(let i=0;i<=4;i++){
    let y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:"#262626","stroke-width":1}));
    let cVal=Math.round(100-i*25);
    let tVal=Math.round(tMax-(tMax-tMin)*i/4);
    svg.appendChild(svgEl("text",{x:L-4,y:y+4,"text-anchor":"end",fill:"#ff8a65","font-size":10},tVal+"°"));
    svg.appendChild(svgEl("text",{x:R+4,y:y+4,"text-anchor":"start",fill:"#b0bec5","font-size":10},cVal+"%"));
  }
  let y60=T+H*(1-(60-tMin)/(tMax-tMin));
  if(y60>=T&&y60<=B){
    svg.appendChild(svgEl("line",{x1:L,y1:y60,x2:R,y2:y60,stroke:"#ff9800","stroke-width":1,"stroke-dasharray":"4 3",opacity:0.65}));
    svg.appendChild(svgEl("text",{x:L+4,y:Math.max(T+10,y60-3),fill:"#ffb74d","font-size":10},"60°C"));
  }

  if(n<2){
    svg.appendChild(svgEl("text",{x:300,y:86,"text-anchor":"middle",fill:"#888","font-size":13},"Собираем историю..."));
    if(n===1)updateChartTip(0);
    return;
  }

  let xs=[],yCpu=[],yRam=[],yTmp=[];
  let cpuPts=[],ramSegs=[],curRam=[],tmpSegs=[],curTmp=[];
  for(let i=0;i<n;i++){
    let x=L+(W*i)/(n-1);
    let yc=T+H*(1-Math.min(100,Math.max(0,Number(histPts[i].cpu)||0))/100);
    xs.push(x);yCpu.push(yc);
    cpuPts.push(x.toFixed(1)+","+yc.toFixed(1));
    let rv=histPts[i].ram;
    if(isNumVal(rv)){
      let yr=T+H*(1-Math.min(100,Math.max(0,Number(rv)))/100);
      yRam.push(yr);
      curRam.push(x.toFixed(1)+","+yr.toFixed(1));
    }else{
      yRam.push(null);
      if(curRam.length){ramSegs.push(curRam);curRam=[]}
    }
    let tv=histPts[i].temp;
    if(isNumVal(tv)){
      let yt=T+H*(1-Math.min(tMax,Math.max(tMin,Number(tv)))/(tMax-tMin)+tMin/(tMax-tMin));
      yTmp.push(yt);
      curTmp.push(x.toFixed(1)+","+yt.toFixed(1));
    }else{
      yTmp.push(null);
      if(curTmp.length){tmpSegs.push(curTmp);curTmp=[]}
    }
  }
  if(curRam.length)ramSegs.push(curRam);
  if(curTmp.length)tmpSegs.push(curTmp);

  svg.appendChild(svgEl("polygon",{points:L+","+B+" "+cpuPts.join(" ")+" "+R+","+B,fill:"#29b6f6",opacity:0.12}));
  svg.appendChild(svgEl("polyline",{points:cpuPts.join(" "),fill:"none",stroke:"#29b6f6","stroke-width":2,"stroke-linejoin":"round","stroke-linecap":"round"}));
  drawSegs(svg,ramSegs,"#c084fc",2);
  drawSegs(svg,tmpSegs,"#ff7043",2.2);

  let idxs=[0,Math.floor((n-1)/2),n-1];
  let anchors=["start","middle","end"];
  for(let k=0;k<3;k++){
    let idx=idxs[k];
    svg.appendChild(svgEl("text",{x:xs[idx],y:172,"text-anchor":anchors[k],fill:"#888","font-size":10},fmtTs(histPts[idx].ts)));
  }

  let g=svgEl("g",{id:"hcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:"#ffffff55","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"hcdot",cx:0,cy:0,r:3.5,fill:"#29b6f6",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"hrdot",cx:0,cy:0,r:3.6,fill:"#c084fc",stroke:"#111","stroke-width":1}));
  g.appendChild(svgEl("circle",{id:"htdot",cx:0,cy:0,r:3.8,fill:"#ff7043",stroke:"#111","stroke-width":1}));
  g._xs=xs;g._yCpu=yCpu;g._yRam=yRam;g._yTmp=yTmp;
  svg.appendChild(g);
  updateChartTip(selIdx>=0&&selIdx<n?selIdx:n-1);
}

(function(){
  let svg=document.getElementById("hchart");
  function pick(clientX){
    if(histPts.length<2)return;
    let rect=svg.getBoundingClientRect();
    if(!rect.width)return;
    let vx=((clientX-rect.left)/rect.width)*600;
    let frac=Math.min(1,Math.max(0,(vx-34)/(566-34)));
    let idx=Math.round(frac*(histPts.length-1));
    updateChartTip(idx);
  }
  svg.addEventListener("mousemove",e=>pick(e.clientX));
  svg.addEventListener("click",e=>pick(e.clientX));
  svg.addEventListener("touchstart",e=>{if(e.touches&&e.touches[0])pick(e.touches[0].clientX)},{passive:true});
})();

let tm=null,htm=null;
async function u(){
  if(tm){clearTimeout(tm);tm=null}
  if(document.hidden===true)return;
  try{
    let d=await(await fetch("/api")).json();
    for(let k of["t","cpu","mu","mt","mp","ag","pw","cn","ru","up","vrx","vtx","rx","tx","mem"])document.getElementById(k).innerText=d[k];
    document.getElementById("dl").innerText=(d.dl||[]).join(String.fromCharCode(10));
    document.getElementById("cb").style.width=d.cpu+"%";
    document.getElementById("mb").style.width=d.mp+"%";
    document.getElementById("t").style.color=d.t<60?"#4caf50":(d.t<72?"#ff9800":"#f44336");
    let sb=document.getElementById("swbtn");
    if(sb){sb.disabled=!d.wb;sb.style.opacity=d.wb?"1":".45";sb.title=d.wb?"Переключить на резервный конфиг WireGuard":"Резервный конфиг wg0-backup.conf не найден"}
    renderGateway(d);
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


def _run_bg_action(cmd, use_agh_lock=False, use_wg_lock=False, timeout=35, release_lock=None):
    def _worker():
        try:
            if use_agh_lock:
                with bot_ext.agh_file_lock():
                    sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout)
            elif use_wg_lock:
                with bot_ext._wg_file_lock():
                    sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout)
            else:
                sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout)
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


class H(http.server.BaseHTTPRequestHandler):
    def setup(s):
        super().setup()
        s.request.settimeout(5.0)

    def log_message(s, *a):
        pass

    def _send_json(s, payload, status=200):
        s.send_response(status)
        s.send_header("Content-type", "application/json; charset=utf-8")
        s.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        s.send_header("Pragma", "no-cache")
        s.end_headers()
        s.wfile.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def do_POST(s):
        client_ip = s.client_address[0]
        retry_after = _pin_retry_after(client_ip)
        if retry_after > 0:
            s.send_response(429)
            s.send_header("Content-type", "application/json; charset=utf-8")
            s.send_header("Retry-After", str(retry_after))
            s.end_headers()
            s.wfile.write(json.dumps({"error": "Too Many Requests", "info": "Слишком много неверных попыток PIN. Повтори через 5 мин."}, ensure_ascii=False).encode())
            return

        token = s.headers.get("X-Auth-Token", "").strip()
        if not hmac.compare_digest(token.encode("utf-8"), DASH_PIN.encode("utf-8")):
            _record_pin_failure(client_ip)
            s.send_response(401)
            s.send_header("Content-type", "application/json")
            s.end_headers()
            s.wfile.write(b'{"error":"Unauthorized"}')
            return

        _clear_pin_failures(client_ip)
        path = s.path.split("?", 1)[0]
        if path == "/switch_wg":
            if not os.path.exists(bot_ext.WG_BACKUP_CONF):
                s.send_response(400)
                s.send_header("Content-type", "application/json; charset=utf-8")
                s.end_headers()
                s.wfile.write(json.dumps({"ok": False, "info": "Резервный конфиг wg0-backup.conf не найден."}, ensure_ascii=False).encode())
                return
            if not _switch_wg_lock.acquire(blocking=False):
                s.send_response(409)
                s.send_header("Content-type", "application/json; charset=utf-8")
                s.end_headers()
                s.wfile.write(json.dumps({"ok": False, "info": "Переключение VPN уже выполняется..."}, ensure_ascii=False).encode())
                return

            def _bg_switch_wg():
                try:
                    bot_ext.switch_to_backup_wg()
                except Exception as e:
                    sys.stderr.write(f"[dash] Ошибка switch_to_backup_wg: {e}\n")
                finally:
                    _invalidate_cache()
                    _switch_wg_lock.release()

            try:
                threading.Thread(target=_bg_switch_wg, daemon=True).start()
            except Exception:
                _switch_wg_lock.release()
                raise
            s.send_response(202)
            s.send_header("Content-type", "application/json; charset=utf-8")
            s.end_headers()
            s.wfile.write(json.dumps({"ok": True, "info": "Переключаю VPN на резервный сервер в фоне..."}, ensure_ascii=False).encode())
            return
        if path == "/restart":
            if not _restart_wg_lock.acquire(blocking=False):
                s.send_response(409)
                s.send_header("Content-type", "application/json; charset=utf-8")
                s.end_headers()
                s.wfile.write(json.dumps({"ok": False, "info": "Перезапуск VPN уже выполняется..."}, ensure_ascii=False).encode())
                return
            _invalidate_cache()
            _run_bg_action(["systemctl", "restart", "wg-quick@wg0"], use_wg_lock=True, timeout=35, release_lock=_restart_wg_lock)
        elif path == "/routes":
            if not _routes_lock.acquire(blocking=False):
                s.send_response(409)
                s.send_header("Content-type", "application/json; charset=utf-8")
                s.end_headers()
                s.wfile.write(json.dumps({"ok": False, "info": "Обновление маршрутов уже выполняется..."}, ensure_ascii=False).encode())
                return
            _invalidate_cache()
            _run_bg_action(["/etc/wireguard/vpn-route.sh"], timeout=45, release_lock=_routes_lock)
        elif path == "/xray_all":
            if not _xray_all_lock.acquire(blocking=False):
                s._send_json({"ok": False, "info": "Переключение режима уже выполняется..."}, status=409)
                return
            try:
                target = None
                try:
                    clen = int(s.headers.get("Content-Length") or 0)
                except ValueError:
                    clen = 0
                if 0 < clen <= 4096 and getattr(s, "rfile", None) is not None:
                    raw_body = s.rfile.read(clen)
                    try:
                        body_obj = json.loads(raw_body.decode("utf-8"))
                        if isinstance(body_obj, dict) and "enable" in body_obj:
                            target = bool(body_obj["enable"])
                    except Exception:
                        pass
                if target is None:
                    target = not bot_ext.xray_all_get_mode()
                ok_x, info_x = bot_ext.xray_all_set_mode(target)
                cur_x = bool(bot_ext.xray_all_get_mode())
                _invalidate_cache()
                s._send_json(
                    {"ok": bool(ok_x), "xray_all": cur_x, "net_mode": "Xray-All" if cur_x else "WG", "info": info_x},
                    status=200 if ok_x else 500,
                )
            finally:
                _xray_all_lock.release()
            return
        elif path == "/dns":
            _invalidate_cache()
            _run_bg_action(["systemctl", "restart", "AdGuardHome"], use_agh_lock=True, timeout=35)
        s.send_response(204)
        s.end_headers()

    def do_GET(s):
        path = s.path.split("?", 1)[0]
        if path == "/api":
            s._send_json(dat())
        elif path == "/api/history":
            s._send_json({"step": _HIST_STEP_SEC, "points": _history.snapshot()})
        elif path == "/":
            s.send_response(200)
            s.send_header("Content-type", "text/html; charset=utf-8")
            s.end_headers()
            s.wfile.write(P.encode())
        else:
            s.send_response(404)
            s.send_header("Content-type", "text/plain; charset=utf-8")
            s.end_headers()
            s.wfile.write(b"Not Found")


class ThreadedDashServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    _req_sem = threading.BoundedSemaphore(8)

    def process_request(self, request, client_address):
        if not self._req_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Connection: close\r\n\r\n"
                    b"Server busy"
                )
            except Exception:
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
    threading.Thread(target=mon, daemon=True).start()
    ThreadedDashServer(("0.0.0.0", 8888), H).serve_forever()
