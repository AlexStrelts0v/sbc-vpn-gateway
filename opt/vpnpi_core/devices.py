"""LAN devices, DHCP/OUI/vendor lookup, bypass MACs, and AF_NETLINK conntrack top talkers."""

from datetime import datetime, timezone
import errno
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess as sp
import sys
import time
import urllib.parse

import bot_ext as _be

def is_valid_unicast_mac(raw):
    """Проверяет, что MAC валиден и не является нулевым, broadcast или multicast."""
    if not raw:
        return False
    s = str(raw).strip().lower().replace("-", ":")
    if not _be._MAC_RE.match(s):
        return False
    if s in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    return (int(s[:2], 16) & 0x01) == 0


def norm_mac(raw):
    """Нормализует и проверяет unicast MAC-адрес (aa:bb:cc:dd:ee:ff в нижнем регистре)."""
    if not _be.is_valid_unicast_mac(raw):
        return ""
    return str(raw).strip().lower().replace("-", ":")


def _read_bypass_macs_unlocked():
    if not os.path.exists(_be.BYPASS_MACS_FILE):
        return set()
    macs = set()
    try:
        with open(_be.BYPASS_MACS_FILE, encoding="utf-8") as f:
            for line in f:
                s = line.split("#", 1)[0].strip()
                mac = _be.norm_mac(s)
                if mac:
                    macs.add(mac)
    except Exception as e:
        sys.stderr.write(f"[bypass_macs] Ошибка чтения {_be.BYPASS_MACS_FILE}: {e}\n")
    return macs


def _write_bypass_macs_unlocked(macs):
    lines = [_be._BYPASS_HEADER, *sorted(macs)]
    _be._atomic_write(_be.BYPASS_MACS_FILE, _be.N.join(lines) + _be.N, mode=0o644)


def get_bypass_macs():
    """Возвращает множество MAC-адресов из /etc/wireguard/bypass-macs.txt без эксклюзивного лока."""
    return _be._read_bypass_macs_unlocked()


def new_devices_muted():
    """Возвращает True, если push-уведомления о новых устройствах отключены флагом."""
    return os.path.exists(_be.MUTE_NEW_DEVICES_FLAG)


def set_new_devices_muted(muted):
    """Включает или отключает push-уведомления о новых устройствах через файл-флаг."""
    muted = bool(muted)
    with _be._devices_file_lock():
        if muted:
            _be._atomic_write(_be.MUTE_NEW_DEVICES_FLAG, "1\n", mode=0o644)
        elif os.path.exists(_be.MUTE_NEW_DEVICES_FLAG):
            try:
                os.unlink(_be.MUTE_NEW_DEVICES_FLAG)
                _be._fsync_dir(os.path.dirname(_be.MUTE_NEW_DEVICES_FLAG) or ".")
            except FileNotFoundError:
                pass
    return muted


def _sync_bypass_mac_iptables(mac, add):
    try:
        for tbl, chain in (("mangle", "BYPASS_MAC"), ("nat", "BYPASS_MAC"), ("nat", "BYPASS_MAC_DNS"), ("filter", "BYPASS_MAC")):
            chk_chain = sp.run(["iptables", "-w", "5", "-t", tbl, "-L", chain, "-n"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
            if chk_chain.returncode != 0:
                env = _be._sanitized_subprocess_env({
                    "VPN_ROUTE_LOCK_HELD": "1",
                    "SKIP_RU_DOWNLOAD": "1",
                })
                res = sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30, env=env)
                if res.returncode != 0:
                    return False, _be._redact_sub_secrets(res.stderr.strip()) or f"Ошибка vpn-route.sh (код {res.returncode})"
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
        gw_ip = _be._lan_gateway_ip()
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
    mac = _be.norm_mac(mac)
    if not mac:
        return False, None, "Некорректный MAC-адрес."
    with _be._bypass_file_lock():
        old_macs = _be._read_bypass_macs_unlocked()
        bypass_now = mac not in old_macs
        new_macs = set(old_macs)
        if bypass_now:
            new_macs.add(mac)
        else:
            new_macs.discard(mac)
        _be._write_bypass_macs_unlocked(new_macs)
        ok, err = _be._sync_bypass_mac_iptables(mac, bypass_now)
        if not ok:
            _be._write_bypass_macs_unlocked(old_macs)
            _be._sync_bypass_mac_iptables(mac, not bypass_now)
            return False, not bypass_now, err
    return True, bypass_now, "Напрямую (мимо VPN)" if bypass_now else "Через VPN"


def set_bypass_mac(mac, enable):
    """Явно включает или отключает обход VPN/Xray для устройства по MAC без перезапуска служб."""
    mac = _be.norm_mac(mac)
    if not mac:
        return False, None, "Некорректный MAC-адрес."
    target = bool(enable)
    with _be._bypass_file_lock():
        old_macs = _be._read_bypass_macs_unlocked()
        new_macs = set(old_macs)
        if target:
            new_macs.add(mac)
        else:
            new_macs.discard(mac)
        if new_macs != old_macs:
            _be._write_bypass_macs_unlocked(new_macs)
        ok, err = _be._sync_bypass_mac_iptables(mac, target)
        if not ok:
            if new_macs != old_macs:
                _be._write_bypass_macs_unlocked(old_macs)
            _be._sync_bypass_mac_iptables(mac, mac in old_macs)
            return False, mac in old_macs, err
    return True, target, "Напрямую (мимо VPN)" if target else "Через VPN"


def get_dhcp_enabled(path=_be.AGH_YAML):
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
    return mac if _be.is_valid_unicast_mac(mac) else ""


def is_random_mac(mac):
    """Проверяет бит локального администрирования (случайный MAC) в первом байте."""
    m = _be.norm_mac(mac)
    if not m:
        return False
    return bool(int(m[:2], 16) & 0x02)


def describe_mac(mac):
    """Возвращает метку случайного MAC или производителя по встроенному OUI-словарю / кэшу."""
    m = _be.norm_mac(mac)
    if not m:
        return ""
    if _be.is_random_mac(m):
        return f"{chr(0x1f3b2)} Случайный MAC"
    local_v = _be.OUI_VENDORS.get(m[:8], "")
    if local_v:
        return local_v
    with _be._vendor_cache_lock:
        entry = _be._vendor_cache.get(m[:8])
        if isinstance(entry, tuple) and len(entry) == 2:
            val, exp = entry
            if time.monotonic() < float(exp):
                return str(val or "")
            _be._vendor_cache.pop(m[:8], None)
            return ""
        return str(entry or "")


def _clean_vendor_name(raw: str) -> str:
    """Приводит OUI-название производителя к короткому читаемому бренду."""
    s = str(raw or "").strip()
    if not s or s[0] in "{[<":
        return ""
    low = s.lower()
    if low in ("not found", "unknown", "none", "null", "n/a") or ("errors" in low and "detail" in low):
        return ""
    for pat, brand in _be._VENDOR_ALIASES:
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
        if t_low not in _be._VENDOR_LEGAL_WORDS:
            fallback_tokens.append(t)
        if t_low not in _be._VENDOR_STOP_WORDS:
            tokens.append(t)
    chosen = tokens or fallback_tokens
    if not chosen:
        return ""
    return " ".join(chosen[:2])[:32]


def _fetch_macvendor_api(oui, timeout=3.0):
    """Выполняет однократный HTTPS-запрос к api.macvendors.com по IPv4, передавая только 24-битный OUI."""
    m = _be.norm_mac(oui)
    prefix = m[:8].upper() if m else re.sub(r"[^0-9A-Fa-f]", "", str(oui or "")).upper()[:6]
    if len(prefix) == 6:
        prefix = f"{prefix[0:2]}:{prefix[2:4]}:{prefix[4:6]}"
    if not prefix:
        return None
    conn = None
    try:
        conn = _be.IPv4HTTPSConnection("api.macvendors.com", 443, timeout=timeout)
        conn.request("GET", f"/{urllib.parse.quote(prefix)}", headers={"User-Agent": _be._PROBE_UA})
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
    m = _be.norm_mac(mac)
    if not m or _be.is_random_mac(m):
        return ""
    prefix = m[:8]
    local_v = _be.OUI_VENDORS.get(prefix)
    if local_v:
        return _be._clean_vendor_name(local_v) or local_v
    now = time.monotonic()
    with _be._vendor_cache_lock:
        entry = _be._vendor_cache.get(prefix)
        if entry is not None:
            if isinstance(entry, tuple) and len(entry) == 2:
                val, exp = entry
                if now < exp:
                    return val
                _be._vendor_cache.pop(prefix, None)
            else:
                return entry
    raw = _be._fetch_macvendor_api(prefix.upper(), timeout=3.0)
    if raw is None:
        return ""
    cleaned = _be._clean_vendor_name(raw) if raw else ""
    with _be._vendor_cache_lock:
        if len(_be._vendor_cache) >= _be._VENDOR_CACHE_MAX and prefix not in _be._vendor_cache:
            expired = [k for k, v in _be._vendor_cache.items() if isinstance(v, tuple) and len(v) == 2 and now >= v[1]]
            for k in expired:
                _be._vendor_cache.pop(k, None)
            if len(_be._vendor_cache) >= _be._VENDOR_CACHE_MAX:
                oldest_k = min(_be._vendor_cache, key=lambda k: _be._vendor_cache[k][1] if isinstance(_be._vendor_cache[k], tuple) and len(_be._vendor_cache[k]) == 2 else 0.0)
                _be._vendor_cache.pop(oldest_k, None)
        _be._vendor_cache[prefix] = (cleaned, now + _be._VENDOR_CACHE_TTL_SEC)
    return cleaned


def _is_ip_like_name(val):
    s = str(val or "").strip()
    if not s:
        return False
    return _be.is_ipv4(s) or bool(_be._IP_LIKE_NAME_RE.match(s))


def _is_meaningful_hostname(hn):
    s = str(hn or "").strip()
    if len(s) < 2:
        return False
    if s.lower() in ("*", "?", "-", "localhost", "localhost.localdomain", "unknown", "(none)", "none"):
        return False
    if "*" in s or _be._is_ip_like_name(s):
        return False
    return True


def auto_name_device(mac, ip, hostname, devices):
    """Подбирает имя для устройства с реальным MAC (без перезаписи ручных и не-IP имён)."""
    m = _be.norm_mac(mac)
    if not m or _be.is_random_mac(m):
        return ""
    rec = devices.get(m) if isinstance(devices, dict) else None
    if isinstance(rec, dict):
        if rec.get("manual") or rec.get("ignored"):
            return ""
        cur_name = str(rec.get("name") or "").strip()
        if cur_name and not _be._is_ip_like_name(cur_name):
            return ""

    hn = str(hostname or (rec.get("hostname") if isinstance(rec, dict) else "") or "").strip()
    if _be._is_meaningful_hostname(hn):
        cand = hn[:64]
    else:
        cand = _be.lookup_vendor_name(m)
    if not cand:
        return ""

    taken = set()
    if isinstance(devices, dict):
        for k, v in devices.items():
            if _be.norm_mac(k) == m or not isinstance(v, dict):
                continue
            other_name = str(v.get("name") or "").strip()
            if other_name:
                taken.add(other_name.lower())
    if cand.lower() in taken:
        ip_s = str(ip or (rec.get("ip") if isinstance(rec, dict) else "") or "").strip()
        if _be.is_ipv4(ip_s):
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
    if not os.path.exists(_be.AGH_LEASES):
        return leases
    gw = "" if include_gateway else _be._lan_gateway_ip()
    try:
        with open(_be.AGH_LEASES, encoding="utf-8") as f:
            raw_leases = json.load(f)
        entries = raw_leases if isinstance(raw_leases, list) else (
            raw_leases.get("leases") or raw_leases.get("dhcp_leases") or []
            if isinstance(raw_leases, dict) else []
        )
        now_utc = datetime.fromtimestamp(time.time(), timezone.utc)
        for item in entries:
            if not isinstance(item, dict):
                continue
            if _be._is_lease_expired(item, now_utc=now_utc):
                continue
            mac = _be.norm_mac(item.get("mac") or item.get("hwaddr") or "")
            ip = str(item.get("ip") or "").strip()
            hostname = _be._sanitize_ctrl(item.get("hostname") or item.get("name") or "", max_len=64)
            if not mac or (gw and ip == gw) or (ip and not _be.is_ipv4(ip)):
                continue
            leases[mac] = {"mac": mac, "ip": ip, "hostname": hostname, "static": bool(item.get("static"))}
    except Exception as e:
        sys.stderr.write(f"[leases] Ошибка чтения {_be.AGH_LEASES}: {e}\n")
    return leases


def read_ip_neigh(include_gateway=False, states=("REACHABLE", "DELAY", "STALE", "PROBE", "PERMANENT"), lan_if=None, gw_ip=None):
    """Читает ARP-таблицу LAN-интерфейса и возвращает записи с валидными IPv4 и MAC."""
    res = []
    if lan_if is None and not include_gateway and gw_ip is None:
        lan_if, gw = _be._lan_default_route()
    else:
        if lan_if is None:
            lan_if = _be._lan_if_name()
        gw = "" if include_gateway else (gw_ip if gw_ip is not None else _be._lan_gateway_ip(lan_if))
    neigh_out = _be._run_out(["ip", "neigh", "show", "dev", lan_if], timeout=5)
    for line in neigh_out.splitlines():
        parts = line.split()
        if not parts or "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        ip = parts[0]
        if (gw and ip == gw) or not _be.is_ipv4(ip) or "lladdr" not in parts:
            continue
        idx = parts.index("lladdr")
        if idx + 1 >= len(parts):
            continue
        mac = _be.norm_mac(parts[idx + 1])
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
        "name": _be._sanitize_ctrl(rec.get("name") or "", max_len=64),
        "ip": str(rec.get("ip") or "").strip(),
        "hostname": _be._sanitize_ctrl(rec.get("hostname") or "", max_len=64),
        "known": bool(rec.get("known", False)),
        "ignored": bool(rec.get("ignored", False)),
        "first_seen": _be._safe_int(rec.get("first_seen"), now_ts) or now_ts,
        "last_seen": _be._safe_int(rec.get("last_seen"), now_ts) or now_ts,
    }
    if rec.get("manual"):
        out["manual"] = True
    if rec.get("last_alert"):
        la = _be._safe_int(rec.get("last_alert"), 0)
        if la:
            out["last_alert"] = la
    return out


def _needs_devices_migration(raw_dict):
    for k, v in raw_dict.items():
        if not _be.norm_mac(k) or not isinstance(v, dict):
            return True
    return False


def _migrate_legacy_devices(raw_dict):
    """Мигрирует /etc/devices.json со старых ключей IPv4 на MAC через leases.json и ip neigh."""
    now_ts = int(time.time())
    leases = _be._read_agh_leases(include_gateway=True)
    neighs = _be.read_ip_neigh(include_gateway=True)
    ip_map = {}
    for n in neighs:
        hn = leases.get(n["mac"], {}).get("hostname", "")
        ip_map[n["ip"]] = {"mac": n["mac"], "ip": n["ip"], "hostname": hn}
    for mac, l in leases.items():
        if l["ip"]:
            ip_map.setdefault(l["ip"], {"mac": mac, "ip": l["ip"], "hostname": l["hostname"]})

    migrated = {}
    for k, v in raw_dict.items():
        mac = _be.norm_mac(k)
        if mac and isinstance(v, dict):
            migrated[mac] = _be._norm_device_record(v, now_ts=now_ts)
    for k, v in raw_dict.items():
        if _be.norm_mac(k):
            continue
        if _be.is_ipv4(k) and isinstance(v, str):
            info = ip_map.get(k.strip())
            if not info:
                continue
            mac = info["mac"]
            if mac in migrated:
                continue
            migrated[mac] = _be._norm_device_record({
                "name": v.strip()[:64],
                "ip": info["ip"],
                "hostname": info["hostname"],
                "known": True,
                "ignored": False,
                "first_seen": now_ts,
                "last_seen": now_ts,
            }, now_ts=now_ts)
    _be._atomic_write(_be.DEVICES_JSON, json.dumps(migrated, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
    return migrated


def _backup_corrupt_devices_file():
    corrupt_path = _be.DEVICES_JSON + ".corrupt"
    try:
        shutil.copy2(_be.DEVICES_JSON, corrupt_path)
    except OSError:
        try:
            os.replace(_be.DEVICES_JSON, corrupt_path)
        except OSError as e:
            sys.stderr.write(f"[devices] Не удалось сохранить копию битого файла {_be.DEVICES_JSON}: {e}\n")


def _load_devices_unlocked():
    if not os.path.exists(_be.DEVICES_JSON):
        return {}
    try:
        with open(_be.DEVICES_JSON, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[devices] Битый JSON в {_be.DEVICES_JSON}: {e} — сохраняю копию .corrupt\n")
        _be._backup_corrupt_devices_file()
        return {}
    except OSError as e:
        sys.stderr.write(f"[devices] Ошибка чтения {_be.DEVICES_JSON}: {e}\n")
        return {}
    if not isinstance(data, dict):
        sys.stderr.write(f"[devices] {_be.DEVICES_JSON} не является JSON-объектом — сохраняю копию .corrupt\n")
        _be._backup_corrupt_devices_file()
        return {}
    if _be._needs_devices_migration(data):
        return _be._migrate_legacy_devices(data)
    now_ts = int(time.time())
    return {_be.norm_mac(k): _be._norm_device_record(v, now_ts=now_ts) for k, v in data.items() if _be.norm_mac(k)}


def load_devices():
    """Загружает /etc/devices.json (при необходимости автоматически мигрирует формат по MAC)."""
    with _be._devices_file_lock():
        return _be._load_devices_unlocked()


def save_devices_updates(updates):
    """Атомарно обновляет словарь устройств /etc/devices.json под flock."""
    if not updates:
        return _be.load_devices()
    now_ts = int(time.time())
    with _be._devices_file_lock():
        dv = _be._load_devices_unlocked()
        changed = False
        for raw_mac, patch in updates.items():
            mac = _be.norm_mac(raw_mac)
            if not mac or not isinstance(patch, dict):
                continue
            cur = dict(dv.get(mac) or _be._norm_device_record({}, now_ts=now_ts))
            for field in ("name", "ip", "hostname", "known", "ignored", "manual", "first_seen", "last_seen", "last_alert"):
                if field in patch and patch[field] is not None:
                    cur[field] = patch[field]
            normed = _be._norm_device_record(cur, now_ts=now_ts)
            if dv.get(mac) != normed:
                dv[mac] = normed
                changed = True
        if changed:
            _be._atomic_write(_be.DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
        return dv


def save_device_record(mac, **fields):
    """Обновляет одну запись в /etc/devices.json и возвращает её."""
    m = _be.norm_mac(mac)
    if not m:
        return None
    dv = _be.save_devices_updates({m: fields})
    return dv.get(m)


def remove_bypass_mac(mac):
    """Удаляет MAC из bypass-macs.txt и цепочек BYPASS_MAC, если он там присутствует."""
    m = _be.norm_mac(mac)
    if not m:
        return False, False, "Некорректный MAC-адрес."
    with _be._bypass_file_lock():
        old_macs = _be._read_bypass_macs_unlocked()
        if m not in old_macs:
            return True, False, ""
        new_macs = set(old_macs)
        new_macs.discard(m)
        _be._write_bypass_macs_unlocked(new_macs)
        ok, err = _be._sync_bypass_mac_iptables(m, False)
        if not ok:
            _be._write_bypass_macs_unlocked(old_macs)
            _be._sync_bypass_mac_iptables(m, True)
            return False, True, err
    return True, True, ""


def delete_device_record(ip_or_mac):
    """Удаляет устройство из /etc/devices.json и при необходимости снимает с обхода VPN."""
    target = str(ip_or_mac or "").strip()
    mac = _be.resolve_device_mac(target)
    if not mac:
        return False, None, f"Устройство {target} не найдено в базе/ARP/DHCP."
    with _be._devices_file_lock():
        dv = _be._load_devices_unlocked()
        rec = dv.pop(mac, None)
        if rec is not None:
            _be._atomic_write(_be.DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
    ok_byp, was_bypass, err_byp = _be.remove_bypass_mac(mac)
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
    with _be._devices_file_lock():
        dv = _be._load_devices_unlocked()
        if not dv:
            return []
        gw = _be._lan_gateway_ip()
        protected = set(_be.get_bypass_macs())
        for mac in _be._read_agh_leases(include_gateway=True):
            protected.add(mac)
        for n in _be.read_ip_neigh(include_gateway=True):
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
            _be._atomic_write(_be.DEVICES_JSON, json.dumps(dv, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
    return removed


def resolve_device_mac(ip_or_mac):
    """Определяет MAC по переданному MAC или IPv4 через ip neigh, leases.json и devices.json."""
    target = str(ip_or_mac or "").strip()
    m = _be.norm_mac(target) or _be.mac_from_hex12(target)
    if m:
        return m
    if not _be.is_ipv4(target):
        return ""
    for n in _be.read_ip_neigh(include_gateway=True):
        if n["ip"] == target:
            return n["mac"]
    for mac, l in _be._read_agh_leases(include_gateway=True).items():
        if l["ip"] == target:
            return mac
    for mac, rec in _be.load_devices().items():
        if rec.get("ip") == target:
            return mac
    return ""


def get_device_display_name(devices, mac="", ip="", hostname="", default=""):
    """Возвращает имя устройства по MAC с fallback на IP и DHCP hostname."""
    m = _be.norm_mac(mac)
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


def get_lan_devices():
    """Собирает список LAN-устройств из AdGuard leases.json и ip neigh show dev eth0."""
    bypass_macs = _be.get_bypass_macs()
    saved_devices = _be.load_devices()
    devices = {}

    for mac, lease in _be._read_agh_leases(include_gateway=False).items():
        devices[mac] = {
            "mac": mac,
            "ip": lease["ip"],
            "hostname": lease["hostname"],
            "bypass": mac in bypass_macs,
            "online": False,
        }

    for n in _be.read_ip_neigh(include_gateway=False):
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
        dev["name"] = _be.get_device_display_name(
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


def _iter_nla(buf, start, end):
    pos = start
    while pos + 4 <= end:
        nla_len, nla_type = struct.unpack_from("=HH", buf, pos)
        if nla_len < 4 or pos + nla_len > end:
            break
        yield (nla_type & _be._NLA_TYPE_MASK), pos + 4, pos + nla_len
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
        if nl_type == _be._NLMSG_DONE:
            done = True
            break
        if nl_type == _be._NLMSG_ERROR:
            done = True
            break
        subsys = (nl_type >> 8) & 0xFF
        msg_type = nl_type & 0xFF
        if subsys == _be._NFNL_SUBSYS_CTNETLINK and msg_type in (_be._IPCTNL_MSG_CT_NEW, _be._IPCTNL_MSG_CT_GET):
            attr_start = pos + 16 + 4  # nlmsghdr (16) + nfgenmsg (4)
            attr_end = pos + nl_len
            if attr_start < attr_end and data[pos + 16] == socket.AF_INET:
                src_ip = ""
                proto = 0
                dport = 0
                for t_top, s_top, e_top in _be._iter_nla(data, attr_start, attr_end):
                    if t_top != _be._CTA_TUPLE_ORIG:
                        continue
                    for t_tup, s_tup, e_tup in _be._iter_nla(data, s_top, e_top):
                        if t_tup == _be._CTA_TUPLE_IP:
                            for t_ip, s_ip, e_ip in _be._iter_nla(data, s_tup, e_tup):
                                if t_ip == _be._CTA_IP_V4_SRC and (e_ip - s_ip) == 4:
                                    src_ip = socket.inet_ntop(socket.AF_INET, data[s_ip:e_ip])
                                    break
                        elif t_tup == _be._CTA_TUPLE_PROTO:
                            for t_pr, s_pr, e_pr in _be._iter_nla(data, s_tup, e_tup):
                                if t_pr == _be._CTA_PROTO_NUM and (e_pr - s_pr) >= 1:
                                    proto = data[s_pr]
                                elif t_pr == _be._CTA_PROTO_DST_PORT and (e_pr - s_pr) >= 2:
                                    dport = struct.unpack_from("!H", data, s_pr)[0]
                    break
                if src_ip:
                    flows.append((src_ip, proto, dport))
        pos += (nl_len + 3) & ~3
    return flows, done


def _dump_conntrack_flows(timeout=2.0):
    """Снимает срез IPv4 conntrack через pure-Python NETLINK_NETFILTER (лимит записей/байт, пересчёт deadline)."""
    af_netlink = getattr(socket, "AF_NETLINK", None)
    if af_netlink is None:
        return []
    sock = None
    flows = []
    total_bytes = 0
    try:
        sock = socket.socket(af_netlink, socket.SOCK_DGRAM, _be._NETLINK_NETFILTER)
        sock.settimeout(timeout)
        sock.bind((0, 0))
        req_type = (_be._NFNL_SUBSYS_CTNETLINK << 8) | _be._IPCTNL_MSG_CT_GET
        hdr = struct.pack("=IHHII", 20, req_type, _be._NLM_F_REQUEST | _be._NLM_F_DUMP, 1, 0)
        nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
        sock.send(hdr + nfgen)
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline and len(flows) < _be._CONNTRACK_MAX_FLOWS and total_bytes < _be._CONNTRACK_MAX_BYTES:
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
            chunk_flows, done = _be._parse_conntrack_netlink_msgs(data)
            if len(flows) + len(chunk_flows) > _be._CONNTRACK_MAX_FLOWS:
                flows.extend(chunk_flows[:_be._CONNTRACK_MAX_FLOWS - len(flows)])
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
    lan_if, gw_ip = _be._lan_default_route()
    exclude = {gw_ip} if gw_ip else set()
    net = _be.get_lan_network()
    out = _be._run_out(["ip", "-4", "-o", "addr", "show", "dev", lan_if], timeout=2)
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
    env_lan_ip = str(_be.load_install_env().get("LAN_IP") or "").strip()
    if env_lan_ip and _be.is_ipv4(env_lan_ip):
        exclude.add(env_lan_ip)
    return net, exclude


def _is_p2p_port(port):
    return (6881 <= port <= 6889) or (port in _be._P2P_PORTS)


def get_net_top(limit=10):
    """Возвращает топ-N самых активных LAN-устройств по conntrack-потокам через pure-Python netlink."""
    flows = _be._dump_conntrack_flows()
    if not flows:
        return []
    lan_net, exclude_ips = _be._lan_subnet_and_self_ips()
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
        if dport > 0 and dport not in _be._NONSTD_EXEMPT_PORTS:
            rec["nonstd"] += 1
        if _be._is_p2p_port(dport):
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

    saved = _be.load_devices()
    leases = _be._read_agh_leases(include_gateway=False)
    neighs = _be.read_ip_neigh(include_gateway=False)
    bypass_macs = _be.get_bypass_macs()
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
        name = _be.get_device_display_name(saved, mac=mac, ip=src_ip, hostname=hostname, default=src_ip)
        out.append({
            **rec,
            "mac": mac,
            "name": name,
            "bypass": bool(mac and mac in bypass_macs),
        })
    out.sort(key=lambda r: (-r["total"], -r["p2p"], -r["nonstd"], r["ip"]))
    lim = max(1, min(50, int(limit or 10)))
    return out[:lim]
