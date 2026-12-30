"""WireGuard probing, validation, swap, profiles, ISP check, LAN info, and service status."""

import ipaddress
import os
import re
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time

import bot_ext as _be

def _get_wg_probe_ssl_ctx():
    with _be._wg_probe_ssl_lock:
        if _be._wg_probe_ssl_ctx is None:
            _be._wg_probe_ssl_ctx = ssl.create_default_context()
        return _be._wg_probe_ssl_ctx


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
            sock.setsockopt(socket.SOL_SOCKET, _be._SO_BINDTODEVICE, str(iface).encode("ascii") + b"\x00")
        except OSError:
            return False
        sock.connect((str(host), int(port)))
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            return False
        sock.settimeout(rem)
        if use_tls:
            conn = _be._get_wg_probe_ssl_ctx().wrap_socket(sock, server_hostname=str(host))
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
        return bool(_be._WG_PROBE_HTTP_OK_RE.match(line))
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
    for host, port, use_tls in _be._WG_PROBE_TARGETS:
        rem = deadline - time.monotonic()
        if rem <= 0.1:
            break
        per_lim = 2.5 if use_tls else 1.5
        if _be._wg_http_head_ok(host, port=port, timeout=min(per_lim, rem), iface="wg0", use_tls=use_tls):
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
    dom = _be.parse_domain(host)
    if not dom:
        return ""
    gw = _be._lan_gateway_ip()
    servers = []
    for srv in (gw, "77.88.8.8"):
        if srv and _be.is_ipv4(srv) and srv not in servers:
            servers.append(srv)
    for srv in servers:
        try:
            res = sp.run(
                ["dig", "+short", "+time=2", "+tries=1", "A", dom, f"@{srv}"],
                capture_output=True, text=True, timeout=4,
            )
            for line in res.stdout.splitlines():
                ip = line.strip()
                if _be.is_ipv4(ip) and ip != "0.0.0.0":
                    return ip
        except Exception:
            pass
    return ""


def _resolve_wg_endpoint_target(ep):
    """Возвращает готовый endpoint для wg set (IP:port), резолвя домен мимо wg0."""
    raw = (ep or "").strip()
    host, port = _be._split_wg_endpoint(raw)
    if not host or not port.isdigit():
        return ""
    if _be.is_ipv4(host):
        return f"{host}:{port}"
    if ":" in host:
        return f"[{host}]:{port}"
    ip = _be._resolve_wg_endpoint_direct(host)
    return f"{ip}:{port}" if ip else ""


def wg_handshake_age_sec(iface="wg0"):
    """Возвращает возраст последнего handshake WireGuard в секундах (или None)."""
    if not isinstance(iface, str) or not _be._IFACE_NAME_RE.fullmatch(iface) or iface.startswith("-"):
        return None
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
            if _be._WG_KEY_RE.fullmatch(val):
                pk = val
        elif kl == "endpoint" and not ep and val:
            ep = val
        if pk and ep:
            break
    return pk, ep


def _read_wg_peer_pub_and_ep_from_conf():
    try:
        with open(_be.WG_CONF, encoding="utf-8") as f:
            return _be._parse_wg_peer_pub_and_endpoint(f.read())
    except Exception:
        return "", ""


def _resolve_wg_peer_target_from_conf():
    pk, ep = _read_wg_peer_pub_and_ep_from_conf()
    if pk and ep:
        target = _be._resolve_wg_endpoint_target(ep)
        if target:
            return pk, target
    return "", ""


def _wg_refresh_endpoint_unlocked(pk=None, target=None):
    try:
        if not pk or not target:
            pk, target = _be._resolve_wg_peer_target_from_conf()
        if pk and target and not pk.startswith("-"):
            sp.run(["wg", "set", "wg0", "peer", pk, "endpoint", target], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
            return True
    except Exception:
        pass
    return False


def _wg_ok_unlocked():
    if _be._wg_probe():
        return True
    _be._wg_refresh_endpoint_unlocked()
    return _be._wg_probe()


def wg_ok():
    """Проверяет связность через wg0 и при необходимости обновляет endpoint (DNS вне _wg_file_lock, без TOCTOU)."""
    if _be._wg_probe():
        return True
    pk, ep = _read_wg_peer_pub_and_ep_from_conf()
    if pk and ep:
        target = _be._resolve_wg_endpoint_target(ep)
        if target:
            with _be._wg_file_lock():
                cur_pk, cur_ep = _read_wg_peer_pub_and_ep_from_conf()
                if cur_pk == pk and cur_ep == ep:
                    _be._wg_refresh_endpoint_unlocked(pk=pk, target=target)
    return _be._wg_probe()


def _apply_ip_route(ip, mode, keep_ai=False):
    if not _be._is_routable_public_ipv4(ip):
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
    gw = _be._lan_gateway_ip()
    try:
        return sp.run(
            ["ping", "-c1", "-W2", gw],
            stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=4
        ).returncode == 0
    except Exception:
        return False


def get_services_status():
    """Проверяет активность 6 системных служб одним вызовом systemctl is-active."""
    total = len(_be.SERVICES_LIST)
    status_map = {}
    try:
        res = sp.run(
            ["systemctl", "is-active", *_be.SERVICES_LIST],
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            text=True,
            timeout=5,
        )
        lines = [ln.strip() for ln in (res.stdout or "").splitlines()]
        for idx, svc in enumerate(_be.SERVICES_LIST):
            status_map[svc] = lines[idx] if idx < len(lines) else "unknown"
    except Exception:
        for svc in _be.SERVICES_LIST:
            status_map[svc] = "unknown"
    down = [svc for svc in _be.SERVICES_LIST if status_map.get(svc) != "active"]
    active = total - len(down)
    return active, total, down, status_map


def _lan_default_route():
    """Возвращает (lan_if, gw_ip): сперва /etc/vpnpi/install.env, затем ip route, fallback eth0/192.168.0.1."""
    env = _be.load_install_env()
    env_if = str(env.get("LAN_IF") or "").strip()
    if not _be._IFACE_NAME_RE.match(env_if):
        env_if = ""
    env_gw = str(env.get("GW_IP") or "").strip()
    if not _be.is_ipv4(env_gw):
        env_gw = ""
    if env_if and env_gw:
        return env_if, env_gw

    route_cmd = ["ip", "-4", "route", "show", "default"]
    if env_if:
        route_cmd.extend(["dev", env_if])
    out = _be._run_out(route_cmd, timeout=3)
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
            if idx + 1 < len(parts) and _be.is_ipv4(parts[idx + 1]):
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
    env = _be.load_install_env()
    env_cidr = str(env.get("LAN_CIDR") or "").strip()
    if env_cidr:
        try:
            return ipaddress.IPv4Network(env_cidr, strict=False)
        except ValueError:
            pass
    lan_if, gw_ip = _be._lan_default_route()
    out = _be._run_out(["ip", "-4", "-o", "addr", "show", "dev", lan_if], timeout=2)
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            idx = parts.index("inet")
            if idx + 1 < len(parts):
                try:
                    return ipaddress.IPv4Interface(parts[idx + 1]).network
                except ValueError:
                    pass
    if gw_ip and _be.is_ipv4(gw_ip):
        try:
            return ipaddress.IPv4Network(f"{gw_ip}/24", strict=False)
        except ValueError:
            pass
    return ipaddress.IPv4Network("192.168.0.0/24", strict=False)


def _lan_if_name():
    """Возвращает имя LAN-интерфейса маршрута по умолчанию."""
    return _be._lan_default_route()[0]


def _lan_gateway_ip(lan_if=None):
    """Возвращает IPv4-шлюз по умолчанию для LAN-интерфейса (по умолчанию 192.168.0.1)."""
    env_gw = str(_be.load_install_env().get("GW_IP") or "").strip()
    if env_gw and _be.is_ipv4(env_gw):
        return env_gw
    def_if, def_gw = _be._lan_default_route()
    if not lan_if or lan_if == def_if:
        return def_gw
    out = _be._run_out(["ip", "-4", "route", "show", "default", "dev", lan_if], timeout=3)
    for line in out.splitlines():
        parts = line.split()
        if "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts) and _be.is_ipv4(parts[idx + 1]):
                return parts[idx + 1]
    return "192.168.0.1"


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
    return _be.N.join(o) + _be.N


def _validate_wg(text):
    if not isinstance(text, str):
        return ["[Interface]", "PrivateKey", "Address", "[Peer]", "PublicKey", "Endpoint", "AllowedIPs"]
    if len(text.encode("utf-8", errors="ignore")) > _be._WG_MAX_BYTES:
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
    if not isinstance(raw, str) or len(raw.encode("utf-8", errors="ignore")) > _be._WG_MAX_BYTES:
        out = "❌ Слишком большой .conf WireGuard (максимум 64 КБ)."
        (edit(mid, out) if (edit and mid) else m(out))
        return
    strict_err = _be._validate_wg_profile_strict(raw)
    if strict_err:
        out = f"❌ {strict_err}"
        (edit(mid, out) if (edit and mid) else m(out))
        return
    cleaned = _be.clean_wg(raw)
    missing = _be._validate_wg(cleaned)
    if missing:
        out = f"❌ Некорректный .conf WireGuard (нет {', '.join(missing)})."
        (edit(mid, out) if (edit and mid) else m(out))
        return
    p = _be.WG_CONF
    b = p + ".bak"
    with _be._wg_file_lock():
        old_cfg = ""
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                old_cfg = f.read()
            _be._atomic_write(b, old_cfg, mode=0o600, root_own=True)

        def _restart():
            try:
                res = sp.run(["systemctl", "restart", "wg-quick@wg0"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30)
                ok_r = (res.returncode == 0)
            except Exception:
                ok_r = False
            time.sleep(3)
            return ok_r

        def _rerun_routes():
            env_rb = _be._sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            try:
                sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=45, env=env_rb)
            except Exception:
                pass

        _be._atomic_write(p, cleaned, mode=0o600, root_own=True)
        ok_restart = _restart()
        if ok_restart and _be._wg_ok_unlocked():
            try:
                sp.run(
                    ["/etc/wireguard/vpn-route.sh", "--flush-only"],
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20,
                    env=_be._sanitized_subprocess_env(),
                )
            except (sp.TimeoutExpired, OSError):
                pass
            if os.path.exists(_be.WG_PROFILE_NAME_FILE):
                try:
                    os.unlink(_be.WG_PROFILE_NAME_FILE)
                    _be._fsync_dir(os.path.dirname(_be.WG_PROFILE_NAME_FILE) or ".")
                except OSError:
                    pass
            out = chr(0x2705) + " Новый VPN запущен!" + _be.N + _be.N + g()
        else:
            if old_cfg:
                _be._atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart()
                _rerun_routes()
            else:
                try:
                    os.unlink(p)
                    _be._fsync_dir(os.path.dirname(p) or ".")
                except OSError:
                    pass
                _rerun_routes()
            out = chr(0x26a0) + " Сбой нового VPN — авто-откат!" + _be.N + _be.N + g()
    (edit(mid, out) if (edit and mid) else m(out))


def isp_direct_ok(timeout=3.0):
    """Проверяет прямой доступ в РФ мимо wg0 (TCP/443 до российских IP из ru_ips, достаточно 1 ответа)."""
    budget = max(0.3, float(timeout))
    deadline = time.monotonic() + budget
    lan_if = ""
    if sys.platform.startswith("linux") and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            lan_if = _be._lan_if_name()
        except Exception:
            lan_if = ""
    for host, port in _be._ISP_CHECK_TARGETS:
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            break
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(min(1.5, rem))
            if lan_if and hasattr(socket, "SO_BINDTODEVICE") and sys.platform.startswith("linux"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, _be._SO_BINDTODEVICE, lan_if.encode("ascii") + b"\x00")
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
    if not _be._WG_PROFILE_NAME_RE.fullmatch(name):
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
            ep_host, _ep_port = _be._split_wg_endpoint(val)
            if ":" in ep_host or val.startswith("["):
                return "IPv6 запрещён в Endpoint профиля WG."
    missing = _be._validate_wg(raw)
    if missing:
        return f"Некорректный профиль WireGuard (нет {', '.join(missing)})."
    return ""


def wg_list_profiles():
    """Возвращает словарь {'active': str, 'profiles': list[str]} с именами профилей WireGuard."""
    active = ""
    if os.path.isfile(_be.WG_PROFILE_NAME_FILE) and not os.path.islink(_be.WG_PROFILE_NAME_FILE):
        try:
            with open(_be.WG_PROFILE_NAME_FILE, encoding="utf-8") as f:
                cand = f.read().strip()
            if _be._is_valid_wg_profile_name(cand):
                active = cand
        except OSError:
            active = ""
    names = []
    if os.path.isdir(_be.WG_PROFILES_DIR) and not os.path.islink(_be.WG_PROFILES_DIR):
        try:
            for fn in os.listdir(_be.WG_PROFILES_DIR):
                if not fn.endswith(".conf"):
                    continue
                stem = fn[:-5]
                if not _be._is_valid_wg_profile_name(stem):
                    continue
                fp = os.path.join(_be.WG_PROFILES_DIR, fn)
                if os.path.islink(fp) or not os.path.isfile(fp):
                    continue
                names.append(stem)
        except OSError:
            pass
    names.sort()
    return {"active": active, "profiles": names}


def wg_save_profile(name, raw):
    """Валидирует и атомарно сохраняет профиль WireGuard в WG_PROFILES_DIR без перезаписи wg0.conf."""
    if not _be._is_valid_wg_profile_name(name):
        return False, "Некорректное имя профиля (допустимы латиница, цифры, ._- до 40 символов, без .. и ведущей точки)."
    err_val = _be._validate_wg_profile_strict(raw)
    if err_val:
        return False, err_val
    normalized = _be.clean_wg(raw)
    missing_after = _be._validate_wg(normalized)
    if missing_after:
        return False, f"Ошибка нормализации профиля (нет {', '.join(missing_after)})."
    with _be._wg_file_lock():
        if os.path.islink(_be.WG_PROFILES_DIR):
            return False, "Каталог профилей не может быть символической ссылкой."
        try:
            os.makedirs(_be.WG_PROFILES_DIR, mode=0o700, exist_ok=True)
            if hasattr(os, "chmod"):
                os.chmod(_be.WG_PROFILES_DIR, 0o700)
            if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.chown(_be.WG_PROFILES_DIR, 0, 0)
        except OSError as e:
            return False, f"Не удалось подготовить каталог профилей: {e}"
        profiles_real = os.path.realpath(_be.WG_PROFILES_DIR)
        profile_path = os.path.join(_be.WG_PROFILES_DIR, f"{name}.conf")
        if os.path.islink(profile_path):
            return False, "Профиль не может быть символической ссылкой."
        if os.path.dirname(os.path.realpath(profile_path)) != profiles_real:
            return False, "Недопустимый путь к профилю."
        existed = os.path.isfile(profile_path)
        try:
            _be._atomic_write(profile_path, normalized, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка сохранения профиля {name}: {e}"
    verb = "обновлён" if existed else "сохранён"
    return True, f"Профиль WireGuard «{name}» {verb}."


def wg_switch_profile(name):
    """Переключает активный профиль WG с валидацией, нормализацией копии и автооткатом при сбое."""
    if not _be._is_valid_wg_profile_name(name):
        return False, "Некорректное имя профиля WireGuard."
    with _be._wg_file_lock():
        if os.path.islink(_be.WG_PROFILES_DIR):
            return False, "Каталог профилей не может быть символической ссылкой."
        profiles_real = os.path.realpath(_be.WG_PROFILES_DIR)
        profile_path = os.path.join(_be.WG_PROFILES_DIR, f"{name}.conf")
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
                raw = f.read(_be._WG_MAX_BYTES + 1)
        except OSError as e:
            return False, f"Ошибка чтения профиля {name}: {_be._redact_sub_secrets(e)}"
        if len(raw.encode("utf-8", errors="ignore")) > _be._WG_MAX_BYTES:
            return False, "Профиль слишком большой (максимум 64 КБ)."
        err_val = _be._validate_wg_profile_strict(raw)
        if err_val:
            return False, err_val
        normalized = _be.clean_wg(raw)
        missing_after = _be._validate_wg(normalized)
        if missing_after:
            return False, f"Ошибка нормализации профиля (нет {', '.join(missing_after)})."

        wg_dir = os.path.dirname(_be.WG_CONF) or "."
        bak_path = None
        has_old = os.path.isfile(_be.WG_CONF)
        old_bytes = None
        applied = False

        def _rollback(reason):
            if bak_path and os.path.isfile(bak_path):
                try:
                    with open(bak_path, "r", encoding="utf-8") as rf:
                        _be._atomic_write(_be.WG_CONF, rf.read(), mode=0o600, root_own=True)
                except Exception as rb_err:
                    sys.stderr.write(f"[wg_switch_profile] Ошибка восстановления wg0.conf: {rb_err}\n")
            elif old_bytes is not None:
                try:
                    _be._atomic_write(_be.WG_CONF, old_bytes, mode=0o600, root_own=True)
                except Exception as rb_err:
                    sys.stderr.write(f"[wg_switch_profile] Ошибка восстановления wg0.conf: {rb_err}\n")
            else:
                try:
                    os.unlink(_be.WG_CONF)
                except OSError:
                    pass
            try:
                sp.run(["systemctl", "restart", "wg-quick@wg0"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30)
            except Exception:
                pass
            env_rb = _be._sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            try:
                sp.run(["/etc/wireguard/vpn-route.sh"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=45, env=env_rb)
            except Exception:
                pass
            return False, _be._redact_sub_secrets(reason)

        try:
            if has_old:
                with open(_be.WG_CONF, "r", encoding="utf-8") as f:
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

            _be._atomic_write(_be.WG_CONF, normalized, mode=0o600, root_own=True)
            applied = True

            try:
                res = sp.run(
                    ["systemctl", "restart", "wg-quick@wg0"],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=30,
                )
                if res.returncode != 0:
                    err = _be._redact_sub_secrets((res.stderr or "").strip()[:200]) or f"код {res.returncode}"
                    return _rollback(f"Не удалось перезапустить wg-quick@wg0 ({err}) — выполнен откат.")
            except (sp.TimeoutExpired, OSError) as e:
                return _rollback(f"Ошибка перезапуска wg-quick@wg0 ({_be._redact_sub_secrets(e)}) — выполнен откат.")

            # PostUp в wg-quick@wg0 уже накатил маршруты; сбрасываем только транзитный conntrack
            # через vpn-route.sh --flush-only (без голого conntrack -F, чтобы не порвать SSH/Tailscale/HTTPS).
            try:
                fl_res = sp.run(
                    ["/etc/wireguard/vpn-route.sh", "--flush-only"],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=20,
                    env=_be._sanitized_subprocess_env(),
                )
                if fl_res.returncode != 0:
                    err = _be._redact_sub_secrets((fl_res.stderr or "").strip()[:200]) or f"код {fl_res.returncode}"
                    return _rollback(f"Ошибка vpn-route.sh --flush-only ({err}) — выполнен откат.")
            except (sp.TimeoutExpired, OSError) as e:
                return _rollback(f"Ошибка запуска vpn-route.sh --flush-only ({_be._redact_sub_secrets(e)}) — выполнен откат.")

            if not _be._wg_ok_unlocked():
                return _rollback(f"Новый профиль {name} не поднял туннель wg0 — выполнен откат.")

            try:
                _be._atomic_write(_be.WG_PROFILE_NAME_FILE, name + _be.N, mode=0o600, root_own=True)
            except Exception as e:
                return _rollback(f"Ошибка сохранения активного профиля ({_be._redact_sub_secrets(e)}) — выполнен откат.")
            return True, f"Профиль WireGuard переключён на {name}."
        except Exception as e:
            if applied:
                return _rollback(f"Ошибка переключения профиля WireGuard ({_be._redact_sub_secrets(e)}) — выполнен откат.")
            return False, f"Ошибка переключения профиля WireGuard: {_be._redact_sub_secrets(e)}"
        finally:
            if bak_path and os.path.exists(bak_path):
                try:
                    os.unlink(bak_path)
                except OSError:
                    pass
