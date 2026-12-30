"""Route/smoke/system diagnostics, WireGuard/Xray rollback, and service restart."""

import concurrent.futures
import html
import json
import os
import re
import shutil
import socket
import subprocess as sp
import struct
import sys
import time

import bot_ext as _be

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
    out = _be._run_out(["ip", "-4", "route", "get", "77.88.8.8"], timeout=max(0.15, timeout))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    ok = (bool(re.search(rf"\bdev\s+{re.escape(lan_if)}(?:\s|$)", out)) and "dev wg0" not in out and "blackhole" not in out)
    detail = f"via {lan_if}" if ok else (out.splitlines()[0][:64] if out else "нет маршрута")
    return {"id": "route_ru", "name": "Маршрут РФ", "label": "Маршрут РФ", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}


def _check_route_world(timeout=2.5, nat_out=None):
    t0 = time.monotonic()
    if _be.xray_all_get_mode():
        if nat_out is None:
            nat_out = _be._run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=max(0.12, float(timeout)))
        ms = max(0, round((time.monotonic() - t0) * 1000))
        ok = any(
            "REDIRECT" in ln and "--to-ports 12345" in ln
            and ("! --match-set ru_zone" in ln or "! --match-set ru_ips" in ln)
            for ln in nat_out.splitlines()
        )
        detail = "Всё через Xray REDIRECT :12345" if ok else "нет REDIRECT :12345"
        return {"id": "route_world", "name": "Маршрут мир", "label": "Маршрут мир", "ok": ok, "ms": ms, "code": "OK" if ok else "FAIL", "detail": detail}
    rg = _be._run_out(["ip", "-4", "route", "get", "1.1.1.1", "mark", "0x64"], timeout=max(0.15, timeout))
    t100 = _be._run_out(["ip", "-4", "route", "show", "table", "100"], timeout=max(0.15, timeout))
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
    ipset_out = _be._run_out(["ipset", "-t", "list", "ai_ips"], timeout=max(0.15, timeout))
    if nat_out is None:
        nat_out = _be._run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=max(0.12, float(timeout)))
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
    ip6_out = _be._run_out(["ip6tables", "-w", "2", "-S", "VPN_FORWARD6"], timeout=max(0.12, float(timeout)))
    ms = max(0, round((time.monotonic() - t0) * 1000))
    fwd_off = (fwd_val == "0")
    ip6_lines = ip6_out.splitlines()
    has_rej = any(
        re.search(rf"-i\s+{re.escape(lan_if)}(?:\s|$)", ln) and "REJECT" in ln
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
    lan_if = _be._lan_if_name()
    per = max(0.12, float(timeout))
    ipt_timeout = per
    nat_out = _be._run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=ipt_timeout)
    tasks = (
        lambda: _be._check_route_ru(lan_if, timeout=per),
        lambda: _be._check_route_world(timeout=per, nat_out=nat_out),
        lambda: _be._check_route_ai(timeout=per, nat_out=nat_out),
        lambda: _be._check_route_ipv6(lan_if, timeout=per),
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
    lan_if = _be._lan_if_name()
    xall_active = bool(_be.xray_all_get_mode())
    nat_holder = {}

    def _get_nat():
        if "v" not in nat_holder:
            nat_holder["v"] = _be._run_out(["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"], timeout=3.0)
        return nat_holder["v"]

    tasks = [
        ("dns", "DNS :53", lambda: _be._dns_udp_probe("127.0.0.1", 53, "one.one.one.one", timeout=2.0)),
        ("wg0", "wg0", lambda: _be._curl_smoke_probe("https://dns.google", interface="wg0", timeout=3)),
        ("best", "best :10808", lambda: _be._curl_smoke_probe("https://www.gstatic.com/generate_204", proxy_url=_be.AI_SOCKS, timeout=4)),
        ("fast", "fast :10810", lambda: _be._curl_smoke_probe("https://www.gstatic.com/generate_204", proxy_url=_be.AI_FAST_SOCKS, timeout=4)),
        ("tg", "TG :10809", lambda: _be._curl_smoke_probe("https://api.telegram.org", proxy_url=f"http://{_be.TG_PROXY_HOST}:{_be.TG_HTTP_PORT}", timeout=4)),
    ]
    results = [None] * len(tasks)
    route_results = [None] * 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="smoke") as ex:
        futs = {ex.submit(fn): ("c", idx, cid, name) for idx, (cid, name, fn) in enumerate(tasks)}
        # Читаем nat один раз в одном потоке для route_world и route_ai (без вложенного пула)
        def _run_route_batch():
            nat_out = _get_nat()
            return [
                _be._check_route_ru(lan_if, timeout=2.5),
                _be._check_route_world(timeout=2.5, nat_out=nat_out),
                _be._check_route_ai(timeout=2.5, nat_out=nat_out),
                _be._check_route_ipv6(lan_if, timeout=2.5),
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
        "wg": _be._bak_meta(_be.WG_CONF + ".bak"),
        "xray": _be._bak_meta(_be.XRAY_CFG + ".bak"),
    }


def rollback_wg():
    """Откатывает wg0.conf из wg0.conf.bak с валидацией, перезапуском и автооткатом при сбое."""
    p = _be.WG_CONF
    b = p + ".bak"
    with _be._wg_file_lock():
        if not os.path.exists(b):
            return False, "Резервная копия wg0.conf.bak не найдена."
        try:
            with open(b, encoding="utf-8") as f:
                bak_cfg = f.read()
        except Exception as e:
            return False, f"Ошибка чтения wg0.conf.bak: {e}"
        cleaned = _be.clean_wg(bak_cfg)
        missing = _be._validate_wg(cleaned)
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

        def _rerun_routes(flush_only=False):
            args = ["/etc/wireguard/vpn-route.sh"] + (["--flush-only"] if flush_only else [])
            env_rb = _be._sanitized_subprocess_env({} if flush_only else {"SKIP_RU_DOWNLOAD": "1"})
            try:
                sp.run(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=(20 if flush_only else 45), env=env_rb)
            except (sp.TimeoutExpired, OSError):
                pass

        try:
            _be._atomic_write(p, cleaned, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка записи wg0.conf: {e}"
        if not _restart():
            if old_cfg:
                try:
                    _be._atomic_write(p, old_cfg, mode=0o600, root_own=True)
                    _restart()
                except Exception as e:
                    sys.stderr.write(f"[rollback_wg] Ошибка возврата прежнего wg0.conf: {e}\n")
            else:
                try:
                    os.unlink(p)
                    _be._fsync_dir(os.path.dirname(p) or ".")
                except OSError:
                    pass
                _rerun_routes(flush_only=False)
            return False, "Не удалось перезапустить wg-quick@wg0 с wg0.conf.bak — возвращён прежний конфиг."
        time.sleep(3)
        if _be._wg_ok_unlocked():
            _rerun_routes(flush_only=True)
            if old_cfg:
                try:
                    _be._atomic_write(b, old_cfg, mode=0o600, root_own=True)
                except Exception as e:
                    sys.stderr.write(f"[rollback_wg] Не удалось обновить wg0.conf.bak: {e}\n")
            if os.path.exists(_be.WG_PROFILE_NAME_FILE):
                try:
                    os.unlink(_be.WG_PROFILE_NAME_FILE)
                    _be._fsync_dir(os.path.dirname(_be.WG_PROFILE_NAME_FILE) or ".")
                except OSError:
                    pass
            return True, "WireGuard откатан из wg0.conf.bak и активен."
        if old_cfg:
            try:
                _be._atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart()
                time.sleep(3)
            except Exception as e:
                sys.stderr.write(f"[rollback_wg] Ошибка возврата прежнего wg0.conf: {e}\n")
        else:
            try:
                os.unlink(p)
                _be._fsync_dir(os.path.dirname(p) or ".")
            except OSError:
                pass
            _rerun_routes(flush_only=False)
        return False, "Резервный wg0.conf.bak не поднял туннель — возвращён прежний конфиг."


def rollback_xray():
    """Откатывает /etc/xray/config.json из config.json.bak с валидацией, перезапуском и автооткатом при сбое."""
    p = _be.XRAY_CFG
    b = p + ".bak"
    with _be.ai_node_file_lock():
        if not os.path.exists(b):
            return False, "Резервная копия config.json.bak не найдена."
        try:
            with open(b, encoding="utf-8") as f:
                bak_cfg = f.read()
        except Exception as e:
            return False, f"Ошибка чтения config.json.bak: {_be._redact_sub_secrets(e)}"
        try:
            parsed = json.loads(bak_cfg)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("outbounds"), list) or not parsed.get("outbounds"):
                return False, "config.json.bak не содержит валидной конфигурации Xray."
        except Exception:
            return False, "config.json.bak содержит некорректный JSON."
        if _be.migrate_xray_vnext_to_flat(parsed):
            bak_cfg = json.dumps(parsed, indent=2, ensure_ascii=False) + _be.N
        ok_val, err_val = _be._validate_xray_cfg_text(bak_cfg)
        if not ok_val:
            return False, f"config.json.bak не прошёл проверку xray -test: {_be._redact_sub_secrets(err_val)}"
        old_cfg = ""
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    old_cfg = f.read()
            except Exception as e:
                return False, f"Ошибка чтения текущего config.json: {_be._redact_sub_secrets(e)}"

        def _restart_and_check():
            try:
                res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=25)
                if res.returncode != 0:
                    return False
            except Exception:
                return False
            for _ in range(4):
                if _be.ai_service_active():
                    return True
                time.sleep(0.5)
            return False

        try:
            _be._atomic_write(p, bak_cfg, mode=0o600, root_own=True)
        except Exception as e:
            return False, f"Ошибка записи config.json: {_be._redact_sub_secrets(e)}"
        if _restart_and_check():
            if old_cfg:
                try:
                    _be._atomic_write(b, old_cfg, mode=0o600, root_own=True)
                except Exception as e:
                    sys.stderr.write(f"[rollback_xray] Не удалось обновить config.json.bak: {_be._redact_sub_secrets(e)}\n")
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
                    return _be._outbound_cmp_key(rb_ob) != _be._outbound_cmp_key(old_ob)

                for tag, meta_path in (("best", _be.AI_BEST_META_FILE), (_be.FAST_NODE_TAG, _be.AI_FAST_META_FILE)):
                    if (tag not in rb_by_tag or _ob_changed(tag)) and os.path.exists(meta_path):
                        os.unlink(meta_path)
                        _be._fsync_dir(os.path.dirname(meta_path) or ".")
                if ((not any(t in rb_by_tag for t in _be.TG_NODE_TAGS)) or any(_ob_changed(t) for t in _be.TG_NODE_TAGS)) and os.path.exists(_be.AI_TG_META_FILE):
                    os.unlink(_be.AI_TG_META_FILE)
                    _be._fsync_dir(os.path.dirname(_be.AI_TG_META_FILE) or ".")
            except OSError as meta_e:
                sys.stderr.write(f"[rollback_xray] Ошибка очистки устаревших meta: {meta_e}\n")
            return True, "Xray откатан из config.json.bak и активен."
        if old_cfg:
            try:
                _be._atomic_write(p, old_cfg, mode=0o600, root_own=True)
                _restart_and_check()
            except Exception as e:
                sys.stderr.write(f"[rollback_xray] Ошибка возврата прежнего config.json: {_be._redact_sub_secrets(e)}\n")
        else:
            try:
                os.unlink(p)
            except OSError:
                pass
        return False, "Резервный config.json.bak не запустил xray-ai — возвращён прежний конфиг."


def restart_service(svc_name):
    """Точечно перезапускает разрешённую службу (xray-ai или pi-dash) и проверяет is-active."""
    name = str(svc_name or "").strip()
    if name not in _be.ALLOWED_RESTART_SERVICES:
        return False, f"Служба {name or '-'} недоступна для точечного рестарта."

    def _do():
        try:
            res = sp.run(["systemctl", "restart", name], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=25)
            if res.returncode != 0:
                err = (res.stderr or "").strip() or f"код {res.returncode}"
                return False, f"Ошибка рестарта {name}: {_be._redact_sub_secrets(err)}"
        except Exception as e:
            return False, f"Ошибка рестарта {name}: {_be._redact_sub_secrets(e)}"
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
        with _be.ai_node_file_lock():
            return _do()
    return _do()


def diag(msg, edit=None, mid=None, include_probe=False):
    """Проверяет роутер, провайдер, VPN, ИИ-прокси, базу РФ, NAT и питание в едином HTML-формате."""
    if mid and edit:
        edit(mid, chr(0x23f3) + " Проверяю связь...")
    else:
        mid = msg(chr(0x23f3) + " Проверяю связь...")
    xall_active = bool(_be.xray_all_get_mode())
    r1 = "🟢 ОК" if _be.gateway_ok() else "🔴 СБОЙ"
    if _be.wg_ok():
        r2 = "🟢 ОК"
    elif xall_active:
        r2 = "🟡 выключен (идёт Xray)"
    else:
        r2 = "🔴 СБОЙ"
    isp_ok = _be.isp_direct_ok()
    isp_s = "🟢 ОК" if isp_ok else "🔴 СБОЙ"
    mode = _be.ai_get_mode()
    if mode == "best" and _be.ai_best_exists():
        best_lbl = _be.ai_best_label()
        mode_lbl = best_lbl[:24] if best_lbl else _be.AI_MODES.get(mode, mode)
    else:
        mode_lbl = _be.AI_MODES.get(mode, mode)
    ai_active = _be.ai_service_active()
    xray_ok = "🟢 ОК" if ai_active else "🔴 СБОЙ"
    ai_head = ""
    if ai_active:
        ai_out = _be._run_out(["curl", "-4", "-sI", "-m", "8", "--proxy", _be.AI_SOCKS, "https://gemini.google.com/app"], timeout=10)
        ai_head = ai_out.splitlines()[0].strip() if ai_out else ""
    ai_line = f"Xray ИИ ({html.escape(str(mode_lbl), quote=True)}): {xray_ok} | Gemini: <code>{html.escape(ai_head or 'СБОЙ', quote=True)}</code>"
    ru_h = _be.ru_zone_health()
    ru_age = html.escape(_be.format_ru_zone_age(ru_h), quote=True)
    ru_mark = "" if ru_h.get("ok") else " ⚠️"
    cn = "0"
    if os.path.exists("/proc/sys/net/netfilter/nf_conntrack_count"):
        try:
            with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
                cn = f.read().strip()
        except Exception:
            pass
    if shutil.which("vcgencmd"):
        thr = _be._run_out(["vcgencmd", "get_throttled"], timeout=3)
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
        f"<blockquote>{_be.N.join(body_lines)}</blockquote>",
    ]
    if include_probe:
        probe_items = _be.smoke_probe()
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
            lines.append(f"{_be.N}<b>🧪 Проверка связи ({len(circuits)})</b>")
            lines.append(f"<blockquote>{_be.N.join(c_lines)}</blockquote>")
        if routes:
            r_lines = []
            for item in routes:
                st_r = item.get("status")
                is_warn = (st_r == "warn" or item.get("code") == "WARN")
                icon = "🟡" if is_warn else ("🟢" if item["ok"] else "🔴")
                det = f" — {html.escape(str(item['detail']), quote=True)}" if item.get("detail") else ""
                r_lines.append(f"{icon} {html.escape(str(item['name']), quote=True)}{det}")
            lines.append(f"{_be.N}<b>🧭 Маршруты</b>")
            lines.append(f"<blockquote>{_be.N.join(r_lines)}</blockquote>")
    btns = [
        [{"text": "🔄 Повторить", "callback_data": "st:diag"}, {"text": "🌍 Скорость", "callback_data": "st:speed"}],
        [{"text": "📊 Кто шумит", "callback_data": "st:nettop"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    out = _be.N.join(lines)
    (edit(mid, out, inline_kb=btns) if (edit and mid) else msg(out, inline_kb=btns))
