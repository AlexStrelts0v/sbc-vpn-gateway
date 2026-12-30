"""Xray config hardening, vnext migration, mode switching, xray-all, and node metadata."""

import copy
import json
import os
import re
import socket
import subprocess as sp
import sys
import time

import bot_ext as _be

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
    if _depth > _be._MAX_STREAM_DEPTH:
        raise ValueError("Превышена глубина вложенности streamSettings")
    if isinstance(obj, dict):
        seen = set()
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in seen:
                return True
            seen.add(kl)
            if _be._has_ci_dup_keys(v, _depth + 1):
                return True
    elif isinstance(obj, list):
        for x in obj:
            if _be._has_ci_dup_keys(x, _depth + 1):
                return True
    return False


def _strip_dangerous_stream_keys(obj, _depth=0):
    """Рекурсивно удаляет allowInsecure/sockopt/dsSettings/proxySettings/sendThrough (глубина <= 16)."""
    if _depth > _be._MAX_STREAM_DEPTH:
        raise ValueError("Превышена глубина вложенности streamSettings")
    if _depth == 0 and _be._has_ci_dup_keys(obj, 0):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в streamSettings")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _be._STRIP_STREAM_KEYS:
                continue
            out[k] = _be._strip_dangerous_stream_keys(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [_be._strip_dangerous_stream_keys(x, _depth + 1) for x in obj]
    return obj


def _sanitize_download_settings(ds, depth=0):
    """Санитизирует xhttpSettings.extra.downloadSettings (depth<=1, security tls/reality, network allowlist, mark=255)."""
    if depth > 1 or not isinstance(ds, dict):
        return None
    try:
        if _be._has_ci_dup_keys(ds):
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
    if addr is None or _be._is_disallowed_vless_host(addr):
        return None
    addr_clean = addr.strip().strip("[]").rstrip(".")
    if not _be.is_ipv4(addr_clean) and ":" not in addr_clean:
        dns_cache = getattr(_be._sub_dns_tls, "cache", None)
        dns_deadline = getattr(_be._sub_dns_tls, "deadline", None)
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
                if not ip_s or _be._is_disallowed_vless_ip(ip_s):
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
    if net not in _be._ALLOWED_XRAY_NETWORKS:
        return None
    clean = {}
    try:
        for k, v in ds.items():
            kl = str(k).lower()
            if kl in _be._STRIP_STREAM_KEYS:
                continue
            if kl == "extra" and isinstance(v, dict):
                extra_clean = {}
                for ek, ev in v.items():
                    if str(ek).lower() == "downloadsettings":
                        if depth < 1:
                            nested = _be._sanitize_download_settings(ev, depth=depth + 1)
                            if nested is not None:
                                extra_clean["downloadSettings"] = nested
                        continue
                    extra_clean[ek] = _be._strip_dangerous_stream_keys(ev, 1)
                clean[k] = extra_clean
            elif kl in ("xhttpsettings", "splithttpsettings") and isinstance(v, dict):
                clean[k] = _be._sanitize_xhttp_settings(v, _ds_depth=depth + 1)
            else:
                clean[k] = _be._strip_dangerous_stream_keys(v, 1)
    except (ValueError, RecursionError):
        return None
    clean["sockopt"] = {"mark": 255}
    return clean


def _sanitize_xhttp_settings(xhttp, _ds_depth=0):
    """Копирует xhttpSettings с рекурсивной санитизацией extra.downloadSettings (sockopt.mark=255, без allowInsecure)."""
    if not isinstance(xhttp, dict):
        return xhttp
    if _be._has_ci_dup_keys(xhttp):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в xhttpSettings")
    out = {}
    for k, v in xhttp.items():
        kl = str(k).lower()
        if kl == "extra" and isinstance(v, dict):
            extra_clean = {}
            for ek, ev in v.items():
                if str(ek).lower() == "downloadsettings":
                    san_ds = _be._sanitize_download_settings(ev, depth=_ds_depth)
                    if san_ds is not None:
                        extra_clean["downloadSettings"] = san_ds
                    continue
                extra_clean[ek] = _be._strip_dangerous_stream_keys(ev, 1)
            out[k] = extra_clean
        elif kl in _be._STRIP_STREAM_KEYS:
            continue
        else:
            out[k] = _be._strip_dangerous_stream_keys(v, 1)
    return out


def _sanitize_stream_settings(ob):
    """Извлекает и очищает streamSettings: отклоняет дубли ключей, проверяет whitelist network, ставит sockopt.mark=255."""
    if isinstance(ob, dict) and _be._has_ci_dup_keys(ob):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в outbound")
    merged_ss = {}
    if isinstance(ob, dict):
        for k, v in ob.items():
            if str(k).lower() == "streamsettings" and isinstance(v, dict):
                merged_ss.update(copy.deepcopy(v))
    if _be._has_ci_dup_keys(merged_ss):
        raise ValueError("Обнаружены регистронезависимые дубли ключей в streamSettings")
    ss = {}
    tls_key = None
    tls_cfg = {}
    net_val = "tcp"
    for k, v in merged_ss.items():
        kl = str(k).lower()
        if kl in _be._STRIP_STREAM_KEYS:
            continue
        if kl == "network":
            net_val = str(v or "").strip().lower() or "tcp"
            if net_val not in _be._ALLOWED_XRAY_NETWORKS:
                raise ValueError(f"Недопустимый транспорт Xray: {net_val}")
            ss["network"] = net_val
            continue
        if kl == "tlssettings" and isinstance(v, dict):
            tls_key = "tlsSettings"
            tls_cfg.update({tk: _be._strip_dangerous_stream_keys(tv, 1) for tk, tv in v.items() if str(tk).lower() not in _be._STRIP_STREAM_KEYS})
            continue
        if kl in ("xhttpsettings", "splithttpsettings") and isinstance(v, dict):
            ss[k] = _be._sanitize_xhttp_settings(v)
            continue
        ss[k] = _be._strip_dangerous_stream_keys(v, 1)
    if net_val not in _be._ALLOWED_XRAY_NETWORKS:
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
        if _be._migrate_vless_outbound_vnext_to_flat(ob):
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
    _be._migrate_vless_outbound_vnext_to_flat(clean)
    clean["streamSettings"] = _be._sanitize_stream_settings(raw)
    return clean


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


def _is_managed_xray_rule(r, yt_domains):
    if not isinstance(r, dict):
        return False
    inb = r.get("inboundTag") or []
    inb_set = set(inb)
    ob = r.get("outboundTag")
    if ob == "block" and {"socks-in", "tg-http-in"} <= inb_set and inb_set <= {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"}:
        if r.get("ip"):
            return True
        if set(r.get("domain") or []) == set(_be._LOCAL_DOMAIN_BLOCK_LIST):
            return True
    if ob == "block" and inb == ["redir-in"] and r.get("ip") and not r.get("domain"):
        ssrf_ips = set(_be._XRAY_PROXY_SSRF_BLOCK_RULE["ip"])
        if set(r.get("ip") or []).issubset(ssrf_ips):
            return True
    if ob == "wg-direct" or r.get("balancerTag") == "bal-tg" or inb == ["tg-http-in"]:
        return True
    if inb == ["socks-fast-in"] and not r.get("domain") and not r.get("ip") and ob in ("best", _be.FAST_NODE_TAG, "wg-direct"):
        return True
    if inb == ["redir-in"] and set(r.get("domain") or []) == yt_domains:
        return True
    if not r.get("domain") and not r.get("ip") and ob in ("best", _be.FAST_NODE_TAG):
        if inb in (["socks-in"], ["redir-in"], ["redir-in", "socks-in"]):
            return True
    if inb == ["redir-in"] and ob == "best" and r.get("domain") and not r.get("ip"):
        return True
    return False


def _ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=None, xray_all=None):
    """Гарантирует наличие wg-direct, tg-http-in, socks-fast-in, bal-tg, observatory, плоского VLESS settings и правил YouTube/AI/Telegram."""
    before = json.dumps(cfg, sort_keys=True, ensure_ascii=False)
    _be.migrate_xray_vnext_to_flat(cfg)
    is_xray_all = _be.xray_all_get_mode() if xray_all is None else bool(xray_all)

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
                new_inbounds.append(dict(_be._XRAY_TG_HTTP_INBOUND))
                has_tg_http = True
        elif inb.get("tag") == "socks-fast-in":
            if not has_fast_socks:
                new_inbounds.append(copy.deepcopy(_be._XRAY_FAST_SOCKS_INBOUND))
                has_fast_socks = True
        else:
            new_inbounds.append(inb)
    if not has_tg_http:
        new_inbounds.append(dict(_be._XRAY_TG_HTTP_INBOUND))
    if not has_fast_socks:
        new_inbounds.append(copy.deepcopy(_be._XRAY_FAST_SOCKS_INBOUND))
    cfg["inbounds"] = new_inbounds

    outbounds = list(cfg.get("outbounds") or [])
    wg_direct = copy.deepcopy(_be._XRAY_WG_DIRECT_OUTBOUND)
    new_outbounds = []
    replaced_wg = False
    for ob in outbounds:
        if isinstance(ob, dict) and ob.get("tag") == "wg-direct":
            if not replaced_wg:
                new_outbounds.append(wg_direct)
                replaced_wg = True
        elif isinstance(ob, dict) and ob.get("tag") in (*_be.TG_NODE_TAGS, _be.FAST_NODE_TAG):
            new_outbounds.append(_be._sanitize_outbound(ob, tag=ob.get("tag")))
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
    present_tg = [tg_tag for tg_tag in _be.TG_NODE_TAGS if tg_tag in ob_tags]
    has_fast = _be.FAST_NODE_TAG in ob_tags
    has_best = "best" in ob_tags
    if is_xray_all:
        direct_or_general = _be.FAST_NODE_TAG if has_fast else ("best" if has_best else "wg-direct")
    else:
        direct_or_general = "wg-direct"

    obs = cfg.get("observatory")
    if isinstance(obs, dict):
        obs["subjectSelector"] = list(present_tg)

    routing = dict(cfg.get("routing") or {})
    if present_tg:
        bal = copy.deepcopy(_be._XRAY_TG_BALANCER)
        bal["selector"] = list(present_tg)
        bal["fallbackTag"] = direct_or_general
        routing["balancers"] = [bal]
        tg_http_rule = copy.deepcopy(_be._XRAY_TG_HTTP_RULE)
        tg_ip_rule = copy.deepcopy(_be._XRAY_TG_IP_RULE)
    else:
        routing["balancers"] = []
        tg_http_rule = {"type": "field", "inboundTag": ["tg-http-in"], "outboundTag": direct_or_general}
        tg_ip_rule = {"type": "field", "inboundTag": ["redir-in"], "ip": list(_be.TG_CIDRS), "outboundTag": direct_or_general}

    yt_domains = set(_be._XRAY_YOUTUBE_RULE["domain"])
    rules = [r for r in (routing.get("rules") or []) if not _be._is_managed_xray_rule(r, yt_domains)]
    ssrf_rule = copy.deepcopy(_be._XRAY_PROXY_SSRF_BLOCK_RULE)
    local_dom_rule = copy.deepcopy(_be._XRAY_PROXY_LOCAL_DOMAIN_BLOCK_RULE)
    yt_rule = copy.deepcopy(_be._XRAY_YOUTUBE_RULE)
    yt_rule["outboundTag"] = direct_or_general
    fast_socks_target = _be.FAST_NODE_TAG if has_fast else ("best" if has_best else "wg-direct")
    fast_socks_rule = {"type": "field", "inboundTag": ["socks-fast-in"], "outboundTag": fast_socks_target}
    protected_rules = [ssrf_rule, local_dom_rule, yt_rule, tg_http_rule, tg_ip_rule, fast_socks_rule]

    if is_xray_all and has_fast:
        if has_best:
            ai_doms = _be._get_ai_domains()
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
                "outboundTag": _be.FAST_NODE_TAG,
            })
        else:
            protected_rules.append({
                "type": "field",
                "inboundTag": ["redir-in", "socks-in"],
                "outboundTag": _be.FAST_NODE_TAG,
            })
    else:
        catch_tag = "best" if has_best else (_be.FAST_NODE_TAG if has_fast else "wg-direct")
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
    validated_text = getattr(_be._xray_all_tls, "validated_text", None)
    if validated_text is None or new_text != validated_text:
        ok_v, err_v = _be._validate_xray_cfg_text(new_text)
        if not ok_v:
            return False, f"Ошибка валидации xray: {err_v}"
    if not getattr(_be._xray_all_tls, "preserve_bak", False):
        _be._atomic_write(_be.XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
    _be._atomic_write(_be.XRAY_CFG, new_text, mode=0o600, root_own=True)
    try:
        res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15)
        ok_run = (res.returncode == 0)
        if ok_run:
            deadline = time.monotonic() + 2.5
            ok_run = _be.ai_service_active()
            while not ok_run and time.monotonic() < deadline:
                time.sleep(0.25)
                ok_run = _be.ai_service_active()
        err_note = "Служба xray-ai не запустилась — выполнен откат"
    except (sp.TimeoutExpired, OSError) as e:
        ok_run = False
        err_note = f"Ошибка перезапуска xray-ai ({e}) — выполнен откат"
    if not ok_run:
        _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
        try:
            sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
        except (sp.TimeoutExpired, OSError) as rb_e:
            sys.stderr.write(f"[xray_cfg] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
        return False, err_note
    return True, ""


def _switch_xray_node_unlocked(mode):
    """Переключает активный outbound в /etc/xray/config.json под уже взятым /run/ai-node.lock."""
    if mode != "best":
        return False, f"Недопустимый узел Xray: {mode} (доступен только best)."
    if not os.path.exists(_be.XRAY_CFG):
        return False, f"Не найден {_be.XRAY_CFG}"
    with open(_be.XRAY_CFG, encoding="utf-8") as f:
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
    target_xall = getattr(_be._xray_all_tls, "target_xray_all", None)
    _be._ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=mode, xray_all=target_xall)

    new_text = json.dumps(cfg, indent=2, ensure_ascii=False) + _be.N
    ok_app, err_app = _be._apply_xray_cfg_unlocked(old_text, new_text)
    if not ok_app:
        return False, err_app
    return True, f"Активен режим {_be.AI_MODES.get(mode, mode)}"


def ai_get_mode():
    """Возвращает активный режим ИИ-маршрутизации ('best' или 'unknown')."""
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        return _be._detect_xray_cfg_mode(cfg)
    except Exception as e:
        sys.stderr.write(f"[ai_get_mode] Ошибка чтения {_be.XRAY_CFG}: {e}\n")
    return "unknown"


def ai_service_active():
    """Возвращает True, если служба xray-ai.service активна."""
    try:
        return sp.run(["systemctl", "is-active", "--quiet", "xray-ai"], timeout=3).returncode == 0
    except Exception:
        return False


def _sync_xray_observatory_unlocked(mode, xray_all=None):
    """Синхронизирует observatory/wg-direct/fast в config.json под взятым ai_node.lock."""
    if not os.path.exists(_be.XRAY_CFG):
        return True, ""
    with open(_be.XRAY_CFG, encoding="utf-8") as f:
        old_text = f.read()
    cfg = json.loads(old_text)
    if not _be._ensure_xray_wg_direct_and_youtube_rule(cfg, ai_mode=mode, xray_all=xray_all):
        return True, ""
    new_text = json.dumps(cfg, indent=2, ensure_ascii=False) + _be.N
    return _be._apply_xray_cfg_unlocked(old_text, new_text)


def _ai_set_mode_unlocked(mode):
    """Переключает режим ИИ ('best') под уже взятыми замками ai_node, agh_file_lock и vpn_route_file_lock."""
    if mode not in _be.AI_MODES:
        return False, f"Неизвестный режим: {mode} (доступен только: best)"
    try:
        ok_x, out = _be._switch_xray_node_unlocked(mode)
        if not ok_x:
            return False, out
        ok_mng, err_mng = _be._sync_ai_mangle_direct(True)
        if not ok_mng:
            return False, err_mng
        ok_nat, err_nat = _be._sync_ai_nat_redirect(True)
        if not ok_nat:
            return False, err_nat
        return True, out or f"Активен режим {_be.AI_MODES[mode]}"
    except Exception as e:
        return False, str(e)


def ai_set_mode(mode):
    """Переключает режим ИИ-обхода ('best') под полной иерархией файл-локов."""
    if mode not in _be.AI_MODES:
        return False, f"Неизвестный режим: {mode} (доступен только: best)"
    with _be.ai_node_file_lock():
        with _be.agh_file_lock():
            with _be.vpn_route_file_lock():
                return _be._ai_set_mode_unlocked(mode)


def xray_all_set_mode(enable, auto=False):
    """Переключает аварийный режим «Всё через Xray» (/etc/wireguard/xray-all.flag + xray-all-auto.flag + iptables + xray-ai)."""
    enable = bool(enable)
    auto = bool(auto)
    with _be.ai_node_file_lock():
        with _be.agh_file_lock():
            with _be.vpn_route_file_lock():
                prev = os.path.exists(_be.XRAY_ALL_FLAG)
                prev_auto = os.path.exists(_be.XRAY_ALL_AUTO_FLAG)
                if not enable and auto and prev and not prev_auto:
                    return False, "Режим «Всё через Xray» включён вручную — авто-сторож его не сбрасывает."
                if enable and auto and prev and not prev_auto:
                    return False, "Режим «Всё через Xray» включён вручную — авто-сторож не перезаписывает его."

                def _rollback_flag():
                    # Восстанавливаем xray-all-auto.flag раньше xray-all.flag, чтобы читатели без лока не увидели ложный manual.
                    try:
                        if prev_auto:
                            _be._atomic_write(_be.XRAY_ALL_AUTO_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                        elif os.path.exists(_be.XRAY_ALL_AUTO_FLAG) and prev:
                            os.unlink(_be.XRAY_ALL_AUTO_FLAG)
                    except OSError as rb_exc:
                        sys.stderr.write(f"[xray_all] Ошибка отката флага xray-all-auto: {rb_exc}\n")
                    try:
                        if prev:
                            _be._atomic_write(_be.XRAY_ALL_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                        elif os.path.exists(_be.XRAY_ALL_FLAG):
                            os.unlink(_be.XRAY_ALL_FLAG)
                    except OSError as rb_exc:
                        sys.stderr.write(f"[xray_all] Ошибка отката флага xray-all: {rb_exc}\n")
                    if not prev and not prev_auto and os.path.exists(_be.XRAY_ALL_AUTO_FLAG):
                        try:
                            os.unlink(_be.XRAY_ALL_AUTO_FLAG)
                        except OSError as rb_exc:
                            sys.stderr.write(f"[xray_all] Ошибка удаления xray-all-auto: {rb_exc}\n")
                    _be._fsync_dir(os.path.dirname(_be.XRAY_ALL_FLAG))

                def _safe_sync_obs():
                    try:
                        _be._sync_xray_observatory_unlocked(None)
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
                    if not os.path.exists(_be.XRAY_CFG):
                        return False, f"Не найден {_be.XRAY_CFG}"
                    try:
                        with open(_be.XRAY_CFG, encoding="utf-8") as f:
                            cfg = json.load(f)
                    except Exception as e:
                        return False, f"Ошибка чтения {_be.XRAY_CFG}: {e}"
                    outbounds = cfg.get("outbounds", []) if isinstance(cfg, dict) else []
                    configured_tags = {
                        ob.get("tag")
                        for ob in (outbounds if isinstance(outbounds, list) else [])
                        if isinstance(ob, dict) and ob.get("tag") in (_be.FAST_NODE_TAG, "best") and _be._is_xray_outbound_configured(ob)
                    }
                    if _be.FAST_NODE_TAG not in configured_tags and "best" not in configured_tags:
                        return False, "Слоты fast и best не настроены (пусты или шаблонные) — сначала выбери узел."
                    try:
                        # При auto=True сначала пишем auto-флаг, затем основной (чтобы читатели без лока не увидели ложный manual).
                        if auto:
                            _be._atomic_write(_be.XRAY_ALL_AUTO_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                            _be._atomic_write(_be.XRAY_ALL_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                        else:
                            _be._atomic_write(_be.XRAY_ALL_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                            if prev_auto:
                                os.unlink(_be.XRAY_ALL_AUTO_FLAG)
                                _be._fsync_dir(os.path.dirname(_be.XRAY_ALL_AUTO_FLAG))
                    except OSError as e:
                        _rollback_flag()
                        return False, str(e)
                else:
                    if os.path.exists(_be.XRAY_CFG):
                        try:
                            with open(_be.XRAY_CFG, encoding="utf-8") as f:
                                json.load(f)
                        except Exception as e:
                            # Аварийное снятие флагов разрешено даже при повреждённом config.json Xray
                            xray_cfg_corrupt = True
                            sys.stderr.write(f"[xray_all] {_be.XRAY_CFG} повреждён при выключении Xray-All: {_be._redact_sub_secrets(e)}\n")
                    try:
                        # Сначала снимаем основной флаг, затем auto-флаг.
                        if prev:
                            os.unlink(_be.XRAY_ALL_FLAG)
                        if prev_auto:
                            os.unlink(_be.XRAY_ALL_AUTO_FLAG)
                        _be._fsync_dir(os.path.dirname(_be.XRAY_ALL_FLAG))
                    except OSError as e:
                        _rollback_flag()
                        return False, str(e)

                if not xray_cfg_corrupt:
                    try:
                        ok_obs, err_obs = _be._sync_xray_observatory_unlocked(None)
                    except Exception as e:
                        _rollback_flag()
                        return False, f"Ошибка синхронизации xray-ai: {e}"
                    if not ok_obs:
                        _rollback_flag()
                        return False, err_obs

                if enable and not _be.ai_service_active():
                    try:
                        sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=12)
                    except (sp.TimeoutExpired, OSError) as e:
                        _rollback_flag()
                        _safe_sync_obs()
                        return False, _be._redact_sub_secrets(f"Таймаут/ошибка запуска xray-ai: {e}")
                    deadline = time.monotonic() + 2.5
                    started = _be.ai_service_active()
                    while not started and time.monotonic() < deadline:
                        time.sleep(0.25)
                        started = _be.ai_service_active()
                    if not started:
                        _rollback_flag()
                        _safe_sync_obs()
                        return False, "Не удалось запустить xray-ai — аварийный режим не включён."

                env = _be._sanitized_subprocess_env({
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
                    return False, _be._redact_sub_secrets(f"Таймаут/ошибка vpn-route.sh: {e}")
                if res.returncode != 0:
                    _rollback_flag()
                    _safe_sync_obs()
                    _safe_rerun_vpn_route(env)
                    return False, _be._redact_sub_secrets(res.stderr.strip()) or f"Ошибка vpn-route.sh (код {res.returncode})"

                if enable:
                    slot_note = f"fast: {_be.ai_fast_label()}" if _be.FAST_NODE_TAG in configured_tags else "fallback: best"
                    kind = " (АВТО-failover)" if auto else ""
                    return True, f"{chr(0x1f6a8)} Режим «Всё через Xray»{kind} ВКЛЮЧЁН ({slot_note})."
                if xray_cfg_corrupt:
                    return True, f"{chr(0x1f6e1)}{chr(0xfe0f)} Режим «Штатный (WG)» восстановлен (внимание: config.json Xray повреждён)."
                return True, f"{chr(0x1f6e1)}{chr(0xfe0f)} Режим «Штатный (WG)» восстановлен."


def is_limited_node(remark):
    """Определяет лимитный узел («Белые списки», WL, limit) по remark."""
    return bool(_be._LIMITED_NODE_RE.search(str(remark or "").strip()))


def ai_best_meta():
    """Читает метаданные слота best из /etc/wireguard/ai-best-meta.json (без секретов)."""
    if not os.path.exists(_be.AI_BEST_META_FILE):
        return {}
    try:
        with open(_be.AI_BEST_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict) or not data:
                return {}
            if not isinstance(data.get("limited"), bool):
                data["limited"] = _be.is_limited_node(data.get("remark") or "")
            return data
    except Exception:
        return {}


def ai_best_is_limited():
    """Возвращает True, если активный узел best помечен как лимитный."""
    meta = _be.ai_best_meta()
    return bool(meta.get("limited")) if meta else False


def ai_tg_meta():
    """Читает метаданные слотов tg1/tg2 из /etc/wireguard/ai-tg-meta.json (без секретов)."""
    if not os.path.exists(_be.AI_TG_META_FILE):
        return {}
    try:
        with open(_be.AI_TG_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        src = data.get("nodes") if isinstance(data.get("nodes"), dict) else data
        res = {}
        for tg_tag in _be.TG_NODE_TAGS:
            entry = src.get(tg_tag)
            if not isinstance(entry, dict):
                continue
            item = dict(entry)
            rem = str(item.get("remark") or "").strip()
            if not rem:
                continue
            item["remark"] = rem
            if not isinstance(item.get("limited"), bool):
                item["limited"] = _be.is_limited_node(rem)
            res[tg_tag] = item
        return res
    except Exception:
        return {}


def _build_tg_meta_payload(tg_candidates):
    payload = {"updated_at": int(time.time())}
    for tg_tag, item in zip(_be.TG_NODE_TAGS, tg_candidates):
        rem = str(item.get("remark") or tg_tag).strip()
        lim = item["limited"] if isinstance(item.get("limited"), bool) else _be.is_limited_node(rem)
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
    if not os.path.exists(_be.XRAY_CFG):
        return False
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            return False
        outbounds = cfg.get("outbounds", [])
        if not isinstance(outbounds, list):
            return False
        best_ob = next((ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag") == "best"), None)
        if best_ob is None:
            return False
        return _be._is_xray_outbound_configured(best_ob)
    except Exception:
        return False


def ai_best_label():
    """Возвращает короткое имя выбранного узла best для меню."""
    rem = str(_be.ai_best_meta().get("remark") or "").strip()
    return rem or "Найденный"


def _detect_node_country_code(remark):
    """Извлекает 2-буквенный ISO-код страны из флага или названия узла (без IP/секретов)."""
    rem = str(remark or "").strip()
    if not rem:
        return ""
    m_flag = _be._FLAG_EMOJI_RE.search(rem)
    if m_flag:
        pair = m_flag.group(1)
        return "".join(chr(ord(ch) - 0x1F1E6 + ord("A")) for ch in pair)
    for iso, pat in _be._COUNTRY_NAME_PATTERNS:
        if re.search(pat, rem, re.I):
            return iso
    m_iso = _be._NO_YT_ISO_RE.search(rem)
    if m_iso:
        return m_iso.group(1).upper()
    return ""


def _is_no_yt_ads_country(remark):
    """Возвращает True, если страна узла входит в список стран без рекламы YouTube."""
    return _be._detect_node_country_code(remark) in _be._NO_YT_ADS_COUNTRY_CODES


def ai_fast_meta():
    """Читает метаданные слота fast из /etc/wireguard/ai-fast-meta.json (без секретов)."""
    if not os.path.exists(_be.AI_FAST_META_FILE):
        return {}
    try:
        with open(_be.AI_FAST_META_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not data:
            return {}
        if not isinstance(data.get("limited"), bool):
            data["limited"] = _be.is_limited_node(data.get("remark") or "")
        return data
    except Exception:
        return {}


def _is_placeholder_xray_addr(addr):
    s = str(addr or "").strip()
    if not s or _be._XRAY_PLACEHOLDER_RE.search(s):
        return True
    low = s.lower().strip("[]").rstrip(".")
    return low in _be._XRAY_PLACEHOLDER_DOMAINS or any(low.endswith("." + d) for d in _be._XRAY_PLACEHOLDER_DOMAINS)


def _is_placeholder_xray_id(uid):
    s = str(uid or "").strip()
    if not s or _be._XRAY_PLACEHOLDER_RE.search(s):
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
        vs = _be._read_vless_settings(ob)
        if _be._is_placeholder_xray_addr(vs.get("address")):
            return False
        if _be._is_placeholder_xray_id(vs.get("id")):
            return False
        return True
    if "vnext" in settings and not ("address" in settings or "id" in settings):
        vs = _be._read_vless_settings(ob)
        if _be._is_placeholder_xray_addr(vs.get("address")):
            return False
        if _be._is_placeholder_xray_id(vs.get("id")):
            return False
        return True
    return bool(proto)


def ai_fast_exists():
    """Проверяет, есть ли настроенный (не шаблонный) outbound с тегом 'fast' в /etc/xray/config.json (None при ошибке чтения/битом JSON)."""
    if not os.path.exists(_be.XRAY_CFG):
        return False
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            return None
        outbounds = cfg.get("outbounds", [])
        if not isinstance(outbounds, list):
            return None
        fast_ob = next((ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag") == _be.FAST_NODE_TAG), None)
        if fast_ob is None:
            return False
        return _be._is_xray_outbound_configured(fast_ob)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    except Exception:
        return None


def ai_fast_is_limited():
    """Возвращает True, если активный узел fast помечен как лимитный."""
    meta = _be.ai_fast_meta()
    return bool(meta.get("limited")) if meta else False


def ai_fast_label():
    """Возвращает короткое имя выбранного узла fast для меню и алертов."""
    rem = str(_be.ai_fast_meta().get("remark") or "").strip()
    return rem or "fast"


def ai_fast_summary():
    """Возвращает краткую сводку слота fast (название, пинг, скорость, лимит)."""
    exists = _be.ai_fast_exists()
    if exists is None:
        return "ошибка чтения config.json"
    if not exists:
        return "не выбран (fallback на best)"
    meta = _be.ai_fast_meta()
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
