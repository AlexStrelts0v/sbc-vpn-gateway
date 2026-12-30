"""AdGuard Home routing rules, ipset/iptables sync, TG mode, ru.zone health, and P2P block."""

import os
import socket
import subprocess as sp
import sys
import time

import bot_ext as _be

def _curl_head(iface, domain, ip, timeout=4):
    out = _be._run_out([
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
        for x in _be.q_dns_all(dom):
            ips.add(x)
    return sorted(ips)


def _sync_agh_after_ag_ipset_change_unlocked():
    """Перезапускает AdGuardHome и ждёт поднятия порта 53 при уже взятом agh.lock."""
    try:
        res = sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=20)
    except (sp.TimeoutExpired, OSError) as e:
        err_msg = f"Ошибка перезапуска AdGuardHome: {e}"
        sys.stderr.write(f"[ag_ipset] {err_msg}\n")
        return False, err_msg
    if res.returncode != 0 or not _be._wait_agh_port_53(timeout=12.0):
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
        doms, grp = _be._parse_ag_ipset_line(raw)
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
        doms, grp = _be._parse_ag_ipset_line(raw)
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
    d = _be.parse_domain(p[1])
    bd = d[4:] if d.startswith("www.") else d
    if not d or not _be._DOMAIN_RE.match(bd):
        msg("❌ Некорректный домен.")
        return
    af = _be.AG_IPSET_FILE
    grp = "vpn_ips" if m == "впн" else "ru_ips"
    with _be.agh_file_lock():
        old_exists = os.path.exists(af)
        old_raw = ""
        resolved_ips = []
        prev_sets = {}
        with _be.vpn_route_file_lock():
            raw_lines = []
            if old_exists:
                with open(af, encoding="utf-8") as f:
                    old_raw = f.read()
                    raw_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _be._is_ai_protected_domain(raw_lines, d, bd):
                msg(f"{chr(0x26a0)} {bd} закреплён за ИИ-маршрутизацией (ai_ips). Правило не изменено.")
                return
        # DNS-резолв вынесен за пределы vpn-route.lock
        resolved_ips = [ip for ip in _be._resolve_ipv4s(d, bd) if _be._is_routable_public_ipv4(ip)]
        def _rollback_route_state(restart_agh=False):
            with _be.vpn_route_file_lock():
                if old_exists:
                    _be._atomic_write(af, old_raw)
                elif os.path.exists(af):
                    os.unlink(af)
                    _be._fsync_dir(os.path.dirname(af) or ".")
                for ip_rb, old_m in prev_sets.items():
                    old_m = old_m or {}
                    target_set = "vpn_ips" if m == "впн" else "ru_ips"
                    other_set = "ru_ips" if m == "впн" else "vpn_ips"
                    try:
                        if old_m.get(target_set) is False:
                            sp.run(["ipset", "del", target_set, ip_rb], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get(other_set) is True:
                            sp.run(["ipset", "add", other_set, ip_rb, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ai_ips") is True:
                            sp.run(["ipset", "add", "ai_ips", ip_rb, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                    except (sp.TimeoutExpired, OSError) as e:
                        sys.stderr.write(f"[route_cmd] Ошибка отката ipset для {ip_rb}: {e}\n")
            if restart_agh:
                try:
                    sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
                except (sp.TimeoutExpired, OSError) as e:
                    sys.stderr.write(f"[route_cmd] Ошибка перезапуска AdGuardHome при откате: {e}\n")

        apply_err = ""
        with _be.vpn_route_file_lock():
            old_exists = os.path.exists(af)
            raw_lines = []
            if old_exists:
                with open(af, encoding="utf-8") as f:
                    old_raw = f.read()
                    raw_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _be._is_ai_protected_domain(raw_lines, d, bd):
                msg(f"{chr(0x26a0)} {bd} закреплён за ИИ-маршрутизацией (ai_ips). Правило не изменено.")
                return
            lines, _ = _be._remove_domain_from_ag_lines(raw_lines, bd, groups=("vpn_ips", "ru_ips"))
            _be._atomic_write(af, _be.N.join(lines + [f"{bd}/{grp}"]) + _be.N)
            for ip in resolved_ips:
                prev_sets[ip] = {
                    s_name: _be._ipset_has(s_name, ip)
                    for s_name in ("ai_ips", "vpn_ips", "ru_ips")
                }
                keep_ai = (prev_sets[ip]["ai_ips"] is not False)
                if not _be._apply_ip_route(ip, m, keep_ai=keep_ai):
                    apply_err = f"не удалось обновить ipset для {ip}"
                    break
        if apply_err:
            _rollback_route_state(restart_agh=False)
            msg(f"❌ Не удалось применить правило {bd}: {apply_err} (выполнен откат)")
            return
        ok_sync, err_sync = _be._sync_agh_after_ag_ipset_change_unlocked()
        if not ok_sync:
            _rollback_route_state(restart_agh=True)
            msg(f"❌ Не удалось применить правило {bd}: {err_sync} (выполнен откат)")
            return
    msg(f"{chr(0x2705)} {bd} (+поддомены) -> " + ("ВНУТРЬ VPN" if m == "впн" else "МИМО VPN"))


def xray(t, msg, edit=None):
    """Выполняет рентген-проверку DNS, маршрута и доступности сайта через VPN, ИИ и РФ."""
    parts = t.split()
    d = _be.parse_domain(parts[-1]) if parts else ""
    if not d:
        msg("❌ Некорректный домен или ссылка.")
        return
    mid = msg(f"{chr(0x1f50e)} Проверяю {d}...")
    ip = _be.q_dns(d)

    def _out(text, kb=None):
        (edit(mid, text, inline_kb=kb) if (edit and mid) else msg(text, inline_kb=kb))

    if ip == "0.0.0.0":
        return _out(f"{chr(0x1f6d1)} {d} заблокирован AdGuard!{_be.N}Причина: фильтр рекламы.{_be.N}{chr(0x1f527)} Решение: нажмите «Пауза AdGuard».")
    if not ip:
        return _out(f"{chr(0x274c)} {d}: DNS не найден! Проверьте адрес.")
    in_ai = _be._ipset_has("ai_ips", ip)
    in_vpn = _be._ipset_has("vpn_ips", ip)
    in_ru = _be._ipset_has("ru_zone", ip) or _be._ipset_has("ru_ips", ip)
    xall = _be.xray_all_get_mode()
    via_wg0 = False if xall else ("dev wg0" in _be._run_out(["ip", "route", "get", ip, "mark", "100"], timeout=5))
    vp = in_vpn or via_wg0 or not in_ru
    if in_ai:
        cur_ai_mode = _be.ai_get_mode()
        mode_lbl = _be.AI_MODES.get(cur_ai_mode, "Xray")
        t0 = time.monotonic()
        rt = f"{chr(0x1f916)} ИИ-прокси (Xray: {mode_lbl})"
        raw_st = _be._run_out(["curl", "-4", "-sI", "-m", "6", "--proxy", _be.AI_SOCKS, f"https://{d}"], timeout=8)
        st = raw_st.splitlines()[0].strip() if raw_st else ""
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            fx = f"{_be.N}{_be.N}{chr(0x26a0)} Сайт не открылся или режет узел. Попробуйте другой узел в «⚡ Узлы Xray»."
    elif xall and vp:
        rt = f"{chr(0x1f6a8)} Xray-All (слот fast; тест через best)"
        t0 = time.monotonic()
        raw_st = _be._run_out(["curl", "-4", "-sI", "-m", "6", "--proxy", _be.AI_SOCKS, f"https://{d}"], timeout=8)
        st = raw_st.splitlines()[0].strip() if raw_st else ""
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            fx = f"{_be.N}{_be.N}{chr(0x26a0)} Сайт не отвечает или режет Xray-узел. Проверьте слоты fast/best."
    else:
        rt = (chr(0x1f30d) + " Внутри VPN (wg0)") if vp else chr(0x1f1f7) + chr(0x1f1fa) + " Напрямую (РФ)"
        lan_if = _be._lan_if_name()
        primary_if = "wg0" if vp else lan_if
        alt_if = lan_if if vp else "wg0"
        t0 = time.monotonic()
        st = _be._curl_head(primary_if, d, ip, timeout=4)
        ms = round((time.monotonic() - t0) * 1000)
        fx = ""
        if not st or " 403" in st or " 451" in st:
            al = _be._curl_head(alt_if, d, ip, timeout=4)
            if al and " 403" not in al and " 451" not in al:
                m = "мимо" if vp else "впн"
                fx = f"{_be.N}{_be.N}{chr(0x1f6e0)} Причина: " + ("сайт режет VPN!" if vp else "блок провайдера!") + f"{_be.N}{chr(0x1f4a1)} Нажмите кнопку ниже для переключения -> {m.upper()} VPN ({al})."
            elif not _be.wg_ok():
                fx = f"{_be.N}{_be.N}{chr(0x26a0)} Причина: сбой VPN (wg0 не отвечает).{_be.N}{chr(0x1f527)} Нажмите «Рестарт VPN»."
            else:
                fx = f"{_be.N}{_be.N}{chr(0x26a0)} Причина: сайт не отвечает ни из VPN, ни из РФ.{_be.N}{chr(0x1f527)} Решение: впн {d} | мимо {d}"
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
    btns.append([{"text": "◀️ Статус", "callback_data": "st:refresh"}])
    ok_hint = (
        f"{_be.N}{_be.N}{chr(0x2705)} ИИ-домен работает через Xray."
        if in_ai else
        f"{_be.N}{_be.N}{chr(0x2705)} Сайт работает! Не грузится в браузере -> нажмите «Сброс DNS».{_be.N}{chr(0x1f4a1)} впн {d} | мимо {d}"
    )
    _out(
        f"{chr(0x1f50e)} Проверка сайта: {d}{_be.N}{_be.N}DNS: {ip}{_be.N}Путь: {rt}{_be.N}Ответ: {st or 'Нет ответа'} ({ms} мс)" +
        (fx or ok_hint),
        btns or None
    )


def get_rules():
    """Возвращает список пользовательских правил (домен, впн/мимо) из ag-ipset.txt."""
    af = _be.AG_IPSET_FILE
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
        doms, grp = _be._parse_ag_ipset_line(l)
        if grp in ("vpn_ips", "ru_ips"):
            mode = "впн" if grp == "vpn_ips" else "мимо"
            for bd in doms:
                res.append((bd, mode))
    return res


def del_rule(d):
    """Удаляет пользовательское правило домена (без ai_ips) и синхронизирует ipset/AdGuard."""
    d_clean = _be.parse_domain(d)
    if not d_clean:
        return False
    bd = d_clean[4:] if d_clean.startswith("www.") else d_clean
    if not _be._DOMAIN_RE.match(bd):
        return False
    af = _be.AG_IPSET_FILE
    with _be.agh_file_lock():
        old_raw = ""
        resolved_ips = []
        prev_sets = {}
        with _be.vpn_route_file_lock():
            if not os.path.exists(af):
                return False
            with open(af, encoding="utf-8") as f:
                old_raw = f.read()
                orig_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _be._is_ai_protected_domain(orig_lines, d_clean, bd):
                return False
            _, removed_grp = _be._remove_domain_from_ag_lines(orig_lines, bd, groups=("vpn_ips", "ru_ips"))
            if not removed_grp:
                return False
        # DNS-резолв вынесен за пределы vpn-route.lock
        resolved_ips = [ip for ip in _be._resolve_ipv4s(d_clean, bd) if _be._is_routable_public_ipv4(ip)]
        def _rollback_del_state(restart_agh=False):
            with _be.vpn_route_file_lock():
                _be._atomic_write(af, old_raw)
                for ip_rb, old_m in prev_sets.items():
                    if not _be._is_routable_public_ipv4(ip_rb):
                        continue
                    old_m = old_m or {}
                    try:
                        if old_m.get("vpn_ips") is True:
                            sp.run(["ipset", "add", "vpn_ips", ip_rb, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        elif old_m.get("vpn_ips") is False:
                            sp.run(["ipset", "del", "vpn_ips", ip_rb], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ru_ips") is True:
                            sp.run(["ipset", "add", "ru_ips", ip_rb, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        elif old_m.get("ru_ips") is False:
                            sp.run(["ipset", "del", "ru_ips", ip_rb], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                        if old_m.get("ai_ips") is True:
                            sp.run(["ipset", "add", "ai_ips", ip_rb, "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
                    except (sp.TimeoutExpired, OSError) as e:
                        sys.stderr.write(f"[del_rule] Ошибка отката ipset для {ip_rb}: {e}\n")
            if restart_agh:
                try:
                    sp.run(["systemctl", "restart", "AdGuardHome"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
                except (sp.TimeoutExpired, OSError) as e:
                    sys.stderr.write(f"[del_rule] Ошибка перезапуска AdGuardHome при откате: {e}\n")

        apply_failed = False
        with _be.vpn_route_file_lock():
            if not os.path.exists(af):
                return False
            with open(af, encoding="utf-8") as f:
                old_raw = f.read()
                orig_lines = [l.strip() for l in old_raw.splitlines() if l.strip()]
            if _be._is_ai_protected_domain(orig_lines, d_clean, bd):
                return False
            lines, removed_grp = _be._remove_domain_from_ag_lines(orig_lines, bd, groups=("vpn_ips", "ru_ips"))
            if not removed_grp:
                return False
            _be._atomic_write(af, _be.N.join(lines) + (_be.N if lines else ""))
            for ip in resolved_ips:
                prev_sets[ip] = {
                    s_name: _be._ipset_has(s_name, ip)
                    for s_name in ("ai_ips", "vpn_ips", "ru_ips")
                }
                keep_ai = (prev_sets[ip]["ai_ips"] is not False)
                if not _be._apply_ip_route(ip, "del", keep_ai=keep_ai):
                    apply_failed = True
                    break
        if apply_failed:
            _rollback_del_state(restart_agh=False)
            return False
        ok_sync, _ = _be._sync_agh_after_ag_ipset_change_unlocked()
        if not ok_sync:
            _rollback_del_state(restart_agh=True)
            return False
    return True


def _get_ai_domains():
    domains = []
    seen = set()
    try:
        with open(_be.AG_IPSET_FILE, encoding="utf-8", errors="replace") as f:
            for raw in f:
                doms, grp = _be._parse_ag_ipset_line(raw)
                if grp != "ai_ips":
                    continue
                for cand in doms:
                    d = _be.parse_domain(cand)
                    if d and d not in seen:
                        seen.add(d)
                        domains.append(d)
    except FileNotFoundError:
        pass
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[ai_domains] Ошибка чтения {_be.AG_IPSET_FILE}: {e}\n")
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


def _sync_ai_nat_redirect(enable):
    lan_if = _be._lan_if_name()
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
            for _ in range(16):
                if sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode != 0:
                    break
    return True, ""


def _mangle_ai_fallback_insert_pos():
    """Возвращает 1-based позицию в mangle PREROUTING после mark 255/BYPASS_MAC и до правил MARK."""
    out = _be._run_out(["iptables", "-w", "5", "-t", "mangle", "-S", "PREROUTING"], timeout=4)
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

    lan_if = _be._lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = ["PREROUTING", "-i", iface, "-p", "tcp", "-m", "set", "--match-set", "ai_ips", "dst", "-j", "ACCEPT"]
        for _ in range(16):
            if sp.run(["iptables", "-w", "5", "-t", "mangle", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode != 0:
                break
        if enable:
            pos = _be._mangle_ai_fallback_insert_pos()
            cmd = ["iptables", "-w", "5", "-t", "mangle"] + (["-I", "PREROUTING", str(pos)] if pos else ["-A", "PREROUTING"]) + rule[1:]
            res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
            if res.returncode != 0:
                return False, res.stderr.strip() or f"Ошибка iptables mangle ({iface})"
    return True, ""


def _ensure_tg_ipset():
    """Создаёт и наполняет ipset tg_ips (9 официальных подсетей Telegram); возвращает (ok, err)."""
    try:
        res = sp.run(
            ["ipset", "create", "tg_ips", "hash:net", "maxelem", "1024", "-exist"],
            stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=5,
        )
        if res.returncode != 0:
            err = (res.stderr or "").strip()[:160] or f"ipset create tg_ips rc={res.returncode}"
            return False, f"Ошибка создания ipset tg_ips: {err}"
        for cidr in _be.TG_CIDRS:
            ar = sp.run(
                ["ipset", "add", "tg_ips", cidr, "-exist"],
                stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=5,
            )
            if ar.returncode != 0:
                err = (ar.stderr or "").strip()[:160] or f"ipset add tg_ips {cidr} rc={ar.returncode}"
                return False, f"Ошибка наполнения ipset tg_ips ({cidr}): {err}"
    except (sp.TimeoutExpired, OSError) as e:
        return False, f"Ошибка ipset tg_ips: {e}"
    return True, ""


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

    lan_if = _be._lan_if_name()
    for iface in (lan_if, "tailscale+"):
        rule = ["PREROUTING", "-i", iface, "-p", "tcp", "-m", "set", "--match-set", "tg_ips", "dst", "-j", "ACCEPT"]
        for _ in range(16):
            if sp.run(["iptables", "-w", "5", "-t", "mangle", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode != 0:
                break
        if enable:
            pos = _be._mangle_ai_fallback_insert_pos()
            cmd = ["iptables", "-w", "5", "-t", "mangle"] + (["-I", "PREROUTING", str(pos)] if pos else ["-A", "PREROUTING"]) + rule[1:]
            res = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=10)
            if res.returncode != 0:
                return False, res.stderr.strip() or f"Ошибка iptables mangle ({iface})"
    return True, ""


def _sync_tg_nat_redirect(enable):
    """Управляет перенаправлением TCP Telegram клиентов (tg_ips) в порт 12345 (redir-in)."""
    lan_if = _be._lan_if_name()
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
            for _ in range(16):
                if sp.run(["iptables", "-w", "5", "-t", "nat", "-D", *rule], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10).returncode != 0:
                    break
    return True, ""


def tg_set_mode(mode):
    """Переключает маршрут Telegram между 'xray' (bal-tg) и 'wg0' (напрямую) без сброса режима ИИ и YouTube."""
    if mode not in ("xray", "wg0"):
        return False, f"Неизвестный режим Telegram: {mode}"
    with _be.vpn_route_file_lock():
        if mode == "wg0" and _be.xray_all_get_mode():
            return False, "Нельзя переключить Telegram на wg0 при активном режиме «Всё через Xray» — сначала верните штатный режим."
        prev_wg = os.path.exists(_be.TG_WG_FLAG)
        if mode == "wg0":
            try:
                _be._atomic_write(_be.TG_WG_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                ok_nat, err_nat = _be._sync_tg_nat_redirect(False)
            except (sp.TimeoutExpired, OSError) as e:
                ok_nat, err_nat = False, str(e)
            if not ok_nat:
                if not prev_wg:
                    try:
                        os.unlink(_be.TG_WG_FLAG)
                        _be._fsync_dir(os.path.dirname(_be.TG_WG_FLAG) or ".")
                    except OSError:
                        pass
                    try:
                        _be._sync_tg_nat_redirect(True)
                    except (sp.TimeoutExpired, OSError):
                        pass
                return False, err_nat
            try:
                ok_mng, err_mng = _be._sync_tg_mangle_direct(False)
            except (sp.TimeoutExpired, OSError) as e:
                ok_mng, err_mng = False, str(e)
            if not ok_mng:
                if not prev_wg:
                    try:
                        os.unlink(_be.TG_WG_FLAG)
                        _be._fsync_dir(os.path.dirname(_be.TG_WG_FLAG) or ".")
                    except OSError:
                        pass
                    try:
                        _be._sync_tg_mangle_direct(True)
                        _be._sync_tg_nat_redirect(True)
                    except (sp.TimeoutExpired, OSError):
                        pass
                return False, err_mng
            return True, "Telegram переключён напрямую на wg0"

        ok_ipset, err_ipset = _be._ensure_tg_ipset()
        if not ok_ipset:
            return False, err_ipset
        if prev_wg:
            try:
                os.unlink(_be.TG_WG_FLAG)
                _be._fsync_dir(os.path.dirname(_be.TG_WG_FLAG) or ".")
            except OSError as e:
                return False, str(e)
        try:
            ok_mng, err_mng = _be._sync_tg_mangle_direct(True)
        except (sp.TimeoutExpired, OSError) as e:
            ok_mng, err_mng = False, str(e)
        if not ok_mng:
            if prev_wg:
                try:
                    _be._atomic_write(_be.TG_WG_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                    _be._sync_tg_mangle_direct(False)
                except (sp.TimeoutExpired, OSError):
                    pass
            return False, err_mng
        try:
            ok_nat, err_nat = _be._sync_tg_nat_redirect(True)
        except (sp.TimeoutExpired, OSError) as e:
            ok_nat, err_nat = False, str(e)
        if not ok_nat:
            if prev_wg:
                try:
                    _be._atomic_write(_be.TG_WG_FLAG, "1" + _be.N, mode=0o644, root_own=True)
                    _be._sync_tg_nat_redirect(False)
                    _be._sync_tg_mangle_direct(False)
                except (sp.TimeoutExpired, OSError):
                    pass
            return False, err_nat
        return True, "Telegram переключён на выделенный канал Xray (bal-tg)"


def ru_zone_health(now_ts=None):
    """Читает возраст /etc/wireguard/ru.zone и статус последнего обновления из /run/ru-zone.status."""
    now = float(time.time() if now_ts is None else now_ts)
    exists = os.path.exists(_be.RU_ZONE_FILE)
    file_age_days = None
    file_mtime = 0.0
    file_size = 0
    if exists:
        try:
            st = os.stat(_be.RU_ZONE_FILE)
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
    if os.path.exists(_be.RU_ZONE_STATUS_FILE):
        try:
            status_mtime = float(os.stat(_be.RU_ZONE_STATUS_FILE).st_mtime)
            with open(_be.RU_ZONE_STATUS_FILE, encoding="utf-8", errors="replace") as f:
                raw = f.read()
            kv = {}
            for tok in raw.replace(_be.N, " ").split():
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
            with open(_be.RU_ZONE_FILE, encoding="utf-8", errors="replace") as f:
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
        and check_age_days <= _be.RU_ZONE_MAX_AGE_DAYS
    )
    stale = (
        (not exists)
        or (file_size <= 0)
        or (file_age_days is None)
        or (file_age_days > _be.RU_ZONE_MAX_AGE_DAYS and not unchanged_fresh)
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
        warns.append(f">{_be.RU_ZONE_MAX_AGE_DAYS} дн.!")
    if health.get("status") == "error":
        warns.append("ошибка обновления")
    if warns:
        return f"⚠️ {age_s} ({', '.join(warns)})"
    return age_s


def p2p_block_enabled():
    """Возвращает True, если включён рубильник блокировки P2P-портов на wg0."""
    return os.path.exists(_be.P2P_BLOCK_FLAG)


def p2p_block_set(enabled):
    """Включает или выключает блокировку P2P на wg0 и применяет vpn-route.sh под локом."""
    enable = bool(enabled)
    with _be.vpn_route_file_lock():
        prev = os.path.exists(_be.P2P_BLOCK_FLAG)
        try:
            if enable:
                _be._atomic_write(_be.P2P_BLOCK_FLAG, "1" + _be.N, mode=0o600, root_own=True)
            elif prev:
                os.unlink(_be.P2P_BLOCK_FLAG)
                _be._fsync_dir(os.path.dirname(_be.P2P_BLOCK_FLAG) or ".")
        except OSError as e:
            return False, f"Ошибка обновления настройки блокировки торрентов: {e}"
        env = _be._sanitized_subprocess_env({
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
                    _be._atomic_write(_be.P2P_BLOCK_FLAG, "1" + _be.N, mode=0o600, root_own=True)
                elif os.path.exists(_be.P2P_BLOCK_FLAG):
                    os.unlink(_be.P2P_BLOCK_FLAG)
                    _be._fsync_dir(os.path.dirname(_be.P2P_BLOCK_FLAG) or ".")
            except OSError:
                pass
            return False, f"Не удалось применить правило P2P: {_be._redact_sub_secrets(err)}"
    return True, ("Блок P2P на wg0 включён." if enable else "Блок P2P на wg0 выключен.")
