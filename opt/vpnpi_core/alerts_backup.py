"""Telegram alert chunking/ack/persistence and tar.gz backup upload."""

import glob
import html
import json
import os
import re
import stat
import subprocess as sp
import sys
import tempfile
import time
import urllib.parse

import bot_ext as _be

def _open_tg_https_conn(use_proxy=True, timeout=30.0, allow_direct=True):
    """Открывает IPv4 HTTPS-соединение к api.telegram.org (через Xray HTTP-прокси; откат на wg0 лишь при allow_direct=True)."""
    conn = None
    if use_proxy:
        try:
            conn = _be.ProxyHTTPSConnection(_be.TG_PROXY_HOST, _be.TG_HTTP_PORT, _be.TG_HOST, 443, timeout=timeout)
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
        conn = _be.IPv4HTTPSConnection(_be.TG_HOST, 443, timeout=timeout)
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
    m = _be._TG_HTML_TAG_RE.fullmatch(token)
    if not m:
        return
    is_close = bool(m.group(1))
    name = m.group(2).lower()
    if name not in _be._TG_SUPPORTED_HTML_TAGS:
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
    if _be._utf16_len(s) <= max_len:
        return [s]

    if "<" not in s and "&" not in s:
        chunks = []
        cur = []
        cur_len = 0
        for line in s.splitlines(True):
            while _be._utf16_len(line) > max_len:
                if cur:
                    chunks.append("".join(cur).rstrip(_be.N))
                    cur = []
                    cur_len = 0
                head, line = _be._slice_utf16(line, max_len)
                if head:
                    chunks.append(head)
            line_len = _be._utf16_len(line)
            if cur and cur_len + line_len > max_len:
                chunks.append("".join(cur).rstrip(_be.N))
                cur = [line]
                cur_len = line_len
            else:
                cur.append(line)
                cur_len += line_len
        if cur:
            chunks.append("".join(cur).rstrip(_be.N))
        return [c for c in chunks if c] or [_be._slice_utf16(s, 4096)[0]]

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
        close_str = _be._html_close_tags(stack)
        piece = "".join(cur).rstrip(_be.N) + close_str
        if piece and piece != _be._html_open_tags(stack) + close_str:
            chunks.append(piece)
        reopen = _be._html_open_tags(stack)
        while stack and _be._utf16_len(reopen) + _close_budget() >= max_len:
            stack.pop()
            reopen = _be._html_open_tags(stack)
        cur = [reopen] if reopen else []
        cur_len = _be._utf16_len(reopen)

    def _append_escaped_plain(raw_str):
        nonlocal cur_len
        esc_rem = html.escape(raw_str, quote=True)
        while esc_rem:
            avail = max_len - cur_len - _close_budget()
            open_len = _be._utf16_len(_be._html_open_tags(stack))
            need_first = 2 if ord(esc_rem[0]) > 0xFFFF else 1
            if avail < need_first and cur_len > open_len:
                _flush()
                avail = max_len - cur_len - _close_budget()
            budget = avail if avail > 0 else 1
            if _be._utf16_len(esc_rem) <= budget:
                cur.append(esc_rem)
                cur_len += _be._utf16_len(esc_rem)
                break
            pref, _ = _be._slice_utf16(esc_rem, budget)
            cut = len(pref) if pref else 1
            amp = pref.rfind("&")
            if amp > 0 and ";" not in pref[amp:]:
                cut = amp
            part = esc_rem[:cut]
            cur.append(part)
            cur_len += _be._utf16_len(part)
            esc_rem = esc_rem[cut:]
            if esc_rem:
                _flush()

    def _close_budget():
        return sum(_be._utf16_len(tag) + 3 for tag, _ in stack)

    for kind, tok in tokens:
        tok_len = _be._utf16_len(tok)
        if kind == "tag":
            m_tag = _be._TG_HTML_TAG_RE.fullmatch(tok)
            extra_close = 0
            is_open_supported = False
            if m_tag and not m_tag.group(1) and not tok.endswith("/>"):
                t_name = m_tag.group(2).lower()
                if t_name in _be._TG_SUPPORTED_HTML_TAGS:
                    extra_close = _be._utf16_len(t_name) + 3
                    is_open_supported = True
            if is_open_supported and tok_len + extra_close >= max_len:
                _append_escaped_plain(tok)
                continue
            if tok_len >= max_len:
                _append_escaped_plain(tok)
                continue
            need = tok_len + _close_budget() + extra_close
            if cur and cur_len + need > max_len and cur_len > _be._utf16_len(_be._html_open_tags(stack)):
                _flush()
            cur.append(tok)
            cur_len += tok_len
            _be._update_html_stack(stack, tok)
            continue

        if kind == "ent":
            if cur and cur_len + tok_len + _close_budget() > max_len and cur_len > _be._utf16_len(_be._html_open_tags(stack)):
                _flush()
            cur.append(tok)
            cur_len += tok_len
            continue

        rem = tok
        while rem:
            avail = max_len - cur_len - _close_budget()
            open_len = _be._utf16_len(_be._html_open_tags(stack))
            need_first = 2 if ord(rem[0]) > 0xFFFF else 1
            if avail < need_first and cur_len > open_len:
                _flush()
                avail = max_len - cur_len - _close_budget()
            budget = avail if avail > 0 else 1
            if _be._utf16_len(rem) <= budget:
                cur.append(rem)
                cur_len += _be._utf16_len(rem)
                break
            pref, _ = _be._slice_utf16(rem, budget)
            nl = pref.rfind(_be.N)
            if nl > 0:
                part = pref[:nl + 1]
                cur.append(part)
                cur_len += _be._utf16_len(part)
                rem = rem[len(part):]
                _flush()
            else:
                if cur_len > open_len:
                    _flush()
                    avail = max_len - cur_len - _close_budget()
                    budget = avail if avail > 0 else 1
                    pref, _ = _be._slice_utf16(rem, budget)
                sp_idx = pref.rfind(" ")
                cut = sp_idx + 1 if sp_idx > len(pref) // 2 else len(pref)
                if cut <= 0:
                    cut = 1
                part = rem[:cut]
                cur.append(part)
                cur_len += _be._utf16_len(part)
                rem = rem[cut:]
                if rem:
                    _flush()

    if cur and "".join(cur).strip():
        close_str = _be._html_close_tags(stack)
        tail = "".join(cur).rstrip(_be.N) + close_str
        if tail and tail != _be._html_open_tags(stack) + close_str:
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
            if isinstance(btn, dict) and btn.get("callback_data") != _be.TG_ALERT_ACK_CB
        ]
        if new_row:
            cleaned.append(new_row)
    return cleaned


def build_alert_inline_kb(inline_kb=None):
    """Возвращает копию inline-клавиатуры с компактной кнопкой «✅ Прочитано» внизу."""
    kb = _be.strip_alert_ack_from_kb(inline_kb)
    kb.append([dict(_be.TG_ALERT_ACK_BTN)])
    return kb


def _alerts_use_mem_store():
    return _be.TG_ALERTS_FILE == "/run/tg-alerts.json" and not os.path.isdir("/run")


def _load_tg_alerts_unlocked(now_ts=None):
    now_int = int(time.time() if now_ts is None else now_ts)
    if _be._alerts_use_mem_store():
        raw = _be._mem_tg_alerts
    else:
        if not os.path.exists(_be.TG_ALERTS_FILE):
            return {}, False
        try:
            with open(_be.TG_ALERTS_FILE, encoding="utf-8") as f:
                raw = json.load(f)
        except Exception as e:
            sys.stderr.write(f"[alerts] Ошибка чтения {_be.TG_ALERTS_FILE}: {e}\n")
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
        if now_int - sent_ts >= _be.TG_DELETE_MAX_AGE_SEC:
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
            delete_ts = (ack_ts or now_int) + _be.TG_ALERT_TTL_SEC
            changed = True
        cleaned[str(mid)] = {
            "mid": mid,
            "sent_ts": sent_ts,
            "state": state,
            "ack_ts": ack_ts,
            "delete_ts": delete_ts,
            "has_btn": bool(rec.get("has_btn", True)),
            "base_kb": _be.strip_alert_ack_from_kb(rec.get("base_kb")),
        }

    if len(cleaned) > _be.TG_ALERTS_MAX_ITEMS:
        ordered = sorted(cleaned.items(), key=lambda kv: (kv[1]["sent_ts"], kv[1]["mid"]))
        cleaned = dict(ordered[-_be.TG_ALERTS_MAX_ITEMS:])
        changed = True
    return cleaned, changed


def _save_tg_alerts_unlocked(alerts):
    if _be._alerts_use_mem_store():
        _be._mem_tg_alerts.clear()
        _be._mem_tg_alerts.update(alerts)
        return
    try:
        _be._atomic_write(_be.TG_ALERTS_FILE, json.dumps(alerts, ensure_ascii=False) + _be.N, mode=0o600, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[alerts] Ошибка записи {_be.TG_ALERTS_FILE}: {e}\n")


def register_tg_alert(mid, base_kb=None, has_btn=True, sent_ts=None):
    """Сохраняет message_id отправленного уведомления в очередь непрочитанных (/run/tg-alerts.json)."""
    try:
        mid_int = int(mid or 0)
    except (TypeError, ValueError):
        return False
    if mid_int <= 0:
        return False
    now_int = int(time.time() if sent_ts is None else sent_ts)
    with _be._alerts_file_lock():
        alerts, _ = _be._load_tg_alerts_unlocked(now_ts=now_int)
        alerts[str(mid_int)] = {
            "mid": mid_int,
            "sent_ts": now_int,
            "state": "unread",
            "ack_ts": 0,
            "delete_ts": 0,
            "has_btn": bool(has_btn),
            "base_kb": _be.strip_alert_ack_from_kb(base_kb),
        }
        if len(alerts) > _be.TG_ALERTS_MAX_ITEMS:
            ordered = sorted(alerts.items(), key=lambda kv: (kv[1]["sent_ts"], kv[1]["mid"]))
            alerts = dict(ordered[-_be.TG_ALERTS_MAX_ITEMS:])
        _be._save_tg_alerts_unlocked(alerts)
    return True


def ack_tg_alerts(mids=None, delay_sec=_be.TG_ALERT_TTL_SEC, now_ts=None):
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
    with _be._alerts_file_lock():
        alerts, changed = _be._load_tg_alerts_unlocked(now_ts=now_int)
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
                "base_kb": _be.strip_alert_ack_from_kb(rec.get("base_kb")),
            })
        if changed:
            _be._save_tg_alerts_unlocked(alerts)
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
    with _be._alerts_file_lock():
        alerts, changed = _be._load_tg_alerts_unlocked()
        for k in keys:
            if k in alerts:
                alerts.pop(k, None)
                changed = True
        if changed:
            _be._save_tg_alerts_unlocked(alerts)


def get_pending_read_alerts(now_ts=None):
    """Возвращает прочитанные уведомления моложе 48 часов, ожидающие отложенного удаления."""
    now_int = int(time.time() if now_ts is None else now_ts)
    with _be._alerts_file_lock():
        alerts, changed = _be._load_tg_alerts_unlocked(now_ts=now_int)
        if changed:
            _be._save_tg_alerts_unlocked(alerts)
        pending = [
            {
                "mid": rec["mid"],
                "sent_ts": rec["sent_ts"],
                "ack_ts": rec["ack_ts"],
                "delete_ts": rec["delete_ts"],
                "has_btn": rec["has_btn"],
                "base_kb": _be.strip_alert_ack_from_kb(rec.get("base_kb")),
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
        allow_direct = not _be.xray_all_get_mode()
    conn = None
    try:
        conn = _be._open_tg_https_conn(use_proxy=use_proxy, timeout=timeout, allow_direct=allow_direct)
        conn.request("POST", f"/bot{tok}/{method}", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(1048576).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {}
        if resp.status >= 400:
            desc = str(parsed.get("description", "")) if isinstance(parsed, dict) else ""
            err = _be._redact_sub_secrets(f"HTTP {resp.status}: {desc or raw[:200]}", extra_secrets=(tok,))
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
        env = _be.load_env_file("/etc/default/tg-bot")
        tok = (tok or os.environ.get("TG_BOT_TOKEN") or env.get("TG_BOT_TOKEN", "")).strip()
        adm = (adm or os.environ.get("TG_ADMIN_ID") or env.get("TG_ADMIN_ID", "")).strip()
    if not tok or not adm:
        return None
    chunks = _be._split_tg_chunks(html.escape(str(text or ""), quote=True))
    use_proxy = (_be.tg_get_mode() != "wg0" or _be.xray_all_get_mode())
    last_mid = None
    sent_ts = int(time.time())
    try:
        for idx, chunk in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            payload = {"chat_id": adm, "text": _be._slice_utf16(chunk, 4096)[0], "parse_mode": "HTML"}
            if is_last:
                payload["reply_markup"] = json.dumps({"inline_keyboard": _be.build_alert_inline_kb(inline_kb)})
            if silent:
                payload["disable_notification"] = True
            res = _be._tg_post_api("sendMessage", payload, tok, use_proxy=use_proxy, timeout=15.0)
            mid = (res.get("result") or {}).get("message_id") if res.get("ok") else None
            if mid:
                _be.register_tg_alert(mid, base_kb=inline_kb if is_last else None, has_btn=is_last, sent_ts=sent_ts)
                last_mid = mid
    except Exception as e:
        err = _be._redact_sub_secrets(e, extra_secrets=(tok,))
        sys.stderr.write(f"[alerts] Ошибка отправки уведомления: {err}\n")
    return last_mid


def backup(tok=None, adm=None):
    """Собирает tar.gz-бэкап конфигов, скриптов и служб и отправляет администратору в Telegram."""
    if not tok or not adm:
        env = _be.load_env_file("/etc/default/tg-bot")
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
        *glob.glob("/opt/vpnpi_core/*.py"),
        "/opt/pi_dash_static",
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
                dirs[:] = [d for d in sorted(dirs) if d != "__pycache__" and not os.path.islink(os.path.join(root, d))]
                for fn in sorted(files):
                    if fn.endswith(".pyc"):
                        continue
                    fp = os.path.join(root, fn)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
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
    if total_src_bytes > _be._BACKUP_SRC_MAX_BYTES:
        err_src = f"суммарный размер файлов бэкапа {total_src_bytes} байт превышает лимит"
        sys.stderr.write(f"[backup] {err_src}\n")
        _be.send_tg_alert(f"⚠️ Ошибка создания бэкапа: {err_src}", tok=tok, adm=adm)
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
            ]
            try:
                cron_res = sp.run(["crontab", "-l"], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=10)
                if cron_res.returncode == 0 and cron_res.stdout.strip():
                    cron_dir = os.path.join(tmpdir, "etc")
                    os.makedirs(cron_dir, exist_ok=True)
                    _be._write_secret(os.path.join(cron_dir, "vpnpi-root.crontab"), cron_res.stdout.rstrip("\n") + "\n")
                    tar_args.extend(["-C", tmpdir, "etc/vpnpi-root.crontab"])
            except (sp.TimeoutExpired, OSError):
                pass
            tar_args.append("--")
            tar_args.extend(targets)
            res = sp.run(tar_args, stdout=sp.DEVNULL, stderr=sp.PIPE, text=True, timeout=60)
            os.chmod(f, 0o600)
            if res.returncode != 0:
                err_tar = _be._redact_sub_secrets(res.stderr.strip() or f"код {res.returncode}", extra_secrets=(tok,))
                sys.stderr.write(f"[backup] tar завершился с кодом {res.returncode}: {err_tar}\n")
                _be.send_tg_alert(f"⚠️ Ошибка создания бэкапа (tar): {err_tar[:200]}", tok=tok, adm=adm)
                return False
            arc_size = os.path.getsize(f)
            if arc_size > _be._BACKUP_MAX_BYTES:
                err_sz = f"размер архива {arc_size} байт превышает лимит 49 МБ"
                sys.stderr.write(f"[backup] {err_sz}\n")
                _be.send_tg_alert(f"⚠️ Ошибка создания бэкапа: {err_sz}", tok=tok, adm=adm)
                return False
            boundary = f"----WebKitFormBoundary{int(time.time() * 1000)}"
            filename = os.path.basename(f)
            head = (
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{adm}\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{chr(0x1f4be)} Бэкап настроек NetGate\r\n"
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\nContent-Type: application/gzip\r\n\r\n"
            ).encode()
            tail = f"\r\n--{boundary}--\r\n".encode()
            mp_size = len(head) + arc_size + len(tail)
            if mp_size > _be._BACKUP_MAX_BYTES + 4096:
                err_sz = f"размер запроса {mp_size} байт превышает лимит 49 МБ"
                sys.stderr.write(f"[backup] {err_sz}\n")
                _be.send_tg_alert(f"⚠️ Ошибка отправки бэкапа: {err_sz}", tok=tok, adm=adm)
                return False
            path = f"/bot{tok}/sendDocument"
            xall = _be.xray_all_get_mode()
            use_proxy = (_be.tg_get_mode() != "wg0" or xall)
            allow_direct = not xall
            last_err = None
            for attempt in range(2):
                conn = None
                try:
                    cur_proxy = use_proxy if (attempt == 0 or xall) else False
                    try:
                        conn = _be._open_tg_https_conn(use_proxy=cur_proxy, timeout=30.0, allow_direct=allow_direct)
                    except TypeError:
                        conn = _be._open_tg_https_conn(use_proxy=cur_proxy, timeout=30.0)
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
        err = _be._redact_sub_secrets(e, extra_secrets=(tok,))
        sys.stderr.write(f"[backup] Ошибка отправки бэкапа: {err}\n")
        try:
            _be.send_tg_alert(f"⚠️ Ошибка отправки бэкапа в чат: {err[:200]}", tok=tok, adm=adm)
        except Exception:
            pass
        return False
