"""AI subscription sources, HWID, SSRF DNS checks, curl -K - fetching, VLESS/JSON parsing, and fingerprints."""

import base64
import contextlib
import copy
import hashlib
import json
import os
import re
import socket
import subprocess as sp
import sys
import threading
import time
import urllib.parse
import uuid

import bot_ext as _be

@contextlib.contextmanager
def _sub_dns_budget(budget_sec=8.0):
    """Кэширует DNS-резолв downloadSettings в рамках одного вызова _fetch_sub_nodes() с бюджетом времени."""
    prev_cache = getattr(_be._sub_dns_tls, "cache", None)
    prev_deadline = getattr(_be._sub_dns_tls, "deadline", None)
    _be._sub_dns_tls.cache = {}
    _be._sub_dns_tls.deadline = time.monotonic() + max(0.5, float(budget_sec))
    try:
        yield
    finally:
        _be._sub_dns_tls.cache = prev_cache
        _be._sub_dns_tls.deadline = prev_deadline


def _ai_sub_sources(env):
    """Возвращает упорядоченный список (key, url) для всех заданных ключей AI_SUB_URL / AI_SUB_URL_{AI,PL,US}."""
    items = []
    for k in _be._NAMED_SUB_URL_KEYS:
        u = str((env or {}).get(k, "")).strip()
        if u.startswith(("http://", "https://")) and not any(c.isspace() for c in u):
            items.append((k, u))
    return items


def _ai_sub_extra_entries(env):
    """Возвращает отсортированный список (key, url) для всех AI_SUB_URL_EXTRA_N."""
    items = []
    for k, v in (env or {}).items():
        m = _be._EXTRA_SUB_KEY_RE.match(str(k).strip())
        if not m:
            continue
        u = str(v or "").strip()
        if u.startswith(("http://", "https://")) and not any(c.isspace() for c in u):
            items.append((int(m.group(1)), str(k).strip(), u))
    items.sort(key=lambda x: x[0])
    return [(k, u) for _, k, u in items]


def ai_sub_configured():
    """Возвращает True, если в /etc/default/ai-sub задан хотя бы один URL подписки."""
    env = _be.load_env_file(_be.AI_SUB_ENV)
    return bool(_be._ai_sub_sources(env) or _be._ai_sub_extra_entries(env))


def ai_sub_describe():
    """Возвращает текстовое описание числа настроенных источников подписок."""
    env = _be.load_env_file(_be.AI_SUB_ENV)
    cnt = len(_be._collect_all_sub_jobs(env))
    if not cnt:
        return ""
    if 11 <= (cnt % 100) <= 14:
        word = "источников"
    elif cnt % 10 == 1:
        word = "источник"
    elif cnt % 10 in (2, 3, 4):
        word = "источника"
    else:
        word = "источников"
    return f"{cnt} {word}"


def ai_sub_status():
    """Читает статус последнего обновления подписок из /run/ai-sub-status.json."""
    if not os.path.exists(_be.AI_SUB_STATUS_FILE):
        return {}
    try:
        with open(_be.AI_SUB_STATUS_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_ai_sub_status(ok, changed, message):
    try:
        payload = {"ts": int(time.time()), "ok": bool(ok), "changed": bool(changed), "msg": str(message)}
        _be._atomic_write(_be.AI_SUB_STATUS_FILE, json.dumps(payload, ensure_ascii=False) + _be.N, mode=0o600, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[ai_sub] Ошибка записи статуса {_be.AI_SUB_STATUS_FILE}: {e}\n")


def set_ai_sub_url(raw_url):
    """Сохраняет или сбрасывает основной URL подписки AI_SUB_URL в /etc/default/ai-sub (0600, root:root)."""
    key = "AI_SUB_URL"
    raw = str(raw_url or "")
    url = raw.strip()
    is_reset = url.lower() in ("сброс", "reset", "off", "удалить", "-")
    if not is_reset:
        try:
            _be._build_curl_stdin_config(raw)
        except ValueError as e:
            return False, str(e)
    with _be._ai_sub_file_lock():
        raw_lines = []
        if os.path.exists(_be.AI_SUB_ENV):
            with open(_be.AI_SUB_ENV, encoding="utf-8") as f:
                raw_lines = f.read().splitlines()
        out_lines = []
        found = False
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                out_lines.append(line)
                continue
            k = s.split("=", 1)[0].strip()
            if k == key:
                if not is_reset and not found:
                    out_lines.append(f"{key}={url}")
                    found = True
                continue
            out_lines.append(line)
        if not is_reset and not found:
            out_lines.append(f"{key}={url}")
        _be._atomic_write(_be.AI_SUB_ENV, (_be.N.join(out_lines) + _be.N) if out_lines else "", mode=0o600, root_own=True)
    return True, f"URL основной подписки {'удалён' if is_reset else 'сохранён'}."


def add_ai_sub_extra_url(raw_url):
    """Добавляет новую доп. подписку AI_SUB_URL_EXTRA_N (N <= 20), сохраняя комментарии и существующие ключи."""
    raw = str(raw_url or "")
    url = raw.strip()
    try:
        _be._build_curl_stdin_config(raw)
    except ValueError as e:
        return False, str(e)
    with _be._ai_sub_file_lock():
        raw_lines = []
        if os.path.exists(_be.AI_SUB_ENV):
            with open(_be.AI_SUB_ENV, encoding="utf-8") as f:
                raw_lines = f.read().splitlines()
        used_nums = set()
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            m = _be._EXTRA_SUB_KEY_RE.match(k)
            if m:
                used_nums.add(int(m.group(1)))
                if v == url:
                    return True, f"Эта доп. подписка уже сохранена ({k})."
        next_num = 1
        while next_num in used_nums:
            next_num += 1
        if len(used_nums) >= _be._MAX_EXTRA_SUBS or next_num > _be._MAX_EXTRA_SUBS:
            return False, f"Достигнут лимит доп. подписок (максимум {_be._MAX_EXTRA_SUBS})."
        new_key = f"AI_SUB_URL_EXTRA_{next_num}"
        out_lines = list(raw_lines) + [f"{new_key}={url}"]
        _be._atomic_write(_be.AI_SUB_ENV, _be.N.join(out_lines) + _be.N, mode=0o600, root_own=True)
    return True, f"Доп. подписка сохранена ({new_key})."


def clear_ai_sub_extra_urls():
    """Удаляет только ключи AI_SUB_URL_EXTRA_* из /etc/default/ai-sub, сохраняя комментарии и прочие ключи."""
    with _be._ai_sub_file_lock():
        if not os.path.exists(_be.AI_SUB_ENV):
            return True, "Доп. подписок не найдено."
        with open(_be.AI_SUB_ENV, encoding="utf-8") as f:
            raw_lines = f.read().splitlines()
        out_lines = []
        removed = 0
        for line in raw_lines:
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                out_lines.append(line)
                continue
            k = s.split("=", 1)[0].strip()
            if _be._EXTRA_SUB_KEY_RE.match(k):
                removed += 1
                continue
            out_lines.append(line)
        if removed:
            _be._atomic_write(_be.AI_SUB_ENV, (_be.N.join(out_lines) + _be.N) if out_lines else "", mode=0o600, root_own=True)
    return True, f"Удалены доп. подписки ({removed} шт.)." if removed else "Доп. подписок не найдено."


def _is_valid_vless_uuid(uid):
    s = str(uid or "").strip()
    if not s:
        return False
    try:
        u = uuid.UUID(s)
    except ValueError:
        return False
    return str(u) != "00000000-0000-0000-0000-000000000000"


def _ai_sub_hwid(env=None):
    """Возвращает HWID из AI_SUB_HWID или стабильный детерминированный хэш на базе /etc/machine-id."""
    if env:
        custom = (env.get("AI_SUB_HWID") or "").strip()
        if custom:
            return custom
    mid = ""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    mid = f.read().strip()
                if mid:
                    break
            except Exception:
                pass
    if not mid:
        mid = socket.gethostname() or "vpnpi"
    return hashlib.sha256(f"vpnpi-sub:{mid}".encode("utf-8")).hexdigest()[:24]


def _sanitize_sub_err(err_text, url):
    s = str(err_text or "").strip()
    if url and url in s:
        s = s.replace(url, "<url>")
    return _be._redact_sub_secrets(s)


def _format_sub_job_label(job):
    """Возвращает короткое название и ключ подписки для отчёта об ошибке."""
    src_label = str(job.get("src_label") or "").strip()
    sub_keys = [str(k).strip() for k in (job.get("sub_keys") or []) if str(k).strip()]
    keys_str = "/".join(sub_keys)
    if src_label and keys_str and src_label != keys_str:
        return f"{src_label} [{keys_str}]"
    return src_label or keys_str or "подписка"


def format_ai_sub_error_alert(info, attempt_ts=None):
    """Форматирует постоянное уведомление об ошибке автообновления подписок без секретов."""
    reason = _be._redact_sub_secrets(info) or "неизвестная ошибка"
    lines = [f"{chr(0x26a0)} Ошибка обновления подписок ИИ (Xray):", reason]
    if attempt_ts is not None:
        ts_str = time.strftime("%d.%m %H:%M:%S", time.localtime(attempt_ts))
        lines.append(f"Попытка: {ts_str}")
    return _be.N.join(lines)


def _is_disallowed_local_or_private_host(host):
    """Возвращает True для пустых, локальных (.local/.internal/.lan/.invalid/localhost) и приватных/CGNAT/неглобальных IP."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".lan", ".invalid")):
        return True
    return _be._is_disallowed_vless_ip(h)


def _build_curl_stdin_config(url):
    """Формирует конфиг curl (-K -) для безопасной передачи секретного URL через stdin вместо argv."""
    raw = str(url or "")
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("Некорректный URL подписки")
    u = raw.strip()
    if not u or any(c.isspace() for c in u) or "\\" in u:
        raise ValueError("Некорректный URL подписки")
    parsed = urllib.parse.urlparse(u)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Некорректный URL подписки (допустимы только http/https)")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("Запрещён userinfo в URL подписки")
    if _be._is_disallowed_local_or_private_host(parsed.hostname):
        raise ValueError("Запрещённый локальный/приватный адрес подписки")
    escaped = u.replace("\\", "\\\\").replace('"', '\\"')
    return f'url = "{escaped}"\n'


def _format_curl_header_lines(extra_headers):
    """Формирует строки header = "..." для curl -K - с валидацией от CRLF/управляющих символов."""
    if not extra_headers:
        return ""
    lines = []
    for k, v in extra_headers.items():
        ks = str(k or "")
        vs = str(v or "")
        if not ks or ":" in ks or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in ks):
            raise ValueError("Некорректное имя заголовка подписки")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in vs):
            raise ValueError("Некорректное значение заголовка подписки")
        hdr = f"{ks}: {vs}"
        escaped = hdr.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'header = "{escaped}"\n')
    return "".join(lines)


def _check_sub_dns_not_private(url):
    """Резолвит AF_INET хост подписки (без fail-open), проверяет ВСЕ IP и возвращает (ok, valid_ip, err)."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        host = (parsed.hostname or "").strip().strip("[]").rstrip(".")
        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
    except ValueError:
        return False, "", "Некорректный URL подписки"
    if not host or _be._is_disallowed_local_or_private_host(host):
        return False, "", "Запрещённый локальный/приватный адрес подписки"
    if _be.is_ipv4(host):
        if _be._is_disallowed_vless_ip(host):
            return False, "", "Запрещённый локальный/приватный IP подписки"
        return True, host, ""
    if ":" in host:
        return False, "", "IPv6-адрес подписки не поддерживается"
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return False, "", "Не удалось разрешить DNS-имя подписки"
    if not infos:
        return False, "", "DNS не вернул IPv4-адрес подписки"
    valid_ip = ""
    for info in infos:
        sockaddr = info[4]
        ip_s = sockaddr[0] if sockaddr else ""
        if not ip_s or _be._is_disallowed_vless_ip(ip_s):
            return False, "", "Запрещённый локальный/приватный IP подписки"
        if not valid_ip:
            valid_ip = ip_s
    if not valid_ip:
        return False, "", "DNS не вернул допустимый IPv4-адрес подписки"
    return True, valid_ip, ""


def _split_http_headers_and_body(raw_stdout):
    """Отделяет HTTP-заголовки (curl -D -), пропуская блоки 1xx; возвращает (status_code, location, body)."""
    txt = str(raw_stdout or "")
    code = 200
    loc = ""
    while txt.startswith("HTTP/"):
        sep_rn = txt.find("\r\n\r\n")
        sep_nn = txt.find("\n\n")
        if sep_rn != -1 and (sep_nn == -1 or sep_rn <= sep_nn):
            hdr_block, rest = txt[:sep_rn], txt[sep_rn + 4:]
        elif sep_nn != -1:
            hdr_block, rest = txt[:sep_nn], txt[sep_nn + 2:]
        else:
            break
        lines = hdr_block.splitlines()
        cur_code = 200
        if lines:
            parts = lines[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur_code = int(parts[1])
        if 100 <= cur_code < 200:
            txt = rest
            continue
        code = cur_code
        loc = ""
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                if k.strip().lower() == "location":
                    loc = v.strip()
                    break
        return code, loc, rest.strip()
    return code, loc, txt.strip()


def _run_curl_sub_bounded(cmd, stdin_text, max_bytes=_be._SUB_MAX_BYTES, timeout=15.0):
    """Запускает curl через Popen, потоково читает stdout с жёстким лимитом max_bytes и убивает процесс при превышении."""
    proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
    err_chunks = []
    err_size = [0]

    def _drain_stderr():
        try:
            while True:
                c = proc.stderr.read(1024)
                if not c:
                    break
                if err_size[0] < 4096:
                    take = c[:4096 - err_size[0]]
                    err_chunks.append(take)
                    err_size[0] += len(take)
        except Exception:
            pass

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    timed_out = [False]

    def _kill_on_timeout():
        timed_out[0] = True
        try:
            proc.kill()
        except Exception:
            pass

    timer = threading.Timer(float(timeout), _kill_on_timeout)
    timer.daemon = True
    t_err_started = False
    buf = bytearray()
    overflow = False
    try:
        t_err.start()
        t_err_started = True
        timer.start()
        try:
            if proc.stdin is not None:
                proc.stdin.write(stdin_text.encode("utf-8"))
                proc.stdin.close()
        except OSError:
            pass
        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_bytes:
                    overflow = True
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                buf.extend(chunk)
        rc = proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            rc = proc.wait(timeout=2)
        except Exception:
            rc = -9
    finally:
        timer.cancel()
        for strm in (proc.stdin, proc.stdout):
            if strm is not None:
                try:
                    strm.close()
                except Exception:
                    pass
        if t_err_started:
            t_err.join(timeout=1.0)
        if proc.stderr is not None and (not t_err_started or not t_err.is_alive()):
            try:
                proc.stderr.close()
            except Exception:
                pass
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    if overflow:
        return -1, "", f"ответ подписки превышает лимит {max_bytes // (1024 * 1024)} МиБ"
    if timed_out[0]:
        return -1, "", "таймаут загрузки подписки"
    return rc, buf.decode("utf-8", errors="replace"), err_text


def _fetch_sub_text(url, user_agent="v2rayN/6.45", extra_headers=None):
    last_err = ""
    try:
        _be._build_curl_stdin_config(url)
        hdr_cfg = _be._format_curl_header_lines(extra_headers)
    except ValueError as e:
        return False, str(e)
    for iface_args in ([], ["--interface", "wg0"]):
        cur_url = url
        cur_hdr_cfg = hdr_cfg
        for _hop in range(4):
            try:
                cfg_stdin = _be._build_curl_stdin_config(cur_url) + cur_hdr_cfg
            except ValueError as e:
                return False, str(e)
            ok_h, valid_ip, err_h = _be._check_sub_dns_not_private(cur_url)
            if not ok_h:
                return False, err_h
            parsed = urllib.parse.urlparse(cur_url.strip())
            cur_scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").strip().strip("[]").rstrip(".")
            port = parsed.port or (443 if cur_scheme == "https" else 80)
            if (parsed.hostname or "").strip().endswith(".") and host:
                netloc = parsed.netloc
                raw_host = parsed.hostname or ""
                idx_h = netloc.rfind(raw_host)
                if idx_h != -1:
                    netloc = netloc[:idx_h] + host + netloc[idx_h + len(raw_host):]
                    cur_url = urllib.parse.urlunparse(parsed._replace(netloc=netloc))
                    cfg_stdin = _be._build_curl_stdin_config(cur_url) + cur_hdr_cfg
            resolve_args = ["--resolve", f"{host}:{port}:{valid_ip}"] if (valid_ip and not _be.is_ipv4(host)) else []
            proto_redir = "=https" if cur_scheme == "https" else "=http,https"
            cmd = [
                "curl", "-4fsS", "-D", "-",
                "--proto", "=http,https", "--proto-redir", proto_redir,
                "--max-filesize", str(_be._SUB_MAX_BYTES),
                *resolve_args,
                *iface_args, "-m", "12", "-A", user_agent, "-K", "-",
            ]
            try:
                rc, stdout_txt, stderr_txt = _be._run_curl_sub_bounded(cmd, cfg_stdin, max_bytes=_be._SUB_MAX_BYTES + 16384, timeout=15.0)
                if rc != 0:
                    last_err = _be._sanitize_sub_err(stderr_txt, cur_url) or f"curl код {rc}"
                    break
                code, loc, body = _be._split_http_headers_and_body(stdout_txt)
                if 300 <= code < 400:
                    if not loc:
                        return False, f"редирект HTTP {code} без Location"
                    next_url = urllib.parse.urljoin(cur_url, loc)
                    next_parsed = urllib.parse.urlparse(next_url.strip())
                    next_scheme = (next_parsed.scheme or "").lower()
                    if cur_scheme == "https" and next_scheme != "https":
                        return False, "Запрещён downgrade HTTPS -> HTTP при редиректе подписки"
                    next_host = (next_parsed.hostname or "").strip().strip("[]").rstrip(".")
                    next_port = next_parsed.port or (443 if next_scheme == "https" else 80)
                    if next_host.lower() != host.lower() or next_port != port:
                        cur_hdr_cfg = ""
                    cur_url = next_url
                    last_err = "слишком много редиректов подписки"
                    continue
                if body:
                    return True, body
                last_err = f"пустой ответ подписки (HTTP {code})"
                break
            except Exception as e:
                last_err = _be._sanitize_sub_err(e, cur_url)
                break
    return False, last_err or "Не удалось загрузить подписку"


def _filter_stub_nodes(parsed):
    """Отсеивает фейковые vless://-заглушки и инфо-баннеры по remark/UUID/хосту и возвращает (valid_nodes, stub_reason)."""
    if not parsed:
        return [], ""
    stub_reasons = []
    has_stub_words = False
    for p in parsed:
        rem = (p.get("remark") or "").strip()
        rem_low = rem.lower()
        if any(w in rem_low for w in _be._SUB_STUB_WORDS) or any(w in rem_low for w in _be._SUB_INFO_WORDS) or rem.lstrip().startswith(_be._SUB_INFO_PREFIXES):
            has_stub_words = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)

    valid = []
    for p in parsed:
        rem = (p.get("remark") or "").strip()
        rem_low = rem.lower()
        addr = (p.get("address") or "").strip().lower()
        vs = _be._read_vless_settings(p.get("outbound"))
        uid = vs.get("id") or ""

        is_stub = (
            any(w in rem_low for w in _be._SUB_STUB_WORDS)
            or any(w in rem_low for w in _be._SUB_INFO_WORDS)
            or rem.lstrip().startswith(_be._SUB_INFO_PREFIXES)
        )
        if not is_stub and has_stub_words and (not rem or any(w in rem_low for w in _be._SUB_STUB_CTX_WORDS)):
            is_stub = True
        if not is_stub and _be._is_disallowed_vless_host(addr):
            is_stub = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)
        if not is_stub and not _be._is_valid_vless_uuid(uid):
            is_stub = True
            if rem and rem not in stub_reasons:
                stub_reasons.append(rem)
        if not is_stub:
            valid.append(p)

    reason = "; ".join(stub_reasons[:3]) if stub_reasons else ""
    if not valid and not reason and has_stub_words:
        reason = "подписка вернула заглушку клиента/HWID"
    return valid, reason


def _extract_xray_json_nodes(raw):
    """Извлекает VLESS-узлы из JSON-подписки с отклонением регистронезависимых дублей ключей и защитой от RecursionError."""
    text = (raw or "").strip()
    if not text.startswith(("[", "{")):
        return []
    try:
        data = json.loads(text, object_pairs_hook=_be._no_ci_dups_hook)
    except (ValueError, RecursionError):
        return []
    items = data if isinstance(data, list) else [data]
    nodes = []
    for entry in items:
        if len(nodes) >= _be._MAX_NODES_PER_SOURCE:
            break
        if not isinstance(entry, dict):
            continue
        remark = _be._sanitize_ctrl(entry.get("remarks") or entry.get("remark") or entry.get("name") or "", max_len=64)
        outbounds = entry.get("outbounds")
        if not isinstance(outbounds, list):
            continue
        for ob in outbounds:
            if not isinstance(ob, dict) or str(ob.get("protocol") or "").strip().lower() != "vless":
                continue
            settings = ob.get("settings")
            if not isinstance(settings, dict):
                continue
            if "vnext" in settings:
                vnext = settings.get("vnext")
                if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
                    continue
                vn0 = vnext[0]
                addr = str(vn0.get("address") or "").strip().rstrip(".")
                raw_port = vn0.get("port")
                users = vn0.get("users")
                if not isinstance(users, list) or not users or not isinstance(users[0], dict):
                    continue
                u0 = users[0]
                uid = str(u0.get("id") or "").strip()
                enc = str(u0.get("encryption") or "none")
                raw_flow = u0.get("flow")
                raw_level = u0.get("level")
            else:
                addr = str(settings.get("address") or "").strip().rstrip(".")
                raw_port = settings.get("port")
                uid = str(settings.get("id") or "").strip()
                enc = str(settings.get("encryption") or "none")
                raw_flow = settings.get("flow")
                raw_level = settings.get("level")
            if not addr or _be._is_disallowed_vless_host(addr):
                continue
            if isinstance(raw_port, bool):
                continue
            try:
                port = int(raw_port)
            except (TypeError, ValueError):
                continue
            if not (1 <= port <= 65535):
                continue
            if not _be._is_valid_vless_uuid(uid):
                continue
            flat_settings = {
                "address": addr,
                "port": port,
                "id": uid,
                "encryption": enc,
            }
            if isinstance(raw_flow, str) and raw_flow:
                flat_settings["flow"] = raw_flow
            if raw_level is not None and not isinstance(raw_level, bool) and isinstance(raw_level, int):
                flat_settings["level"] = raw_level
            try:
                ss = _be._sanitize_stream_settings(ob)
            except (ValueError, RecursionError):
                continue
            sec = str(ss.get("security") or "none").strip().lower()
            if sec not in ("tls", "reality"):
                continue
            rs = ss.get("realitySettings") if isinstance(ss.get("realitySettings"), dict) else {}
            ts = ss.get("tlsSettings") if isinstance(ss.get("tlsSettings"), dict) else {}
            sni = str(rs.get("serverName") or ts.get("serverName") or addr)
            clean_ob = {
                "protocol": "vless",
                "settings": flat_settings,
                "streamSettings": ss,
            }
            safe_rem = remark or _be._sanitize_ctrl(ob.get("tag") or "", max_len=64) or "VLESS node"
            nodes.append({"remark": safe_rem, "address": addr, "sni": sni, "outbound": clean_ob})
            break
    return nodes


def _filter_nodes_by_dns_budget(nodes):
    """Отбрасывает VLESS-узлы, чей settings.address не резолвится или указывает на запрещённый/приватный IP."""
    out = []
    dns_cache = getattr(_be._sub_dns_tls, "cache", None)
    dns_deadline = getattr(_be._sub_dns_tls, "deadline", None)
    for node in (nodes or []):
        addr = str(node.get("address") or "").strip().strip("[]").rstrip(".")
        if not addr:
            continue
        if _be.is_ipv4(addr) or ":" in addr:
            if not _be._is_disallowed_vless_ip(addr):
                out.append(node)
            continue
        cache_key = f"v4:{addr.lower()}"
        if dns_cache is not None and cache_key in dns_cache:
            if dns_cache[cache_key]:
                out.append(node)
            continue
        if dns_deadline is not None and time.monotonic() >= dns_deadline:
            continue
        ok_dns, _, _ = _be._check_sub_dns_not_private(f"https://{addr}/")
        if dns_cache is not None:
            dns_cache[cache_key] = bool(ok_dns)
        if ok_dns:
            out.append(node)
    return out


def _fetch_sub_nodes(url, env):
    """Загружает и парсит подписку; при заглушках или 0 узлах повторяет с заголовками Happ + HWID."""
    hwid = _be._ai_sub_hwid(env)
    dev_model = str((env or {}).get("XRAY_DEVICE_MODEL") or os.environ.get("XRAY_DEVICE_MODEL") or "Linux").strip() or "Linux"
    happ_headers = {
        "x-hwid": hwid,
        "x-device-os": "Linux",
        "x-ver-os": "6.18",
        "x-device-model": dev_model,
    }
    attempts = (
        ("v2rayN/6.45", None),
        ("Happ", happ_headers),
        ("Happ/2.0.0", happ_headers),
    )
    last_reason = ""
    with _be._sub_dns_budget(budget_sec=8.0):
        for ua, hdrs in attempts:
            ok_f, raw_or_err = _be._fetch_sub_text(url, user_agent=ua, extra_headers=hdrs)
            if not ok_f:
                last_reason = f"ошибка загрузки ({raw_or_err})"
                err_low = str(raw_or_err or "").lower()
                if any(marker in err_low for marker in (
                    "запрещён", "запрещен", "не удалось разрешить dns", "dns не вернул",
                    "таймаут загрузки", "некорректный url", "ipv6-адрес подписки",
                    "downgrade", "превышает лимит",
                )):
                    break
                continue
            uris = _be._decode_vless_links(raw_or_err)
            parsed = [p for p in (_be._parse_vless_uri(uri) for uri in uris) if p]
            if not parsed:
                parsed = _be._extract_xray_json_nodes(raw_or_err)
            if not parsed:
                last_reason = "не найдено валидных vless://"
                continue
            valid, stub_reason = _be._filter_stub_nodes(parsed)
            if valid:
                dns_valid = _filter_nodes_by_dns_budget(valid)
                if dns_valid:
                    return True, dns_valid, _be._redact_sub_secrets(stub_reason, env)
                last_reason = "узлы не прошли DNS-проверку (приватный/недоступный адрес)"
                continue
            last_reason = (
                f"заглушка ({_be._redact_sub_secrets(stub_reason, env)})"
                if stub_reason
                else "только заглушки без рабочих узлов"
            )
    return False, [], _be._redact_sub_secrets(last_reason or "не удалось загрузить подписку", env)


def _decode_vless_links(raw):
    text = raw.strip()
    if "vless://" not in text:
        compact = re.sub(r"\s+", "", text)
        pad = (-len(compact)) % 4
        if pad:
            compact += "=" * pad
        if (len(compact) * 3) // 4 <= _be._MAX_DECODED_SUB_BYTES + 1024:
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw_dec = decoder(compact)
                    if len(raw_dec) > _be._MAX_DECODED_SUB_BYTES:
                        return []
                    decoded = raw_dec.decode("utf-8", errors="ignore")
                    if "vless://" in decoded:
                        text = decoded
                        break
                except Exception:
                    continue
    if len(text.encode("utf-8", errors="ignore")) > _be._MAX_DECODED_SUB_BYTES:
        return []
    links = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("vless://"):
            links.append(s)
            if len(links) >= _be._MAX_NODES_PER_SOURCE:
                break
    return links


def _parse_vless_uri(uri):
    try:
        u = urllib.parse.urlparse(uri)
        if u.scheme.lower() != "vless" or not u.username or not u.hostname:
            return None
        if u.port == 0:
            return None
        port = 443 if u.port is None else u.port
    except ValueError:
        return None
    if not (1 <= int(port) <= 65535):
        return None
    host_norm = u.hostname.strip().rstrip(".")
    remark = _be._sanitize_ctrl(urllib.parse.unquote(u.fragment or ""), max_len=64)
    q = {k: vals[0] for k, vals in urllib.parse.parse_qs(u.query, keep_blank_values=True).items() if vals}
    for _fk in ("sni", "host", "alpn", "path", "serviceName", "authority"):
        _fv = q.get(_fk)
        if isinstance(_fv, str) and (_be._ANSI_ESC_RE.search(_fv) or _be._CTRL_BIDI_RE.search(_fv) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in _fv)):
            return None

    net = q.get("type", "tcp").lower()
    if net not in _be._ALLOWED_XRAY_NETWORKS:
        return None
    if net == "raw":
        net = "tcp"
    elif net == "splithttp":
        net = "xhttp"
    if _be._is_disallowed_local_or_private_host(host_norm):
        return None
    sec = q.get("security", "none").lower()
    if sec not in ("tls", "reality"):
        return None

    flat_settings = {
        "address": host_norm,
        "port": int(port),
        "id": urllib.parse.unquote(u.username),
        "encryption": q.get("encryption", "none") or "none",
    }
    if q.get("flow"):
        flat_settings["flow"] = q["flow"]

    stream = {"network": net, "security": sec}
    sni = q.get("sni", "") or q.get("host", "") or host_norm
    fp = q.get("fp", "") or "firefox"

    if sec == "reality":
        r_cfg = {
            "serverName": sni,
            "fingerprint": fp,
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
        }
        if q.get("spx"):
            r_cfg["spiderX"] = q["spx"]
        stream["realitySettings"] = r_cfg
    elif sec == "tls":
        t_cfg = {"serverName": sni, "fingerprint": fp}
        if q.get("alpn"):
            alpn = [x.strip() for x in q["alpn"].split(",") if x.strip()]
            if alpn:
                t_cfg["alpn"] = alpn
        stream["tlsSettings"] = t_cfg

    if net == "grpc":
        g_cfg = {"serviceName": q.get("serviceName", "")}
        if q.get("authority"):
            g_cfg["authority"] = q["authority"]
        if q.get("mode", "").strip().lower() == "multi":
            g_cfg["multiMode"] = True
        stream["grpcSettings"] = g_cfg
    elif net == "tcp" and q.get("headerType", "").strip().lower() == "http":
        raw_path = q.get("path", "/") or "/"
        paths = [p.strip() for p in raw_path.split(",") if p.strip()] or ["/"]
        req_cfg = {"path": paths}
        if q.get("host"):
            hosts = [h.strip() for h in q["host"].split(",") if h.strip()]
            if hosts:
                req_cfg["headers"] = {"Host": hosts}
        stream["tcpSettings"] = {"header": {"type": "http", "request": req_cfg}}
    elif net == "xhttp":
        x_cfg = {"path": q.get("path", "/") or "/", "mode": q.get("mode", "auto") or "auto"}
        if q.get("host"):
            x_cfg["host"] = q["host"]
        raw_extra = q.get("extra", "")
        if isinstance(raw_extra, str) and raw_extra.strip():
            try:
                parsed_extra = json.loads(raw_extra, object_pairs_hook=_be._no_ci_dups_hook)
            except (ValueError, RecursionError):
                return None
            if not isinstance(parsed_extra, dict):
                return None
            x_cfg["extra"] = parsed_extra
        try:
            stream["xhttpSettings"] = _be._sanitize_xhttp_settings(x_cfg)
        except (ValueError, RecursionError):
            return None
    elif net == "ws":
        w_cfg = {"path": q.get("path", "/") or "/"}
        if q.get("host"):
            w_cfg["headers"] = {"Host": q["host"]}
        stream["wsSettings"] = w_cfg
    elif net == "httpupgrade":
        h_cfg = {"path": q.get("path", "/") or "/"}
        if q.get("host"):
            h_cfg["host"] = q["host"]
        stream["httpupgradeSettings"] = h_cfg

    stream["sockopt"] = {"mark": 255}
    outbound = {
        "protocol": "vless",
        "settings": flat_settings,
        "streamSettings": stream,
    }
    return {"remark": remark, "address": host_norm, "sni": sni, "outbound": outbound}


def _outbound_cmp_key(ob):
    data = copy.deepcopy(ob)
    _be._migrate_vless_outbound_vnext_to_flat(data)
    settings = data.get("settings")
    if isinstance(settings, dict) and settings.get("flow") == "":
        settings.pop("flow", None)
    return data


def _node_endpoint_key(node):
    """Возвращает ключ дедупликации эндпоинта (host, port, transport, path/serviceName)."""
    ob = node.get("outbound") or {}
    vs = _be._read_vless_settings(ob)
    host = str(vs.get("address") or node.get("address") or "").lower().strip()
    try:
        port = int(vs.get("port") or 443)
    except (TypeError, ValueError):
        port = 443
    ss = ob.get("streamSettings") or {}
    net = str(ss.get("network") or "tcp").lower()
    path = ""
    if net == "grpc":
        path = str((ss.get("grpcSettings") or {}).get("serviceName") or "")
    elif net in ("xhttp", "splithttp"):
        path = str((ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}).get("path") or "/")
    elif net == "ws":
        path = str((ss.get("wsSettings") or {}).get("path") or "/")
    elif net == "httpupgrade":
        path = str((ss.get("httpupgradeSettings") or {}).get("path") or "/")
    return (host, port, net, path)


def _node_transport_label(node):
    ss = (node.get("outbound") or {}).get("streamSettings") or {}
    return f"{ss.get('network', 'tcp')}/{ss.get('security', 'none')}"


def _collect_all_sub_jobs(env):
    """Собирает уникальные URL всех подписок (AI_SUB_URL*, включая legacy PL/US/AI и EXTRA_*) с дедупликацией."""
    url_map = {}
    for sub_key, u in _be._ai_sub_sources(env):
        lbl = _be._NAMED_SUB_LABELS.get(sub_key, sub_key)
        entry = url_map.setdefault(u, {"url": u, "labels": [], "sub_keys": []})
        if lbl not in entry["labels"]:
            entry["labels"].append(lbl)
        if sub_key not in entry["sub_keys"]:
            entry["sub_keys"].append(sub_key)

    for extra_key, u in _be._ai_sub_extra_entries(env):
        m = _be._EXTRA_SUB_KEY_RE.match(extra_key)
        lbl = f"доп#{m.group(1)}" if m else "доп"
        entry = url_map.setdefault(u, {"url": u, "labels": [], "sub_keys": []})
        if lbl not in entry["labels"]:
            entry["labels"].append(lbl)
        if extra_key not in entry["sub_keys"]:
            entry["sub_keys"].append(extra_key)

    jobs = []
    for entry in url_map.values():
        entry["src_label"] = "/".join(entry["labels"])
        entry["primary_key"] = entry["sub_keys"][0]
        jobs.append(entry)
    return jobs


def _compute_sub_fingerprint(nodes):
    """Вычисляет детерминированный SHA256-отпечаток уникальных эндпоинтов из списка валидных узлов."""
    items = set()
    for n in nodes or []:
        host, port, net, path = _be._node_endpoint_key(n)
        if not host:
            continue
        sni = str(n.get("sni") or "").lower().strip()
        items.add(f"{host}:{port}|{net}|{path}|{sni}")
    sorted_items = sorted(items)
    payload = json.dumps(sorted_items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), len(sorted_items)


def _load_sub_fingerprint():
    if not os.path.exists(_be.AI_SUB_FP_FILE):
        return {}
    try:
        with open(_be.AI_SUB_FP_FILE, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_sub_fingerprint(fp_hash, count):
    try:
        payload = {"hash": str(fp_hash), "count": int(count), "ts": int(time.time())}
        _be._atomic_write(_be.AI_SUB_FP_FILE, json.dumps(payload, ensure_ascii=False) + _be.N, mode=0o644, root_own=True)
    except Exception as e:
        sys.stderr.write(f"[sub_fp] Ошибка сохранения {_be.AI_SUB_FP_FILE}: {e}\n")


def _save_sub_fingerprint_if_changed(fp_hash, count):
    """Сохраняет ai-sub-fp.json только при реальном изменении hash или count."""
    old = _be._load_sub_fingerprint()
    old_hash = str(old.get("hash") or "")
    try:
        old_count = int(old.get("count") or 0)
    except (TypeError, ValueError):
        old_count = 0
    if str(fp_hash) != old_hash or int(count) != old_count:
        _be._save_sub_fingerprint(fp_hash, count)
    return old_hash, old_count


def refresh_sub_fingerprint(env=None):
    """Загружает подписки без запуска Xray и сравнивает отпечаток состава серверов с сохранённым."""
    env = env if env is not None else _be.load_env_file(_be.AI_SUB_ENV)
    jobs = _be._collect_all_sub_jobs(env)
    if not jobs:
        return False, False, 0, 0, "Подписки не настроены"
    all_valid = []
    fetch_errors = []
    for job in jobs:
        ok_f, valid_nodes, _ = _be._fetch_sub_nodes(job["url"], env)
        if ok_f and valid_nodes:
            all_valid.extend(valid_nodes)
        else:
            fetch_errors.append(job["src_label"])
    if not all_valid:
        return False, False, 0, 0, "Не удалось загрузить ни одну подписку"
    new_hash, new_count = _be._compute_sub_fingerprint(all_valid)
    if fetch_errors:
        old = _be._load_sub_fingerprint()
        old_hash = str(old.get("hash") or "")
        try:
            old_count = int(old.get("count") or 0)
        except (TypeError, ValueError):
            old_count = 0
        return True, False, old_count, new_count, f"Частичный сбой: {', '.join(fetch_errors)}"
    with _be._ai_sub_file_lock():
        old_hash, old_count = _be._save_sub_fingerprint_if_changed(new_hash, new_count)
    if not old_hash:
        return True, False, 0, new_count, ""
    return True, (old_hash != new_hash), old_count, new_count, ""
